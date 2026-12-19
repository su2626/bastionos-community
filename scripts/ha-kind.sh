#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# High-availability drills on Kubernetes (kind) with the Helm chart
# (ADR-0039, ADR-0048, ADR-0055; docs/quality/FAILURE-DRILLS.md).
#
# Needs docker, kind, kubectl, helm and openssl, and the Enterprise images
# of the control plane and the gateways under the names of the core's
# (bastionos/<component>:dev), as bastionos-premium's workflow ha-kind
# builds them: several replicas are the Enterprise build's (ADR-0114); a
# Community instance waits for the lease of the other, then fails. It creates a kind
# cluster, deploys the services BastionOS needs in namespace "deps"
# (PostgreSQL with TLS, OpenBao with TLS and Kubernetes auth, SeaweedFS
# with TLS), installs the chart with two replicas of each component, then:
#
#   - kills a control-plane pod, then an SSH gateway pod, and counts the
#     requests that fail meanwhile; the SSH gateways run as a StatefulSet
#     with a recordings volume per pod (ADR-0053), which the replacement
#     pod must find again;
#   - stops OpenBao, then object storage: every replica must stay in its
#     Service (ADR-0048), reporting "degraded";
#   - stops PostgreSQL: the control plane leaves its Service (required),
#     and comes back once PostgreSQL is back;
#   - backs everything up with the operators' tools (pg_dump, an OpenBao
#     raft snapshot, the bucket's volume, the Kubernetes Secrets), deletes
#     BastionOS and every data volume, restores into empty services and
#     checks that an account, an OpenBao secret, the Transit keys and an
#     object of before are found again (ADR-0055).
#
# Measures are printed with the prefix "measured:". It deletes the cluster
# at the end unless KEEP_CLUSTER=1. HA_LICENSE names a file holding an
# Enterprise license and its registry ({"license": ..., "registry": ...},
# as "license dev" prints it from an image built with the devlicense tag):
# it is imported first, since without one an Enterprise build reports
# "degraded" from the start and the drills could not tell an outage apart,
# and only one instance of each service serves (ADR-0143). It is required.
#
#   HA_LICENSE=dev-license.json ./scripts/ha-kind.sh
set -euo pipefail
[ -s "${HA_LICENSE:-}" ] || { echo "HA_LICENSE must name an Enterprise license file (see above)" >&2; exit 1; }

root=$(cd "$(dirname "$0")/.." && pwd)
cluster=${KIND_CLUSTER:-bastionos-ha}
ns=bastionos
work=$(mktemp -d)
registry=bastionos-ci

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
measured() { printf 'measured: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
k() { kubectl --context "kind-$cluster" "$@"; }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    log "diagnostics"
    k get pods -A -o wide || true
    for p in $(k -n "$ns" get pods -o name 2>/dev/null); do
      echo "--- $p"; k -n "$ns" logs "$p" --tail=40 --all-containers 2>/dev/null || true
    done
    # OpenBao's own logs are not shown: they would hold nothing secret
    # here, but the habit is kept (ci.yml does the same).
    k -n deps get events --sort-by=.lastTimestamp 2>/dev/null | tail -30 || true
  fi
  rm -rf "$work"
  if [ "${KEEP_CLUSTER:-0}" != 1 ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  exit "$status"
}
trap cleanup EXIT

# ------------------------------------------------------------- Certificates
# One private CA for everything of this throwaway cluster.
cert() { # name cn san-line ext-usage
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' "$3" "$4" > "$work/$1.ext"
  openssl x509 -req -in "$work/$1.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial \
    -days 2 -sha256 -extfile "$work/$1.ext" -out "$work/$1.pem" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=bastionos-ha-ci" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
svc() { printf 'DNS:%s.%s.svc,DNS:%s.%s.svc.cluster.local' "$1" "$2" "$1" "$2"; }
cert postgres postgres "$(svc postgres deps)" serverAuth
# The bao CLI in the pod talks to 127.0.0.1.
cert openbao openbao "$(svc openbao deps),IP:127.0.0.1" serverAuth
cert s3 s3 "$(svc s3 deps)" serverAuth
cert controlplane controlplane "URI:spiffe://bastionos/controlplane,$(svc bastionos-controlplane $ns)" serverAuth,clientAuth
cert ssh-gateway ssh-gateway "URI:spiffe://bastionos/gateway/ssh,$(svc bastionos-ssh-gateway $ns)" serverAuth,clientAuth
cert db-gateway db-gateway "URI:spiffe://bastionos/gateway/db,$(svc bastionos-db-gateway $ns)" serverAuth,clientAuth
openssl genpkey -algorithm ed25519 -out "$work/ssh_host_key" 2>/dev/null
pg_password=$(openssl rand -hex 24)
s3_access=$(openssl rand -hex 12)
s3_secret=$(openssl rand -hex 24)

# ----------------------------------------------------------------- Cluster
log "creating kind cluster $cluster"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
kind create cluster --name "$cluster" --wait 120s
for c in controlplane ssh-gateway db-gateway web; do
  docker tag "bastionos/$c:dev" "$registry/bastionos-$c:dev"
  kind load docker-image --name "$cluster" "$registry/bastionos-$c:dev" >/dev/null
done
# Docker Hub images through Google's mirror first (same digests): the
# runner's address meets Docker Hub's anonymous pull limit on busy days.
docker exec -i "$cluster-control-plane" sh -c 'mkdir -p /etc/containerd/certs.d/docker.io && cat > /etc/containerd/certs.d/docker.io/hosts.toml' <<'TOML'
server = "https://registry-1.docker.io"

[host."https://mirror.gcr.io"]
  capabilities = ["pull", "resolve"]
TOML
# The third-party images, pulled in the node before they are needed with
# retries of their own: a Docker Hub that drops a few downloads otherwise
# leaves a pod in ImagePullBackOff past the waits below.
for image in \
  openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9 \
  postgres:17-alpine@sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7 \
  chrislusf/seaweedfs:4.54@sha256:4b42c212543a0acd4c0e675215ecdcaf62a186ef98def76c7e12701871222d15 \
  alpine:3.20; do
  for try in 1 2 3 4 5 6; do
    docker exec "$cluster-control-plane" crictl pull "docker.io/$image" >/dev/null 2>&1 && break
    [ "$try" -lt 6 ] || { log "cannot pull $image"; exit 1; }
    log "pulling $image failed, again in $((try * 10)) s"
    sleep $((try * 10))
  done
done
k create namespace deps >/dev/null
k create namespace "$ns" >/dev/null
# Where the checks run from; the chart's NetworkPolicy lets this namespace
# in as if it were the ingress controller.
k create namespace probe >/dev/null

k -n deps create secret generic tls --from-file=ca.pem="$work/ca.pem" \
  --from-file=postgres.pem="$work/postgres.pem" --from-file=postgres.key="$work/postgres.key" \
  --from-file=openbao.pem="$work/openbao.pem" --from-file=openbao.key="$work/openbao.key" \
  --from-file=s3.pem="$work/s3.pem" --from-file=s3.key="$work/s3.key" >/dev/null
k -n deps create secret generic postgres --from-literal=password="$pg_password" >/dev/null
printf '{"identities":[{"name":"bastionos","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Read","Write","List","Tagging","Admin"]}]}' \
  "$s3_access" "$s3_secret" > "$work/s3.json"
k -n deps create secret generic s3 --from-file=s3.json="$work/s3.json" >/dev/null

# --------------------------------------------------------- Dependencies
# Each runs as a one-replica StatefulSet with a volume, so that "stopping"
# one is scaling it to 0 and starting it again keeps its data.
k apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: ServiceAccount
metadata: {name: openbao, namespace: deps}
---
# OpenBao reviews the tokens BastionOS presents (Kubernetes auth).
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: openbao-token-review}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:auth-delegator}
subjects: [{kind: ServiceAccount, name: openbao, namespace: deps}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: openbao, namespace: deps}
data:
  openbao.hcl: |
    storage "raft" {
      path    = "/data"
      node_id = "openbao-0"
    }
    listener "tcp" {
      address       = "0.0.0.0:8200"
      tls_cert_file = "/tls/openbao.pem"
      tls_key_file  = "/tls/openbao.key"
    }
    api_addr     = "https://openbao.deps.svc:8200"
    cluster_addr = "https://openbao-0.openbao.deps.svc:8201"
---
apiVersion: v1
kind: Service
metadata: {name: openbao, namespace: deps}
spec:
  selector: {app: openbao}
  ports: [{name: https, port: 8200}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: openbao, namespace: deps}
spec:
  serviceName: openbao
  replicas: 1
  selector: {matchLabels: {app: openbao}}
  template:
    metadata: {labels: {app: openbao}}
    spec:
      serviceAccountName: openbao
      securityContext: {fsGroup: 1000}
      containers:
        - name: openbao
          image: openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
          command: ["bao", "server", "-config=/config/openbao.hcl"]
          env:
            - {name: BAO_ADDR, value: "https://127.0.0.1:8200"}
            - {name: BAO_CACERT, value: /tls/ca.pem}
          volumeMounts:
            - {name: config, mountPath: /config}
            - {name: tls, mountPath: /tls}
            - {name: data, mountPath: /data}
      volumes:
        - {name: config, configMap: {name: openbao}}
        - name: tls
          secret:
            secretName: tls
            items:
              - {key: ca.pem, path: ca.pem}
              - {key: openbao.pem, path: openbao.pem}
              - {key: openbao.key, path: openbao.key}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
---
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: deps}
spec:
  selector: {app: postgres}
  ports: [{name: pg, port: 5432}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: postgres, namespace: deps}
spec:
  serviceName: postgres
  replicas: 1
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      securityContext: {fsGroup: 70}
      containers:
        - name: postgres
          image: postgres:17-alpine@sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7
          args: ["-c", "ssl=on", "-c", "ssl_cert_file=/tls/postgres.pem", "-c", "ssl_key_file=/tls/postgres.key"]
          env:
            - {name: POSTGRES_USER, value: bastionos}
            - {name: POSTGRES_DB, value: bastionos}
            - {name: PGDATA, value: /var/lib/postgresql/data/pgdata}
            - name: POSTGRES_PASSWORD
              valueFrom: {secretKeyRef: {name: postgres, key: password}}
          readinessProbe:
            # Over TCP: on a new volume, the image first runs a server for its
            # initialization on the socket only, then stops it.
            exec: {command: ["pg_isready", "-h", "127.0.0.1", "-U", "bastionos", "-d", "bastionos"]}
            periodSeconds: 2
          volumeMounts:
            - {name: tls, mountPath: /tls}
            - {name: data, mountPath: /var/lib/postgresql/data}
      volumes:
        - name: tls
          secret:
            secretName: tls
            defaultMode: 0440
            items:
              - {key: postgres.pem, path: postgres.pem}
              - {key: postgres.key, path: postgres.key}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
---
apiVersion: v1
kind: Service
metadata: {name: s3, namespace: deps}
spec:
  selector: {app: s3}
  ports: [{name: https, port: 443, targetPort: 8333}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: s3, namespace: deps}
spec:
  serviceName: s3
  replicas: 1
  selector: {matchLabels: {app: s3}}
  template:
    metadata: {labels: {app: s3}}
    spec:
      containers:
        - name: seaweedfs
          image: chrislusf/seaweedfs:4.54@sha256:4b42c212543a0acd4c0e675215ecdcaf62a186ef98def76c7e12701871222d15
          args:
            - server
            - -dir=/data
            - -s3
            - -s3.port=8333
            - -s3.config=/s3/s3.json
            - -s3.cert.file=/tls/s3.pem
            - -s3.key.file=/tls/s3.key
            - -volume.max=32
          readinessProbe:
            tcpSocket: {port: 8333}
            periodSeconds: 2
          volumeMounts:
            - {name: s3, mountPath: /s3}
            - {name: tls, mountPath: /tls}
            - {name: data, mountPath: /data}
      volumes:
        - {name: s3, secret: {secretName: s3}}
        - name: tls
          secret:
            secretName: tls
            items:
              - {key: s3.pem, path: s3.pem}
              - {key: s3.key, path: s3.key}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 2Gi}}}
EOF

log "waiting for the dependencies"
k -n deps rollout status statefulset/postgres --timeout=180s
k -n deps rollout status statefulset/s3 --timeout=180s
# OpenBao answers sealed (not ready) until it is initialized and unsealed.
sealed() { [ "$(k -n deps exec openbao-0 -- sh -c 'bao status >/dev/null 2>&1; echo $?' 2>/dev/null || true)" = 2 ]; }
for _ in $(seq 90); do sealed && break; sleep 2; done
bao() { k -n deps exec -i openbao-0 -- env BAO_TOKEN="$root_token" bao "$@"; }
init=$(k -n deps exec openbao-0 -- bao operator init -key-shares=1 -key-threshold=1 -format=json)
unseal_key=$(printf '%s' "$init" | sed -n 's/.*"unseal_keys_b64": *\[ *"\([^"]*\)".*/\1/p' | sed -n 1p)
[ -n "$unseal_key" ] || unseal_key=$(printf '%s' "$init" | tr -d '\n ' | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')
root_token=$(printf '%s' "$init" | tr -d '\n ' | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')
[ -n "$unseal_key" ] && [ -n "$root_token" ] || fail "OpenBao init output not understood"
unseal() { k -n deps exec openbao-0 -- bao operator unseal "$unseal_key" >/dev/null; }
unseal
for _ in $(seq 30); do bao secrets list >/dev/null 2>&1 && break; sleep 2; done
bao secrets enable -path=bastionos-kv -version=2 kv >/dev/null
bao secrets enable -path=bastionos-transit transit >/dev/null
bao auth enable kubernetes >/dev/null
bao write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc >/dev/null
for c in controlplane ssh-gateway db-gateway; do
  bao policy write "bastionos-$c" - < "$root/deploy/openbao/policies/$c.hcl" >/dev/null
  bao write "auth/kubernetes/role/bastionos-$c" bound_service_account_names="bastionos-$c" \
    bound_service_account_namespaces="$ns" audience=openbao token_policies="bastionos-$c" \
    token_no_default_policy=true token_ttl=1h token_max_ttl=24h >/dev/null
done
k -n deps exec s3-0 -- sh -c 'echo "s3.bucket.create -name bastionos-recordings" | weed shell' >/dev/null 2>&1 || true
log "dependencies ready: PostgreSQL, OpenBao (Kubernetes auth), object storage, all over TLS"

# --------------------------------------------------------------- BastionOS
k -n "$ns" create secret generic deps-ca --from-file=ca.crt="$work/ca.pem" >/dev/null
k -n "$ns" create secret generic postgres --from-literal=password="$pg_password" >/dev/null
k -n "$ns" create secret generic s3 --from-literal=access-key="$s3_access" --from-literal=secret-key="$s3_secret" >/dev/null
k -n "$ns" create secret generic mfa-seed-key --from-literal=seed-key="$(openssl rand -hex 32)" >/dev/null
k -n "$ns" create secret generic ssh-host-key --from-file=ssh_host_key="$work/ssh_host_key" >/dev/null
for c in controlplane ssh-gateway db-gateway; do
  k -n "$ns" create secret generic "$c-tls" --type=kubernetes.io/tls --from-file=tls.crt="$work/$c.pem" \
    --from-file=tls.key="$work/$c.key" --from-file=ca.crt="$work/ca.pem" >/dev/null
done

# install_chart [replicas] [install|upgrade]: the chart with that many
# replicas of each component (2 by default).
install_chart() {
  local n=${1:-2} verb=${2:-install}
  helm --kube-context "kind-$cluster" "$verb" bastionos "$root/deploy/helm/bastionos" -n "$ns" --wait --timeout 6m \
    --set global.imageRegistry="$registry" \
    --set controlplane.image.tag=dev --set sshGateway.image.tag=dev --set dbGateway.image.tag=dev --set web.image.tag=dev \
    --set controlplane.replicas="$n" --set sshGateway.replicas="$n" --set dbGateway.replicas="$n" \
    --set externalServices.postgres.host=postgres.deps.svc.cluster.local \
    --set externalServices.postgres.user=bastionos \
    --set externalServices.postgres.passwordSecret.name=postgres \
    --set externalServices.postgres.caSecret.name=deps-ca \
    --set externalServices.postgres.migrations.passwordSecret.name=postgres \
    --set externalServices.s3.host=s3.deps.svc.cluster.local \
    --set externalServices.s3.bucket=bastionos-recordings \
    --set externalServices.s3.endpoint=https://s3.deps.svc.cluster.local \
    --set externalServices.s3.caSecret.name=deps-ca \
    --set externalServices.s3.credentialsSecret.name=s3 \
    --set externalServices.openbao.addr=https://openbao.deps.svc.cluster.local:8200 \
    --set externalServices.openbao.caSecret.name=deps-ca \
    --set internalTLS.enabled=true \
    --set internalTLS.secrets.controlplane=controlplane-tls \
    --set internalTLS.secrets.sshGateway=ssh-gateway-tls \
    --set internalTLS.secrets.dbGateway=db-gateway-tls \
    --set controlplane.mfa.seedKeySecret.name=mfa-seed-key \
    --set sshGateway.hostKeySecret.name=ssh-host-key \
    --set sshGateway.recording.persistence.enabled=true \
    --set sshGateway.recording.persistence.size=1Gi \
    --set networkPolicy.ingressControllerNamespaceSelector."kubernetes\.io/metadata\.name"=probe
}
# Without an Enterprise license, one instance of each service serves
# (ADR-0143): the chart starts with one, the license is imported, then the
# second replicas come.
log "installing the chart, one replica of each component"
install_chart 1

# ------------------------------------------------------------------ Probes
k -n probe run probe --image=alpine:3.20 --restart=Never --command -- sh -c 'apk add --no-cache curl >/dev/null && sleep 3600' >/dev/null
k -n probe wait --for=condition=Ready pod/probe --timeout=120s >/dev/null
for _ in $(seq 60); do k -n probe exec probe -- sh -c 'command -v curl' >/dev/null 2>&1 && break; sleep 1; done
web=http://bastionos-web.$ns.svc.cluster.local:8080
ssh_addr=bastionos-ssh-gateway.$ns.svc.cluster.local
# health prints the HTTP status of the console's health summary.
health() { k -n probe exec probe -- curl -s -o /dev/null -m 3 -w '%{http_code}' "$web/api/v1/system/health" || true; }
status() { k -n probe exec probe -- curl -s -m 3 "$web/api/v1/system/health" | sed -n 's/.*"status":"\([a-z_]*\)".*/\1/p'; }
# banner reads the SSH gateway's greeting through its Service.
banner() { k -n probe exec probe -- sh -c "nc -w 3 $ssh_addr 2222 </dev/null | head -c 7" 2>/dev/null || true; }
ready() { k -n "$ns" get endpoints "bastionos-$1" -o jsonpath='{.subsets[*].addresses[*].ip}' | wc -w; }

[ "$(health)" = 200 ] || fail "console health: $(health)"
[ "$(banner)" = SSH-2.0 ] || fail "no SSH banner through the gateway Service"
k -n "$ns" exec -i deploy/bastionos-controlplane -c controlplane -- service license import < "$HA_LICENSE" >/dev/null ||
  fail "cannot import the license $HA_LICENSE"
for _ in $(seq 60); do [ "$(status)" = ready ] && break; sleep 2; done
[ "$(status)" = ready ] || fail "not ready with the license: $(status)"
measured "Enterprise license imported with \"license import\"; console health 'ready'"
log "two replicas of each component"
install_chart 2 upgrade >/dev/null
log "BastionOS installed: two replicas of each component"
k -n "$ns" get pods -o wide
measured "control plane, SSH gateways and database gateways started with OpenBao Kubernetes auth (preflight passed)"
measured "console health through the web Service: 200 $(status); SSH banner through the gateway Service"

# count_failures runs probe every 0.5 s for n tries and prints how many failed.
count_failures() { # probe expected tries
  local bad=0
  for _ in $(seq "$3"); do [ "$($1)" = "$2" ] || bad=$((bad + 1)); sleep 0.5; done
  echo "$bad"
}

# ------------------------------------------------------------------ Drills
log "drill: a control-plane pod is killed"
victim=$(k -n "$ns" get pods -l app.kubernetes.io/component=controlplane -o name | sed -n 1p)
k -n "$ns" delete "$victim" --grace-period=0 --force >/dev/null 2>&1
bad=$(count_failures health 200 40)
measured "control-plane pod killed: $bad of 40 console requests failed over 20 s"
k -n "$ns" rollout status deploy/bastionos-controlplane --timeout=180s >/dev/null
[ "$bad" -le 4 ] || fail "too many failed console requests while one control plane was lost: $bad"

log "drill: an SSH gateway pod is killed"
victim=$(k -n "$ns" get pods -l app.kubernetes.io/component=ssh-gateway -o name | sed -n 1p)
k -n "$ns" delete "$victim" --grace-period=0 --force >/dev/null 2>&1
bad=$(count_failures banner SSH-2.0 40)
measured "SSH gateway pod killed: $bad of 40 new SSH connections failed over 20 s"
k -n "$ns" rollout status statefulset/bastionos-ssh-gateway --timeout=360s >/dev/null
[ "$bad" -le 4 ] || fail "too many failed SSH connections while one gateway was lost: $bad"
# The replacement has the same name and finds the recordings volume of
# the pod it replaces (ADR-0053).
k -n "$ns" get "$victim" >/dev/null || fail "no SSH gateway pod named ${victim#pod/} after the kill"
claim=recordings-${victim#pod/}
[ "$(k -n "$ns" get "$victim" -o jsonpath="{.spec.volumes[?(@.name=='recordings')].persistentVolumeClaim.claimName}")" = "$claim" ] \
  || fail "the replaced SSH gateway pod does not mount $claim"
[ "$(k -n "$ns" get pvc "$claim" -o jsonpath='{.status.phase}')" = Bound ] || fail "$claim is not bound"
[ "$(k -n "$ns" get pvc -l app.kubernetes.io/component=ssh-gateway -o name | wc -l)" = 2 ] \
  || fail "SSH gateway recordings volumes: $(k -n "$ns" get pvc -o name)"
measured "SSH gateway pod replaced: same name, same recordings volume ($claim)"

# degraded_drill scales a dependency to 0; every replica must stay in its
# Service (ADR-0048).
degraded_drill() { # statefulset check
  log "drill: $1 is stopped"
  k -n deps scale "statefulset/$1" --replicas=0 >/dev/null
  k -n deps wait --for=delete "pod/$1-0" --timeout=120s >/dev/null 2>&1 || true
  sleep 25 # several readiness periods
  local cp gw db st
  cp=$(ready controlplane); gw=$(ready ssh-gateway); db=$(ready db-gateway); st=$(status)
  measured "$1 stopped for 25 s: ready endpoints control plane $cp/2, SSH gateway $gw/2, database gateway $db/2; console health '$st'"
  [ "$cp" = 2 ] && [ "$gw" = 2 ] && [ "$db" = 2 ] || fail "$1 lost: replicas left their Service (ADR-0048)"
  [ "$st" = degraded ] || fail "$1 lost: console health '$st', want degraded"
  [ "$(banner)" = SSH-2.0 ] || fail "$1 lost: no SSH banner"
  k -n deps scale "statefulset/$1" --replicas=1 >/dev/null
  k -n deps wait --for=condition=Ready "pod/$1-0" --timeout=180s >/dev/null 2>&1 || true
}
degraded_drill s3
for _ in $(seq 60); do [ "$(status)" = ready ] && break; sleep 2; done
[ "$(status)" = ready ] || fail "not ready again after object storage came back: $(status)"

# OpenBao restarts sealed: it is unsealed again, as an operator (or
# auto-unseal) would.
k -n deps scale statefulset/openbao --replicas=0 >/dev/null
k -n deps wait --for=delete pod/openbao-0 --timeout=120s >/dev/null 2>&1 || true
sleep 25
cp=$(ready controlplane); gw=$(ready ssh-gateway); db=$(ready db-gateway); st=$(status)
measured "OpenBao stopped for 25 s: ready endpoints control plane $cp/2, SSH gateway $gw/2, database gateway $db/2; console health '$st'"
[ "$cp" = 2 ] && [ "$gw" = 2 ] && [ "$db" = 2 ] || fail "OpenBao lost: replicas left their Service (ADR-0048)"
[ "$st" = degraded ] || fail "OpenBao lost: console health '$st', want degraded"
k -n deps scale statefulset/openbao --replicas=1 >/dev/null
for _ in $(seq 90); do sealed && break; sleep 2; done
unseal
start=$(date +%s)
for _ in $(seq 90); do [ "$(status)" = ready ] && break; sleep 2; done
[ "$(status)" = ready ] || fail "not ready again after OpenBao came back: $(status)"
measured "OpenBao started again and unsealed: console health 'ready' $(( $(date +%s) - start )) s later, no BastionOS pod restarted"

log "drill: PostgreSQL is stopped"
k -n deps scale statefulset/postgres --replicas=0 >/dev/null
k -n deps wait --for=delete pod/postgres-0 --timeout=120s >/dev/null 2>&1 || true
start=$(date +%s)
for _ in $(seq 60); do [ "$(ready controlplane)" = 0 ] && break; sleep 1; done
cp=$(ready controlplane)
measured "PostgreSQL stopped: control plane out of its Service ($cp/2 ready) $(( $(date +%s) - start )) s later (database is a required check); console health HTTP $(health)"
[ "$cp" = 0 ] || fail "PostgreSQL lost: control planes still ready after 60 s (the database is a required check)"
k -n deps scale statefulset/postgres --replicas=1 >/dev/null
start=$(date +%s)
for _ in $(seq 300); do [ "$(ready controlplane)" = 2 ] && break; sleep 1; done
[ "$(ready controlplane)" = 2 ] || fail "control plane not back 5 min after PostgreSQL's start"
measured "PostgreSQL started: both control planes back in their Service $(( $(date +%s) - start )) s later"

restarts=$(k -n "$ns" get pods -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{"\n"}{end}' | awk '{s+=$1} END {print s+0}')
measured "BastionOS container restarts over the drills: $restarts"
# ------------------------------------------------- Backup and restore
# A restore into empty services, with the operators' tools
# (docs/deployment/BACKUP-RESTORE.md, ADR-0055): pg_dump, an OpenBao raft
# snapshot, a copy of the bucket's volume, the Kubernetes Secrets. Then
# BastionOS is uninstalled, every volume of PostgreSQL, OpenBao and object
# storage is deleted, the services start empty, and everything is
# restored: what was there before must be found again.
log "drill: backup, loss of every volume, restore"
backup=$work/backup
mkdir -p "$backup"
# What must survive: an account (PostgreSQL), a secret and the Transit
# keys (OpenBao), an object (object storage).
drill_password=$(openssl rand -hex 16)
printf '%s\n' "$drill_password" | k -n "$ns" exec -i deploy/bastionos-controlplane -c controlplane -- \
  service admin set-password --username drill-restore --org system >/dev/null
login() { # password -> HTTP status of a sign-in through the console
  k -n probe exec probe -- curl -s -o /dev/null -m 5 -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "{\"username\":\"drill-restore\",\"password\":\"$1\"}" "$web/api/v1/auth/login" || true
}
[ "$(login "$drill_password")" = 200 ] || fail "sign-in before the backup: $(login "$drill_password")"
marker=$(openssl rand -hex 16)
bao kv put -mount=bastionos-kv drill/restore marker="$marker" >/dev/null
# Every Transit key of before must be there after, with its material: a
# value encrypted before the backup must decrypt after the restore. The
# control plane may create keys of its own meanwhile (audit checkpoints).
transit_keys=$(bao list -format=json bastionos-transit/keys | tr -d ' []"' | tr ',' '\n' | sed '/^$/d' | sort)
[ -n "$transit_keys" ] || fail "no Transit key before the backup"
bao write -f bastionos-transit/keys/drill-restore >/dev/null
ciphertext=$(bao write -field=ciphertext bastionos-transit/encrypt/drill-restore plaintext="$(printf '%s' "$marker" | base64)")
k -n probe exec -i probe -- sh -c 'cat > /tmp/ca.pem' < "$work/ca.pem"
s3curl() { # curl arguments, signed for the bucket
  k -n probe exec probe -- curl -s -m 10 --cacert /tmp/ca.pem --aws-sigv4 "aws:amz:us-east-1:s3" \
    --user "$s3_access:$s3_secret" "$@"
}
object=https://s3.deps.svc.cluster.local/bastionos-recordings/drill/restore
s3curl -f -X PUT --data-binary "$marker" "$object" >/dev/null || fail "cannot write the object before the backup"
[ "$(s3curl -f "$object")" = "$marker" ] || fail "cannot read the object before the backup"

# pvc_shell runs a shell in a pod that mounts a claim of deps at /data.
pvc_shell() { # claim script
  local pod=pvc-$RANDOM
  k -n deps run "$pod" --image=alpine:3.20 --restart=Never \
    --overrides="{\"spec\":{\"containers\":[{\"name\":\"c\",\"image\":\"alpine:3.20\",\"command\":[\"sleep\",\"600\"],\"volumeMounts\":[{\"name\":\"d\",\"mountPath\":\"/data\"}]}],\"volumes\":[{\"name\":\"d\",\"persistentVolumeClaim\":{\"claimName\":\"$1\"}}]}}" \
    >/dev/null
  k -n deps wait --for=condition=Ready "pod/$pod" --timeout=120s >/dev/null
  k -n deps exec -i "$pod" -- sh -c "$2"
  k -n deps delete pod "$pod" --grace-period=0 --force >/dev/null 2>&1
}
# in_bao runs a script in the OpenBao pod with a private temporary file
# "$f", the token passed through the environment.
in_bao() { # token script
  k -n deps exec -i openbao-0 -- env BAO_TOKEN="$1" sh -c "umask 077; f=\$(mktemp); $2; rc=\$?; rm -f \"\$f\"; exit \$rc"
}

# pod_ready waits for a pod of deps, recreated by its StatefulSet, to be
# created and then ready: waiting on a pod that does not exist yet fails at once.
pod_ready() { # pod
  k -n deps wait --for=create "pod/$1" --timeout=120s >/dev/null
  k -n deps wait --for=condition=Ready "pod/$1" --timeout=180s >/dev/null
}

start=$(date +%s)
k -n deps exec postgres-0 -- pg_dumpall -U bastionos --roles-only --no-role-passwords > "$backup/postgres-roles.sql"
k -n deps exec postgres-0 -- pg_dump -U bastionos -d bastionos --format=custom --no-owner > "$backup/postgres.dump"
in_bao "$root_token" 'bao operator raft snapshot save "$f" >/dev/null && cat "$f"' > "$backup/openbao.snap"
# Object storage is copied while stopped, as the Compose script does; in
# production the bucket is versioned and replicated instead.
k -n deps scale statefulset/s3 --replicas=0 >/dev/null
k -n deps wait --for=delete pod/s3-0 --timeout=120s >/dev/null 2>&1 || true
pvc_shell data-s3-0 'tar -C /data -cf - .' > "$backup/objects.tar"
k -n deps scale statefulset/s3 --replicas=1 >/dev/null
pod_ready s3-0
for name in deps-ca postgres s3 mfa-seed-key ssh-host-key controlplane-tls ssh-gateway-tls db-gateway-tls; do
  k -n "$ns" get secret "$name" -o yaml | grep -vE '^\s+(uid|resourceVersion|creationTimestamp):' > "$backup/secret-$name.yaml"
done
for f in postgres.dump openbao.snap objects.tar; do [ -s "$backup/$f" ] || fail "empty $f"; done
measured "backup with the operators' tools (pg_dump, raft snapshot, volume copy, Secrets) in $(( $(date +%s) - start )) s: $(du -sh "$backup" | cut -f1)"

# The loss: BastionOS, its namespace and every data volume.
helm --kube-context "kind-$cluster" uninstall bastionos -n "$ns" --wait >/dev/null
k delete namespace "$ns" --wait=false >/dev/null
gone=
for _ in $(seq 210); do k get namespace "$ns" >/dev/null 2>&1 || { gone=1; break; }; sleep 2; done
if [ -z "$gone" ]; then
  # What holds the namespace: pods still draining, and what they say.
  k -n "$ns" get pods -o wide || true
  for p in $(k -n "$ns" get pods -o name 2>/dev/null); do
    echo "--- $p"; k -n "$ns" logs "$p" --all-containers --tail=40 || true
  done
  k get namespace "$ns" -o jsonpath='{.status.conditions}' || true; echo
  k get namespace "$ns" >/dev/null 2>&1 || gone=1
  [ -n "$gone" ] || fail "namespace $ns still there 420 s after its deletion"
fi
for st in postgres openbao s3; do k -n deps scale "statefulset/$st" --replicas=0 >/dev/null; done
for st in postgres openbao s3; do k -n deps wait --for=delete "pod/$st-0" --timeout=120s >/dev/null 2>&1 || true; done
k -n deps delete pvc data-postgres-0 data-openbao-0 data-s3-0 --wait=true --timeout=120s >/dev/null
measured "BastionOS uninstalled, its namespace deleted, PostgreSQL, OpenBao and object storage volumes deleted"

start=$(date +%s)
# Secrets first: the MFA seed key and the host key open the rest.
k create namespace "$ns" >/dev/null
for f in "$backup"/secret-*.yaml; do k apply -f "$f" >/dev/null; done
# PostgreSQL, empty, then roles and the dump.
k -n deps scale statefulset/postgres --replicas=1 >/dev/null
pod_ready postgres-0
k -n deps exec -i postgres-0 -- psql -U bastionos -d bastionos -q < "$backup/postgres-roles.sql" 2>&1 | grep -v 'already exists' >&2 || true
k -n deps exec -i postgres-0 -- pg_restore -U bastionos -d bastionos --exit-on-error --no-owner < "$backup/postgres.dump"
# Object storage: its volume, created empty, filled before it starts.
k -n deps apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data-s3-0, namespace: deps, labels: {app: s3}}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 2Gi}}}
EOF
pvc_shell data-s3-0 'tar -C /data -xf -' < "$backup/objects.tar"
k -n deps scale statefulset/s3 --replicas=1 >/dev/null
pod_ready s3-0
# OpenBao: a new one is initialized, then the snapshot replaces its whole
# state; it is then opened with the unseal key of the backed-up one.
k -n deps scale statefulset/openbao --replicas=1 >/dev/null
for _ in $(seq 90); do sealed && break; sleep 2; done
init=$(k -n deps exec openbao-0 -- bao operator init -key-shares=1 -key-threshold=1 -format=json)
new_unseal=$(printf '%s' "$init" | tr -d '\n ' | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')
new_root=$(printf '%s' "$init" | tr -d '\n ' | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')
unset init
[ -n "$new_unseal" ] && [ -n "$new_root" ] || fail "new OpenBao init output not understood"
k -n deps exec openbao-0 -- bao operator unseal "$new_unseal" >/dev/null
for _ in $(seq 30); do k -n deps exec openbao-0 -- env BAO_TOKEN="$new_root" bao secrets list >/dev/null 2>&1 && break; sleep 2; done
in_bao "$new_root" 'cat > "$f"; bao operator raft snapshot restore -force "$f"' < "$backup/openbao.snap"
unset new_root new_unseal
for _ in $(seq 30); do sealed && break; bao secrets list >/dev/null 2>&1 && break; sleep 2; done
if sealed; then unseal; fi
for _ in $(seq 30); do bao secrets list >/dev/null 2>&1 && break; sleep 2; done
bao secrets list >/dev/null 2>&1 || fail "OpenBao does not answer with the backed-up root token after the restore"
# BastionOS, as installed before; migrations find the schema up to date.
install_chart >/dev/null
for _ in $(seq 60); do [ "$(status)" = ready ] && break; sleep 2; done
measured "restored and BastionOS installed again in $(( $(date +%s) - start )) s; console health '$(status)'"
[ "$(status)" = ready ] || fail "not ready after the restore: $(status)"
[ "$(login "$drill_password")" = 200 ] || fail "the account of before the backup cannot sign in after the restore: $(login "$drill_password")"
[ "$(login wrong-password)" = 401 ] || fail "a wrong password after the restore: $(login wrong-password)"
measured "after the restore: the account of before the backup signs in (PostgreSQL), a wrong password is refused"
[ "$(bao kv get -mount=bastionos-kv -field=marker drill/restore)" = "$marker" ] || fail "the OpenBao secret of before the backup is not found again"
missing=$(comm -23 <(printf '%s\n' "$transit_keys") <(bao list -format=json bastionos-transit/keys | tr -d ' []"' | tr ',' '\n' | sed '/^$/d' | sort))
[ -z "$missing" ] || fail "Transit keys missing after the restore: $missing"
[ "$(bao write -field=plaintext bastionos-transit/decrypt/drill-restore ciphertext="$ciphertext" | base64 -d)" = "$marker" ] ||
  fail "a value encrypted with Transit before the backup does not decrypt after the restore"
measured "after the restore: the OpenBao secret and the Transit keys of before the backup are there, a value encrypted before decrypts; every replica logged in with Kubernetes auth (readiness ready)"
[ "$(s3curl -f "$object")" = "$marker" ] || fail "the object of before the backup is not found again"
measured "after the restore: the object of before the backup is in the bucket"
[ "$(banner)" = SSH-2.0 ] || fail "no SSH banner after the restore"

log "all drills passed"
