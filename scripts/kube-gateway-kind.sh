#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# kubectl through the Kubernetes gateway (ADR-0072) against a real API
# server: a kind cluster's, with a service account allowed to read pods and
# exec into them in one namespace. The gateway runs in the Go test
# TestRealCluster (services/db-gateway/internal/kube), with the account's
# token and the cluster's authority, and the real kubectl as its client:
# reads, exec, a refused exec, refused impersonation and port-forward, and
# what the cluster's RBAC refuses.
#
#   KIND_CLUSTER=bastionos-ha ./scripts/kube-gateway-kind.sh
#
# It uses an existing cluster (the HA drills' with KEEP_CLUSTER=1), or
# creates one when KIND_CLUSTER does not exist, deleted at the end.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cluster=${KIND_CLUSTER:-bastionos-kgw}
ns=kgw
created=0
k() { kubectl --context "kind-$cluster" "$@"; }
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }

cleanup() {
  status=$?
  k delete namespace "$ns" --wait=false >/dev/null 2>&1 || true
  if [ "$created" = 1 ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  exit "$status"
}
trap cleanup EXIT

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  log "creating the kind cluster $cluster"
  kind create cluster --name "$cluster" --wait 120s >/dev/null
  created=1
fi

log "a service account that may read pods and exec into them in $ns"
k create namespace "$ns" >/dev/null
k -n "$ns" create serviceaccount bastionos-ci >/dev/null
k -n "$ns" create role pods --verb=get,list,watch --resource=pods >/dev/null
k -n "$ns" create role exec --verb=create,get --resource=pods/exec >/dev/null
k -n "$ns" create rolebinding pods --role=pods --serviceaccount="$ns:bastionos-ci" >/dev/null
k -n "$ns" create rolebinding exec --role=exec --serviceaccount="$ns:bastionos-ci" >/dev/null
k -n "$ns" run shell --image=alpine:3.20 --restart=Never --command -- sleep 3600 >/dev/null
k -n "$ns" wait --for=condition=Ready pod/shell --timeout=180s >/dev/null

server=$(k config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}')
BASTION_TEST_KUBE_SERVER=$server \
BASTION_TEST_KUBE_TOKEN=$(k -n "$ns" create token bastionos-ci --duration=1h) \
BASTION_TEST_KUBE_CA=$(k config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d) \
BASTION_TEST_KUBE_NAMESPACE=$ns \
BASTION_TEST_KUBE_POD=shell \
  go -C "$root/services/db-gateway" test ./internal/kube -run TestRealCluster -count=1 -v
log "kubectl through the gateway: passed"
