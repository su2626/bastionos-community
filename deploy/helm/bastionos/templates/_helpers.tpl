{{- define "bastionos.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "bastionos.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "bastionos.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/part-of: bastionos
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Labels for resources that do not also carry selector labels. */}}
{{- define "bastionos.metaLabels" -}}
{{ include "bastionos.labels" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Selector labels for a component. Usage: include "bastionos.selector" (list $ "controlplane") */}}
{{- define "bastionos.selector" -}}
{{- $root := index . 0 -}}
app.kubernetes.io/name: {{ include "bastionos.name" $root }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "bastionos.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "bastionos.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Image reference. Usage: include "bastionos.image" (list $ .Values.controlplane.image) */}}
{{- define "bastionos.image" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- printf "%s/%s:%s" $root.Values.global.imageRegistry $img.repository (default $root.Chart.AppVersion $img.tag) -}}
{{- end -}}

{{/* Comma-separated name=host:port list for BASTION_DEPENDENCIES. */}}
{{- define "bastionos.tcpDependencies" -}}
{{- $deps := list -}}
{{- /* postgres has a protocol-level "database" check instead. */ -}}
{{- range $name := list "valkey" "nats" "s3" -}}
{{- $svc := index $.Values.externalServices $name -}}
{{- if $svc.host -}}
{{- $deps = append $deps (printf "%s=%s:%v" $name $svc.host $svc.port) -}}
{{- end -}}
{{- end -}}
{{- join "," $deps -}}
{{- end -}}

{{/*
Database environment. Usage: include "bastionos.databaseEnv" (list $ user passwordSecret [database])
The password is mounted as a file (BASTION_*_FILE), never as an env value.
The database defaults to externalServices.postgres.database; a premium
module names its own.
*/}}
{{- define "bastionos.databaseEnv" -}}
{{- $root := index . 0 -}}
{{- $user := index . 1 -}}
{{- $pwd := index . 2 -}}
{{- $pg := $root.Values.externalServices.postgres -}}
{{- $db := $pg.database -}}
{{- if gt (len .) 3 -}}
{{- $db = index . 3 -}}
{{- end -}}
{{- $url := printf "postgres://%s@%s:%v/%s?sslmode=%s" $user $pg.host $pg.port $db $pg.sslMode -}}
{{- if $pg.caSecret.name -}}
{{- $url = printf "%s&sslrootcert=/etc/bastionos/postgres-ca/ca.pem" $url -}}
{{- end -}}
- name: BASTION_DATABASE_URL
  value: {{ $url | quote }}
{{- if $pwd.name }}
- name: BASTION_DATABASE_PASSWORD_FILE
  value: /etc/bastionos/postgres-password/password
{{- end }}
{{- end -}}

{{/* Database volume mounts. Usage: include "bastionos.databaseMounts" (list $ passwordSecret) */}}
{{- define "bastionos.databaseMounts" -}}
{{- $root := index . 0 -}}
{{- $pwd := index . 1 -}}
{{- if $root.Values.externalServices.postgres.caSecret.name }}
- name: postgres-ca
  mountPath: /etc/bastionos/postgres-ca
  readOnly: true
{{- end }}
{{- if $pwd.name }}
- name: postgres-password
  mountPath: /etc/bastionos/postgres-password
  readOnly: true
{{- end }}
{{- end -}}

{{/* Database volumes. Usage: include "bastionos.databaseVolumes" (list $ passwordSecret) */}}
{{- define "bastionos.databaseVolumes" -}}
{{- $root := index . 0 -}}
{{- $pwd := index . 1 -}}
{{- with $root.Values.externalServices.postgres.caSecret }}
{{- if .name }}
- name: postgres-ca
  secret:
    secretName: {{ .name }}
    items:
      - key: {{ .key }}
        path: ca.pem
{{- end }}
{{- end }}
{{- if $pwd.name }}
- name: postgres-password
  secret:
    secretName: {{ $pwd.name }}
    defaultMode: 0440
    items:
      - key: {{ $pwd.key }}
        path: password
{{- end }}
{{- end -}}

{{/* Object storage environment (session recordings). Usage: include "bastionos.s3Env" $ */}}
{{- define "bastionos.s3Env" -}}
{{- $s3 := .Values.externalServices.s3 -}}
{{- if $s3.bucket }}
{{- if not $s3.credentialsSecret.name }}
{{- fail "externalServices.s3.credentialsSecret.name is required with externalServices.s3.bucket" }}
{{- end }}
- name: BASTION_S3_BUCKET
  value: {{ $s3.bucket | quote }}
{{- with $s3.endpoint }}
- name: BASTION_S3_ENDPOINT
  value: {{ . | quote }}
{{- end }}
- name: BASTION_S3_REGION
  value: {{ $s3.region | quote }}
{{- with $s3.prefix }}
- name: BASTION_S3_PREFIX
  value: {{ . | quote }}
{{- end }}
- name: BASTION_S3_PATH_STYLE
  value: {{ $s3.pathStyle | quote }}
{{- if $s3.caSecret.name }}
- name: BASTION_S3_CA_FILE
  value: /etc/bastionos/s3-ca/ca.pem
{{- end }}
- name: BASTION_S3_ACCESS_KEY_FILE
  value: /etc/bastionos/s3/access-key
- name: BASTION_S3_SECRET_KEY_FILE
  value: /etc/bastionos/s3/secret-key
{{- end }}
{{- end -}}

{{/* Object storage volume mounts. Usage: include "bastionos.s3Mounts" $ */}}
{{- define "bastionos.s3Mounts" -}}
{{- $s3 := .Values.externalServices.s3 -}}
{{- if $s3.bucket }}
- name: s3-credentials
  mountPath: /etc/bastionos/s3
  readOnly: true
{{- if $s3.caSecret.name }}
- name: s3-ca
  mountPath: /etc/bastionos/s3-ca
  readOnly: true
{{- end }}
{{- end }}
{{- end -}}

{{/* Object storage volumes. Usage: include "bastionos.s3Volumes" $ */}}
{{- define "bastionos.s3Volumes" -}}
{{- $s3 := .Values.externalServices.s3 -}}
{{- if $s3.bucket }}
- name: s3-credentials
  secret:
    secretName: {{ $s3.credentialsSecret.name }}
    defaultMode: 0440
    items:
      - key: {{ $s3.credentialsSecret.accessKeyKey }}
        path: access-key
      - key: {{ $s3.credentialsSecret.secretKeyKey }}
        path: secret-key
{{- if $s3.caSecret.name }}
- name: s3-ca
  secret:
    secretName: {{ $s3.caSecret.name }}
    items:
      - key: {{ $s3.caSecret.key }}
        path: ca.pem
{{- end }}
{{- end }}
{{- end -}}

{{/*
Service account of a component. With serviceAccount.create, each component
gets its own account so that OpenBao Kubernetes auth can bind one role per
component (a gateway cannot log in as the control plane).
Usage: include "bastionos.componentServiceAccount" (list $ "controlplane")
*/}}
{{- define "bastionos.componentServiceAccount" -}}
{{- $root := index . 0 -}}
{{- if $root.Values.serviceAccount.create -}}
{{- printf "%s-%s" (include "bastionos.fullname" $root) (index . 1) | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- default "default" $root.Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
NetworkPolicy ingress rule for the metrics port: Prometheus namespaces only.
*/}}
{{- define "bastionos.metricsIngress" -}}
{{- if .Values.observability.metrics.enabled -}}
- from:
    - namespaceSelector:
        matchLabels:
          {{- toYaml .Values.observability.metrics.scraperNamespaceSelector | nindent 10 }}
  ports:
    - port: metrics
{{- end -}}
{{- end }}

{{/*
Premium modules (ADR-0075): id -> key under premiumModules, as
JSON. Usage: fromJson (include "bastionos.premiumModuleKeys" .)
*/}}
{{- define "bastionos.premiumModuleKeys" -}}
{{- dict "access-workflow" "accessWorkflow" "secrets-autopilot" "secretsAutopilot" "infrastructure-discovery" "infrastructureDiscovery" "compliance-center" "complianceCenter" "operations-ha" "operationsHA" "security-intelligence" "securityIntelligence" | toJson -}}
{{- end -}}

{{/* Enabled premium modules, as a comma-separated list of ids (sorted). */}}
{{- define "bastionos.premiumModulesEnabled" -}}
{{- $ids := list -}}
{{- range $id, $key := fromJson (include "bastionos.premiumModuleKeys" .) -}}
{{- if (index $.Values.premiumModules $key).enabled -}}
{{- $ids = append $ids $id -}}
{{- end -}}
{{- end -}}
{{- join "," $ids -}}
{{- end -}}

{{/* BASTION_MODULE_URLS of the control plane: id=https://<service>:8443. */}}
{{- define "bastionos.moduleURLs" -}}
{{- $fullname := include "bastionos.fullname" . -}}
{{- $urls := list -}}
{{- range $id := splitList "," (include "bastionos.premiumModulesEnabled" .) -}}
{{- if $id -}}
{{- $urls = append $urls (printf "%s=https://%s-%s:8443" $id $fullname $id) -}}
{{- end -}}
{{- end -}}
{{- join "," $urls -}}
{{- end -}}
