{{/* Common labels. */}}
{{- define "pf.labels" -}}
app.kubernetes.io/part-of: parallelf
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/instance: {{ .Release.Name }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{/* Image reference for one of the platform images. */}}
{{- define "pf.image" -}}
{{- $root := index . 0 -}}{{- $name := index . 1 -}}
{{ $root.Values.image.registry }}/{{ $name }}:{{ $root.Values.image.tag | default $root.Chart.AppVersion }}
{{- end }}

{{- define "pf.issuer" -}}
{{ trimSuffix "/" .Values.publicUrls.keycloak }}/realms/parallelf
{{- end }}

{{/* Pod and container security contexts that the "restricted" Pod Security Standard admits. */}}
{{- define "pf.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ . }}
runAsGroup: {{ . }}
fsGroup: {{ . }}
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "pf.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: {{ . }}
capabilities:
  drop: [ALL]
{{- end }}

{{/* One env entry per Secret key; a trailing "?" marks a key that may be absent. */}}
{{- define "pf.secretEnv" -}}
{{- $secret := index . 0 -}}
{{- range $entry := index . 1 }}
{{- $key := trimSuffix "?" $entry }}
- name: {{ $key }}
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $key }}
      {{- if hasSuffix "?" $entry }}
      optional: true
      {{- end }}
{{- end }}
{{- end }}

{{/*
The platform services. env values may refer to secretEnv variables with
$(NAME); Kubernetes expands them because secretEnv entries come first.
*/}}
{{- define "pf.services" -}}
core:
  port: 9001
  postgres: true
  secretEnv: [PF_CORE_DB_PASSWORD]
  env:
    PF_HTTP_ADDR: ":9001"
    PF_DATABASE_URL: postgres://pf_core:$(PF_CORE_DB_PASSWORD)@postgres:5432/parallelf?sslmode=disable
  ingressFrom: [gateway, cloud]
cloud:
  binary: pf-cloudd
  port: 9002
  agentPort: 9102
  postgres: true
  secretEnv: [PF_CLOUD_DB_PASSWORD, PF_CLOUD_JOIN_TOKEN]
  env:
    PF_HTTP_ADDR: ":9002"
    PF_AGENT_ADDR: ":9102"
    PF_DATABASE_URL: postgres://pf_cloud:$(PF_CLOUD_DB_PASSWORD)@postgres:5432/parallelf?sslmode=disable
    PF_CORE_URL: http://core:9001
  ingressFrom: [gateway, lab, ai]
vpn:
  binary: pf-vpnd
  port: 9003
  agentPort: 9103
  postgres: true
  secretEnv: [PF_VPN_DB_PASSWORD, PF_VPN_JOIN_TOKEN, "PF_VPN_PSK_KEY?"]
  env:
    PF_HTTP_ADDR: ":9003"
    PF_AGENT_ADDR: ":9103"
    PF_DATABASE_URL: postgres://pf_vpn:$(PF_VPN_DB_PASSWORD)@postgres:5432/parallelf?sslmode=disable
    PF_VPN_MAX_AUTH_AGE: 15m
    PF_VPN_STEP_UP_EXEMPT_CLIENTS: parallelf-dev-cli
  ingressFrom: [gateway]
netguard:
  binary: pf-netguardd
  port: 9004
  agentPort: 9104
  postgres: true
  secretEnv: [PF_NETGUARD_DB_PASSWORD, PF_NG_JOIN_TOKEN, PF_NG_SCOPE_SIGNING_KEY]
  env:
    PF_HTTP_ADDR: ":9004"
    PF_SENSOR_ADDR: ":9104"
    PF_DATABASE_URL: postgres://pf_netguard:$(PF_NETGUARD_DB_PASSWORD)@postgres:5432/parallelf?sslmode=disable
    PF_NG_MAX_AUTH_AGE: 15m
    PF_NG_STEP_UP_EXEMPT_CLIENTS: parallelf-dev-cli
  ingressFrom: [gateway, lab, ai]
lab:
  binary: pf-labd
  port: 9005
  postgres: true
  secretEnv: [PF_LAB_DB_PASSWORD, PF_LABD_CLIENT_SECRET]
  env:
    PF_HTTP_ADDR: ":9005"
    PF_DATABASE_URL: postgres://pf_lab:$(PF_LAB_DB_PASSWORD)@postgres:5432/parallelf?sslmode=disable
    PF_LAB_TOKEN_URL: http://keycloak:8080/realms/parallelf/protocol/openid-connect/token
    PF_LAB_CLIENT_SECRET: $(PF_LABD_CLIENT_SECRET)
    PF_LAB_CLOUD_URL: http://cloud:9002
    PF_LAB_NETGUARD_URL: http://netguard:9004
    PF_LAB_TARGETS_DIR: /lab/targets
  ingressFrom: [gateway]
ai:
  image: ai
  port: 9006
  metricsPort: 9006
  uid: 10001
  postgres: true
  secretEnv: [PF_AI_DB_PASSWORD, PF_AID_CLIENT_SECRET, "PF_ANTHROPIC_API_KEY?"]
  env:
    PF_HTTP_PORT: "9006"
    PF_DATABASE_URL: postgres://pf_ai:$(PF_AI_DB_PASSWORD)@postgres:5432/parallelf
    PF_TOKEN_URL: http://keycloak:8080/realms/parallelf/protocol/openid-connect/token
    PF_CLIENT_ID: parallelf-aid
    PF_CLIENT_SECRET: $(PF_AID_CLIENT_SECRET)
    PF_NETGUARD_URL: http://netguard:9004
    PF_CLOUD_URL: http://cloud:9002
  ingressFrom: [gateway]
gateway:
  port: 8000
  env:
    PF_HTTP_ADDR: ":8000"
    PF_UPSTREAM_CORE_URL: http://core:9001
    PF_UPSTREAM_CLOUD_URL: http://cloud:9002
    PF_UPSTREAM_VPN_URL: http://vpn:9003
    PF_UPSTREAM_NETGUARD_URL: http://netguard:9004
    PF_UPSTREAM_LAB_URL: http://lab:9005
    PF_UPSTREAM_AI_URL: http://ai:9006
  ingressFrom: [any]
{{- end }}

{{/* Highest migration version shipped for a service (files/migrations/<svc>/NNNN_name.up.sql). */}}
{{- define "pf.latestMigration" -}}
{{- $root := index . 0 -}}{{- $svc := index . 1 -}}
{{- $max := 0 -}}
{{- range $path, $_ := $root.Files.Glob (printf "files/migrations/%s/*.up.sql" $svc) -}}
{{- $v := base $path | splitList "_" | first | atoi -}}
{{- if gt $v $max }}{{ $max = $v }}{{ end -}}
{{- end -}}
{{ $max }}
{{- end }}

{{/* Init container: waits until PostgreSQL answers, or (with a service) until its schema is migrated. */}}
{{- define "pf.waitForDatabase" -}}
{{- $root := index . 0 -}}{{- $svc := index . 1 -}}
- name: wait-for-database
  image: {{ $root.Values.postgres.image }}
  securityContext:
    runAsUser: 70
    runAsGroup: 70
    {{- include "pf.containerSecurity" true | nindent 4 }}
  {{- if $svc }}
  env:
    {{- include "pf.secretEnv" (list $root.Values.secretName (list (printf "PF_%s_OWNER_DB_PASSWORD" (upper $svc)))) | nindent 4 }}
    - { name: PGPASSWORD, value: "$(PF_{{ upper $svc }}_OWNER_DB_PASSWORD)" }
  command:
    - sh
    - -c
    - |
      until [ "$(psql -h postgres -U pf_{{ $svc }}_owner -d parallelf -tAc 'SELECT version FROM {{ $svc }}.schema_migrations WHERE NOT dirty' 2>/dev/null)" = "{{ include "pf.latestMigration" (list $root $svc) }}" ]; do
        echo "waiting for the {{ $svc }} schema at version {{ include "pf.latestMigration" (list $root $svc) }}"; sleep 3
      done
  {{- else }}
  command: [sh, -c, "until pg_isready -h postgres -U postgres; do sleep 2; done"]
  {{- end }}
  resources:
    {{- toYaml $root.Values.resources.default | nindent 4 }}
{{- end }}
