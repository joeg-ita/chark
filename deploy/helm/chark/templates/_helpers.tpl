{{- define "chark.fullname" -}}
{{- if contains .Chart.Name .Release.Name }}{{ .Release.Name | trunc 53 | trimSuffix "-" }}{{ else }}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 53 | trimSuffix "-" }}{{ end }}
{{- end }}

{{- define "chark.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "chark.labels" -}}
{{ include "chark.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "chark.config" -}}
{{- $set := dict "listen" ":8080" "data_dir" "/var/lib/chark" "metrics_listen" (ternary ":9090" "" .Values.metrics.enabled) }}
{{- if .Values.secretKeys.secretsKey }}{{ $_ := set $set "secrets_key_file" "/etc/chark/secrets/secrets-key" }}{{ end }}
{{- mergeOverwrite (deepCopy .Values.config) $set | toYaml }}
{{- end }}
