{{- define "sbominator.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "sbominator.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "sbominator.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "sbominator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels for one component: api, web, worker, migrate, backup. */}}
{{- define "sbominator.selector" -}}
app.kubernetes.io/name: {{ include "sbominator.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "sbominator.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{- define "sbominator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{ .Values.serviceAccount.name | default (include "sbominator.fullname" .) }}
{{- else -}}
{{ .Values.serviceAccount.name | default "default" }}
{{- end -}}
{{- end -}}

{{- define "sbominator.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{ .Values.secrets.existingSecret }}
{{- else if .Values.secrets.create -}}
{{ include "sbominator.fullname" . }}
{{- else -}}
{{ fail "Set secrets.existingSecret to a Secret with SBOMINATOR_DATABASE_URL and SBOMINATOR_SECRET_KEY, or secrets.create=true with secrets.values" }}
{{- end -}}
{{- end -}}

{{/* Environment shared by every container; .pool is the component's settings (dbPoolSize, dbMaxOverflow). */}}
{{- define "sbominator.env" -}}
- name: SBOMINATOR_INGEST
  value: queue
- name: SBOMINATOR_EMBEDDED_WORKER
  value: "false"
{{- with .pool }}
- name: SBOMINATOR_DB_POOL_SIZE
  value: {{ .dbPoolSize | quote }}
- name: SBOMINATOR_DB_MAX_OVERFLOW
  value: {{ .dbMaxOverflow | quote }}
{{- end }}
{{- range $k, $v := .root.Values.env }}
- name: {{ $k }}
  value: {{ $v | toString | quote }}
{{- end }}
{{- end -}}

{{- define "sbominator.volumeMounts" -}}
- name: secrets
  mountPath: /run/secrets
  readOnly: true
- name: tmp
  mountPath: /tmp
{{- if .Values.config }}
- name: config
  mountPath: /etc/sbominator
  readOnly: true
{{- end }}
{{- end -}}

{{- define "sbominator.volumes" -}}
- name: secrets
  secret:
    secretName: {{ include "sbominator.secretName" . }}
- name: tmp
  emptyDir: {}
{{- if .Values.config }}
- name: config
  configMap:
    name: {{ include "sbominator.fullname" . }}
{{- end }}
{{- end -}}

{{/* Pod-level settings shared by every pod. */}}
{{- define "sbominator.podSpec" -}}
serviceAccountName: {{ include "sbominator.serviceAccountName" . }}
automountServiceAccountToken: false
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  {{- toYaml .Values.podSecurityContext | nindent 2 }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Annotations that restart pods when the settings change. */}}
{{- define "sbominator.podAnnotations" -}}
checksum/config: {{ printf "%s%s" (toYaml .Values.env) .Values.config | sha256sum }}
{{- if .Values.secrets.create }}
checksum/secret: {{ toYaml .Values.secrets.values | sha256sum }}
{{- end }}
{{- with .Values.podAnnotations }}
{{ toYaml . }}
{{- end }}
{{- end -}}
