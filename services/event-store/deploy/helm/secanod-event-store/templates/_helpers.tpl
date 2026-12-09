{{- define "secanod-event-store.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "secanod-event-store.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "secanod-event-store.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" -}}
{{- end -}}

{{- define "secanod-event-store.labels" -}}
helm.sh/chart: {{ include "secanod-event-store.chart" . }}
app.kubernetes.io/name: {{ include "secanod-event-store.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "secanod-event-store.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secanod-event-store.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "secanod-event-store.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "secanod-event-store.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "secanod-event-store.questdbName" -}}
{{- printf "%s-questdb" (include "secanod-event-store.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "secanod-event-store.redpandaName" -}}
{{- printf "%s-redpanda" (include "secanod-event-store.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "secanod-event-store.apiName" -}}
{{- printf "%s-api" (include "secanod-event-store.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "secanod-event-store.ingestName" -}}
{{- printf "%s-ingest" (include "secanod-event-store.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "secanod-event-store.questdbUrl" -}}
{{- default (printf "http://%s:9000" (include "secanod-event-store.questdbName" .)) .Values.config.questdbUrl -}}
{{- end -}}

{{- define "secanod-event-store.kafkaBootstrap" -}}
{{- default (printf "%s:9092" (include "secanod-event-store.redpandaName" .)) .Values.config.kafkaBootstrapServers -}}
{{- end -}}
