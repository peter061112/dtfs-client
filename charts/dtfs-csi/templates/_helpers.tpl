{{/*
Validate driver.mode and provide helper templates for DTFS v0.2.1 CSI Driver.
*/}}
{{- define "dtfs-csi.mode" -}}
{{- $mode := .Values.driver.mode | default "both" -}}
{{- if not (has $mode (list "kernel" "fuse" "both")) -}}
{{- fail (printf "driver.mode must be 'kernel', 'fuse', or 'both', got %q" $mode) -}}
{{- end -}}
{{- $mode -}}
{{- end -}}

{{- define "dtfs-csi.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "dtfs-csi.labels" -}}
app.kubernetes.io/name: dtfs-csi
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "dtfs-csi.selectorLabels" -}}
app.kubernetes.io/name: dtfs-csi
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "dtfs-csi.serviceAccountName" -}}
{{- if .Values.serviceAccount.name -}}
{{- .Values.serviceAccount.name -}}
{{- else -}}
{{- include "dtfs-csi.fullname" . -}}
{{- end -}}
{{- end -}}

{{- define "dtfs-csi.rbacName" -}}
{{- if .Values.rbac.name -}}
{{- .Values.rbac.name -}}
{{- else -}}
{{- include "dtfs-csi.fullname" . -}}
{{- end -}}
{{- end -}}

{{- define "dtfs-csi.kernelImage" -}}
{{- if .Values.images.kernel.digest -}}
{{- printf "%s@%s" .Values.images.kernel.repository .Values.images.kernel.digest -}}
{{- else if .Values.images.kernel.tag -}}
{{- printf "%s:%s" .Values.images.kernel.repository .Values.images.kernel.tag -}}
{{- else -}}
{{- fail "images.kernel.digest or images.kernel.tag is required when driver.mode is kernel or both" -}}
{{- end -}}
{{- end -}}

{{- define "dtfs-csi.fuseImage" -}}
{{- if .Values.images.fuse.digest -}}
{{- printf "%s@%s" .Values.images.fuse.repository .Values.images.fuse.digest -}}
{{- else if .Values.images.fuse.tag -}}
{{- printf "%s:%s" .Values.images.fuse.repository .Values.images.fuse.tag -}}
{{- else -}}
{{- fail "images.fuse.digest or images.fuse.tag is required when driver.mode is fuse or both" -}}
{{- end -}}
{{- end -}}

{{/*
Controller uses ONLY an image already required by the selected driver.mode:
- mode=kernel -> images.kernel
- mode=fuse   -> images.fuse
- mode=both   -> images.kernel (no fuse3 needed on controller)
*/}}
{{- define "dtfs-csi.controllerImage" -}}
{{- $mode := include "dtfs-csi.mode" . -}}
{{- if eq $mode "fuse" -}}
{{- include "dtfs-csi.fuseImage" . -}}
{{- else -}}
{{- include "dtfs-csi.kernelImage" . -}}
{{- end -}}
{{- end -}}

{{- define "dtfs-csi.enabledDriversController" -}}
{{- $mode := include "dtfs-csi.mode" . -}}
{{- if eq $mode "both" -}}
kernel,fuse
{{- else -}}
{{- $mode -}}
{{- end -}}
{{- end -}}

{{- define "dtfs-csi.nodeSelector" -}}
{{- $selector := .Values.node.nodeSelector | default dict -}}
{{- if not $selector -}}
{{- $selector = dict "dtfs.io/node" "" -}}
{{- end -}}
{{- toYaml $selector -}}
{{- end -}}
