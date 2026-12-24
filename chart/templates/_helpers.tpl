{{/* vim: set filetype=mustache: */}}
{{/*
Expand the name of the chart.
*/}}
{{- define "x509-certificate-exporter.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* A custom chart name can also be the name of the enabled sidecar. */}}
{{- define "x509-certificate-exporter.containerName" -}}
{{- if and .Values.rbacProxy.enabled (eq .Chart.Name "kube-rbac-proxy") -}}
x509-certificate-exporter
{{- else -}}
{{ .Chart.Name }}
{{- end -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{/*
Effective probe listen port. Returns "0" when the probe server is
disabled. Auto-enables to 8080 when the main /metrics port is
auth-gated (webConfiguration set or rbacProxy.enabled). User-set
probeListenPort > 0 takes precedence.
*/}}
{{- define "x509-certificate-exporter.probeListenPort" -}}
{{- $probe := int .Values.probeListenPort -}}
{{- if and (eq $probe 0) (or .Values.webConfiguration .Values.webConfigurationExistingSecret .Values.rbacProxy.enabled) -}}
  {{- $probe = 8080 -}}
{{- end -}}
{{/* Check the actual listeners after applying the automatic probe port. */}}
{{- $metrics := int .Values.podListenPort -}}
{{- if eq $probe $metrics -}}
  {{- fail (printf "probeListenPort (%d) conflicts with podListenPort. Set probeListenPort to a different port" $probe) -}}
{{- end -}}
{{- if .Values.rbacProxy.enabled -}}
  {{- $upstream := int .Values.rbacProxy.upstreamListenPort -}}
  {{- if eq $upstream $metrics -}}
    {{- fail (printf "rbacProxy.upstreamListenPort (%d) conflicts with podListenPort" $upstream) -}}
  {{- end -}}
  {{- if eq $probe $upstream -}}
    {{- fail (printf "probeListenPort (%d) conflicts with rbacProxy.upstreamListenPort. Set probeListenPort to a different port" $probe) -}}
  {{- end -}}
{{- end -}}
{{- $probe -}}
{{- end -}}

{{/*
Exporter main listen address (the plain-HTTP /metrics server). Behind
kube-rbac-proxy it binds to loopback only: the sidecar reaches it over
the Pod's shared network namespace, and nothing else may, since this
listener does no authn/authz of its own. The probe listener keeps
binding every interface so kubelet can reach it.
*/}}
{{- define "x509-certificate-exporter.listenAddress" -}}
{{- if .Values.rbacProxy.enabled -}}
127.0.0.1:{{ .Values.rbacProxy.upstreamListenPort }}
{{- else -}}
:{{ .Values.podListenPort }}
{{- end -}}
{{- end -}}

{{- define "x509-certificate-exporter.fullname" -}}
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

{{- define "x509-certificate-exporter.dashboardConfigMapName" -}}
{{- printf "%s-dashboard" (include "x509-certificate-exporter.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Allow the release namespace to be overridden for multi-namespace deployments in combined charts
*/}}
{{- define "x509-certificate-exporter.namespace" -}}
{{- if .Values.namespaceOverride }}
{{- .Values.namespaceOverride }}
{{- else }}
{{- .Release.Namespace }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "x509-certificate-exporter.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Keep the existing label order for the default hashed web Secret. */}}
{{- define "x509-certificate-exporter.identityLabels" -}}
helm.sh/chart: {{ include "x509-certificate-exporter.chart" . }}
{{ include "x509-certificate-exporter.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "x509-certificate-exporter.labels" -}}
{{- if .Values.extraLabels -}}
{{- include "x509-certificate-exporter.resourceLabels" (dict "root" .) -}}
{{- else -}}
{{- include "x509-certificate-exporter.identityLabels" . -}}
{{- end -}}
{{- end -}}

{{/*
Merge into a fresh map. Object-specific values take precedence over shared
ones. A required component or dashboard marker wins over custom labels.
*/}}
{{- define "x509-certificate-exporter.resourceLabels" -}}
{{- $identity := include "x509-certificate-exporter.identityLabels" .root | fromYaml -}}
{{- mustMergeOverwrite (dict)
      (default dict .root.Values.extraLabels) (default dict .pod) (default dict .extra)
      $identity (default dict .required) | toYaml -}}
{{- end -}}

{{/* Compute rollout annotations after merging custom values. */}}
{{- define "x509-certificate-exporter.podAnnotations" -}}
{{- $annotations := mustMergeOverwrite (dict) (default dict .root.Values.podAnnotations) (default dict .extra) -}}
{{- $_ := set $annotations "checksum/config" (sha256sum .config) -}}
{{- if .root.Values.webConfiguration -}}
  {{- $_ := set $annotations "checksum/webconfig" (include (print .root.Template.BasePath "/webconfig.secret.yaml") .root | sha256sum) -}}
{{- end -}}
{{- toYaml $annotations -}}
{{- end -}}

{{/*
Selector labels
*/}}
{{- define "x509-certificate-exporter.selectorLabels" -}}
app.kubernetes.io/name: {{ include "x509-certificate-exporter.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{/*
Return the x509-certificate-exporter image reference.
Precedence: digest > tag (+ tagSuffix). global.imageRegistry overrides registry.
When digest is set the tag is omitted from the reference (digest is immutable).
An empty registry (e.g. `image.registry: ""`) omits the registry segment
entirely — the kubelet then falls back to its configured default
(typically docker.io). Without this branch, the resulting ref would
start with `/` and trigger ImagePullBackOff:InvalidImageName.
*/}}
{{- define "x509-certificate-exporter.image" -}}
{{- $registry := .Values.image.registry -}}
{{- if and .Values.global .Values.global.imageRegistry -}}
  {{- $registry = .Values.global.imageRegistry -}}
{{- end -}}
{{- $repo := .Values.image.repository -}}
{{- $prefix := $repo -}}
{{- if $registry -}}{{- $prefix = printf "%s/%s" $registry $repo -}}{{- end -}}
{{- if .Values.image.digest -}}
  {{- printf "%s@%s" $prefix .Values.image.digest -}}
{{- else -}}
  {{- $tag := printf "%s%s" (default .Chart.AppVersion .Values.image.tag | toString) (default "" .Values.image.tagSuffix | toString) -}}
  {{- printf "%s:%s" $prefix $tag -}}
{{- end -}}
{{- end -}}

{{/*
Return the kube-rbac-proxy image reference.
Precedence: digest > tag. global.imageRegistry overrides registry.
Same empty-registry handling as the main image helper.
*/}}
{{- define "x509-certificate-exporter.rbacProxy.image" -}}
{{- $registry := .Values.rbacProxy.image.registry -}}
{{- if and .Values.global .Values.global.imageRegistry -}}
  {{- $registry = .Values.global.imageRegistry -}}
{{- end -}}
{{- $repo := .Values.rbacProxy.image.repository -}}
{{- $prefix := $repo -}}
{{- if $registry -}}{{- $prefix = printf "%s/%s" $registry $repo -}}{{- end -}}
{{- if .Values.rbacProxy.image.digest -}}
  {{- printf "%s@%s" $prefix .Values.rbacProxy.image.digest -}}
{{- else -}}
  {{- printf "%s:%s" $prefix (.Values.rbacProxy.image.tag | toString) -}}
{{- end -}}
{{- end -}}

{{/*
Names of ServiceAccounts
*/}}
{{- define "x509-certificate-exporter.secretsExporterServiceAccountName" -}}
{{- if .Values.rbac.create -}}
{{ default (include "x509-certificate-exporter.fullname" .) .Values.rbac.secretsExporter.serviceAccountName }}
{{- else -}}
{{ default "default" .Values.rbac.secretsExporter.serviceAccountName }}
{{- end -}}
{{- end -}}

{{- define "x509-certificate-exporter.hostPathsExporterServiceAccountName" -}}
{{- if .Values.rbac.create -}}
{{ default (printf "%s-node" (include "x509-certificate-exporter.fullname" .)) .Values.rbac.hostPathsExporter.serviceAccountName }}
{{- else -}}
{{ default "default" .Values.rbac.hostPathsExporter.serviceAccountName }}
{{- end -}}
{{- end -}}

{{/*
Names of ClusterRoles
*/}}
{{- define "x509-certificate-exporter.secretsExporterClusterRoleName" -}}
{{- if .Values.rbac.create -}}
{{ default (include "x509-certificate-exporter.fullname" .) .Values.rbac.secretsExporter.serviceAccountName }}
{{- end -}}
{{- end -}}

{{- define "x509-certificate-exporter.hostPathsExporterClusterRoleName" -}}
{{- if .Values.rbac.create -}}
{{ default (printf "%s-node" (include "x509-certificate-exporter.fullname" .)) .Values.rbac.hostPathsExporter.serviceAccountName }}
{{- end -}}
{{- end -}}

{{/*
Names of ClusterRoleBindings
*/}}
{{- define "x509-certificate-exporter.secretsExporterClusterRoleBindingName" -}}
{{- if .Values.rbac.create -}}
{{ default (include "x509-certificate-exporter.fullname" .) .Values.rbac.secretsExporter.serviceAccountName }}
{{- end -}}
{{- end -}}

{{- define "x509-certificate-exporter.hostPathsExporterClusterRoleBindingName" -}}
{{- if .Values.rbac.create -}}
{{ default (printf "%s-node" (include "x509-certificate-exporter.fullname" .)) .Values.rbac.hostPathsExporter.serviceAccountName }}
{{- end -}}
{{- end -}}

{{/*
Secrets exporter Deployment
*/}}
{{- define "x509-certificate-exporter.secretsExporterName" -}}
{{ include "x509-certificate-exporter.fullname" . }}
{{- end -}}

{{/* A Secret rule with an empty keyPatterns list starts no watch and
cannot trigger a passphrase lookup. Return an empty string when inactive. */}}
{{- define "x509-certificate-exporter.activeSecretRule" -}}
{{- if or .key .keyPatterns -}}true{{- end -}}
{{- end -}}

{{/* extraArgs also applies to a caBundle-only Deployment. Kong accepts a
bare boolean flag or an explicit =value. The last occurrence wins. */}}
{{- define "x509-certificate-exporter.cliWatchesSecrets" -}}
{{- $watch := false -}}
{{- range . -}}
  {{- if eq . "--" -}}
    {{- break -}}
  {{- else if eq . "--watch-kube-secrets" -}}
    {{- $watch = true -}}
  {{- else if hasPrefix "--watch-kube-secrets=" . -}}
    {{- $watch = has (trimPrefix "--watch-kube-secrets=" . | lower) (list "true" "yes" "1") -}}
  {{- end -}}
{{- end -}}
{{- if $watch -}}true{{- end -}}
{{- end -}}

{{/* Both the resource and the Deployment volume must use the same kind.
Inspect both blocks because the chart renders them even on mixed rules. */}}
{{- define "x509-certificate-exporter.deploymentConfigKind" -}}
{{- $kind := "ConfigMap" -}}
{{- if .Values.secretsExporter.enabled -}}
  {{- range .Values.secretsExporter.secretTypes -}}
    {{- if or (and .pkcs12 .pkcs12.passphrase) (and .jks .jks.passphrase) -}}
      {{- $kind = "Secret" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $kind -}}
{{- end -}}

{{/* Prometheus durations use ordered, whole units down to milliseconds.
Check the time.Duration limit before converting each part to avoid overflow. */}}
{{- define "x509-certificate-exporter.monitorDurations" -}}
{{- $pattern := `^([0-9]+y)?([0-9]+w)?([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?([0-9]+ms)?$` -}}
{{- $units := dict "y" 31536000000 "w" 604800000 "d" 86400000 "h" 3600000 "m" 60000 "s" 1000 "ms" 1 -}}
{{- $maxMillis := 9223372036854 -}}
{{- $durations := dict -}}
{{- range $field := list "scrapeInterval" "scrapeTimeout" -}}
  {{- $value := index $.monitor $field -}}
  {{- if and (ne $value "0") (not (regexMatch $pattern $value)) -}}
    {{- fail (printf "%s.%s must be a Prometheus duration, got %q" $.name $field $value) -}}
  {{- end -}}
  {{- $total := int64 0 -}}
  {{- range $part := regexFindAll `[0-9]+(ms|[ywdhms])` $value -1 -}}
    {{- $unit := regexFind `[a-z]+$` $part -}}
    {{- $factor := get $units $unit -}}
    {{- /* Strip leading zeros before conversion to avoid octal parsing. */ -}}
    {{- $digits := regexReplaceAll "^0+" (trimSuffix $unit $part) "" | default "0" -}}
    {{- $limit := div (sub $maxMillis $total) $factor -}}
    {{- if or (gt (len $digits) (len (toString $limit))) (gt (int64 $digits) $limit) -}}
      {{- fail (printf "%s.%s exceeds the Prometheus duration limit, got %q" $.name $field $value) -}}
    {{- end -}}
    {{- $total = add $total (mul (int64 $digits) $factor) -}}
  {{- end -}}
  {{- $_ := set $durations $field $total -}}
{{- end -}}
{{- /* Omit empty fields to inherit defaults. An explicit "0" is a duration. */ -}}
{{- if and .monitor.scrapeInterval .monitor.scrapeTimeout (gt $durations.scrapeTimeout $durations.scrapeInterval) -}}
  {{- fail (printf "%s.scrapeTimeout (%s) must not exceed %s.scrapeInterval (%s)" .name .monitor.scrapeTimeout .name .monitor.scrapeInterval) -}}
{{- end -}}
{{- with .monitor.scrapeInterval }}
interval: {{ . | quote }}
{{- end }}
{{- with .monitor.scrapeTimeout }}
scrapeTimeout: {{ . | quote }}
{{- end -}}
{{- end -}}

{{/* Merge before serializing so explicit alert overrides, including empty
strings, take precedence without duplicating YAML keys. */}}
{{- define "x509-certificate-exporter.alertMetadata" -}}
labels:
  {{- mustMergeOverwrite (dict "severity" .severity) (default dict .rules.alertExtraLabels) | toYaml | nindent 2 }}
annotations:
  {{- mustMergeOverwrite (dict "summary" .summary "description" .description) (default dict .rules.alertExtraAnnotations) | toYaml | nindent 2 }}
{{- end -}}

{{/*
Prometheus evaluates these templates with the labels of each alert.
Common names can be filtered out and path trimming may leave only a filename.
*/}}
{{- define "x509-certificate-exporter.alertLocationSuffix" -}}
{{- "{{if $labels.secret_name}}in Kubernetes secret `{{with $labels.secret_namespace}}{{ . }}/{{end}}{{ $labels.secret_name }}`" -}}
{{- "{{with $labels.secret_key}} (key `{{ . }}`){{end}}" -}}
{{- "{{else if $labels.configmap_name}}in Kubernetes ConfigMap `{{with $labels.configmap_namespace}}{{ . }}/{{end}}{{ $labels.configmap_name }}`" -}}
{{- "{{with $labels.configmap_key}} (key `{{ . }}`){{end}}" -}}
{{- "{{else if $labels.cabundle_resource_name}}in the caBundle of `{{with $labels.cabundle_resource_kind}}{{ . }}/{{end}}{{ $labels.cabundle_resource_name }}`" -}}
{{- "{{with $labels.cabundle_entry}} (entry `{{ . }}`){{end}}" -}}
{{- "{{else if or $labels.filepath $labels.filename}}" -}}
{{- "{{if and $labels.embedded_kind $labels.embedded_key}}in kubeconfig `{{ or $labels.filepath $labels.filename }}` ({{ $labels.embedded_kind }} `{{ $labels.embedded_key }}`)" -}}
{{- "{{else}}at location `{{ or $labels.filepath $labels.filename }}`{{end}}" -}}
{{- "{{else if $labels.source_name}}from source `{{ $labels.source_name }}`" -}}
{{- "{{else}}at an unknown location{{end}}" -}}
{{- end -}}

{{- define "x509-certificate-exporter.alertCertificate" -}}
{{- "Certificate{{with $labels.subject_CN}} for `{{ . }}`{{end}}" -}}
{{- end -}}

{{- define "x509-certificate-exporter.alertCRL" -}}
{{- "CRL{{with $labels.issuer_CN}} issued by `{{ . }}`{{end}}" -}}
{{- end -}}

{{/*
Web configuration Secret name
*/}}
{{- define "x509-certificate-exporter.webConfigurationSecretName" -}}
{{ include "x509-certificate-exporter.fullname" . }}-webconf
{{- end -}}

{{/*
kube-rbac-proxy serving cert Secret name. Always defined; the actual
Secret in use is `rbacProxy.tls.existingSecretName` if set, otherwise
the chart-generated one named here.
*/}}
{{- define "x509-certificate-exporter.rbacProxy.tlsSecretName" -}}
{{ include "x509-certificate-exporter.fullname" . }}-rbac-proxy-tls
{{- end -}}

{{/*
Static path prefix of a `watchDirectories` entry — i.e. everything
before the first segment containing a shell-glob meta character (`*`,
`?`, `[`, or the `**` recursion token). A literal path returns
unchanged. Used to derive both the HostPath volume on the node and the
in-pod mount destination from a possibly-glob'd entry, so volumes only
expose the static subtree even when the watch pattern is recursive.

  literal `/var/lib/foo` returns `/var/lib/foo`
  trailing `/var/lib/foo/double-star` returns `/var/lib/foo`
  recursive `/var/lib/foo/double-star/...pem` returns `/var/lib/foo`
  inline meta `/var/star-foo` returns `/var`

An entry with no static prefix (e.g. leading double-star, or any
pattern that starts with a glob meta segment) is rejected at render
time: silently widening to `/` would mount the host root and grant
the PSP a `pathPrefix: /` allowance. Users must anchor every
recursive pattern under a concrete directory.
*/}}
{{- define "x509-certificate-exporter.watchDirStaticPrefix" -}}
{{- if not (kindIs "string" .) -}}
  {{- fail "invalid watchDirectories entry: expected an absolute host path" -}}
{{- end -}}
{{- /* fileglob preserves the tail after a wildcard. Cleaning .. there
      could erase the wildcard and silently select a different tree. */ -}}
{{- if regexMatch "(?s)[*?\\[].*/\\.\\.(?:/|$)" . -}}
  {{- fail (printf "invalid watchDirectories entry %q: cannot use .. after a wildcard" .) -}}
{{- end -}}
{{- $cleaned := . | clean -}}
{{- $stripped := regexReplaceAll "(?s)(?:^|/)[^/]*[*?\\[].*$" $cleaned "" -}}
{{- if eq $stripped "" -}}
{{- fail (printf "invalid watchDirectories entry %q: must be anchored at a non-glob static prefix (e.g. /var/lib/.../**/*.pem); refusing to widen to /" .) -}}
{{- else if not (isAbs $stripped) -}}
{{- fail (printf "invalid watchDirectories entry %q: expected an absolute host path" .) -}}
{{- else -}}
{{- $stripped -}}
{{- end -}}
{{- end -}}

{{/* Keep the three components removed by metrics.trimPathComponents. */}}
{{- define "x509-certificate-exporter.watchMountPath" -}}
{{- printf "/mnt/watch/dir-%s/%s" (. | sha1sum) . | clean -}}
{{- end -}}

{{/* Quote literal directories only in file patterns, before appending
     the filename glob. Mappings and kubeconfigs use the raw mount. */}}
{{- define "x509-certificate-exporter.filePatternBase" -}}
{{- include "x509-certificate-exporter.watchMountPath" . | replace "[" "[[]" | replace "*" "[*]" | replace "?" "[?]" -}}
{{- end -}}

{{/*
Share one mount per exact directory within a DaemonSet. Keep separate
mapping lists so sharing a Pod never extends another source's scope.
*/}}
{{- define "x509-certificate-exporter.watchPaths" -}}
{{- $fileDirs := list -}}
{{- $kubeDirs := list -}}
{{- range $entry := dig "watchDirectories" .defaults.watchDirectories .ds -}}
  {{- $fileDirs = append $fileDirs (include "x509-certificate-exporter.watchDirStaticPrefix" $entry) -}}
{{- end -}}
{{- range $entry := dig "watchSpecificExtensionDirectories" .defaults.watchSpecificExtensionDirectories .ds -}}
  {{- if not (and (kindIs "map" $entry) (kindIs "string" $entry.directory) (kindIs "string" $entry.extension) $entry.extension) -}}
    {{- fail "watchSpecificExtensionDirectories entries must specify directory and extension" -}}
  {{- end -}}
  {{- if not (isAbs $entry.directory) -}}
    {{- fail (printf "invalid watchSpecificExtensionDirectories directory %q: expected an absolute host path" $entry.directory) -}}
  {{- end -}}
  {{- if contains "/" $entry.extension -}}
    {{- fail (printf "invalid watchSpecificExtensionDirectories extension %q: cannot contain a slash" $entry.extension) -}}
  {{- end -}}
  {{- $fileDirs = append $fileDirs ($entry.directory | clean) -}}
{{- end -}}
{{- $paths := dict -}}
{{- range $key := list "watchFiles" "watchKubeconfFiles" -}}
  {{- $files := list -}}
  {{- range $file := dig $key (index $.defaults $key) $.ds -}}
    {{- if not (and (kindIs "string" $file) (isAbs $file)) -}}
      {{- fail (printf "invalid %s entry %q: expected an absolute host path" $key $file) -}}
    {{- end -}}
    {{- $cleaned := clean $file -}}
    {{- if eq $cleaned "/" -}}
      {{- fail (printf "invalid %s entry %q: expected a file, got the root directory" $key $file) -}}
    {{- end -}}
    {{- $files = append $files $cleaned -}}
    {{- if eq $key "watchFiles" -}}
      {{- $fileDirs = append $fileDirs (dir $cleaned) -}}
    {{- else -}}
      {{- $kubeDirs = append $kubeDirs (dir $cleaned) -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set $paths $key ($files | uniq) -}}
{{- end -}}
{{- $_ := set $paths "fileDirs" ($fileDirs | uniq) -}}
{{- $_ := set $paths "kubeDirs" ($kubeDirs | uniq) -}}
{{- $_ := set $paths "mountDirs" (concat $paths.fileDirs $paths.kubeDirs | uniq) -}}
{{- if not $paths.mountDirs -}}
  {{- fail (printf "hostPathsExporter.daemonSets.%s requires at least one watched path after applying overrides" .name) -}}
{{- end -}}
{{- $paths | toJson -}}
{{- end -}}

{{/*
kubectl image for hook jobs.
Precedence: digest > explicit tag > auto-detected cluster version.
When digest is set the tag is omitted (digest is immutable).
*/}}
{{- define "migration.kubectlImage" -}}
{{- $repo := .Values.migration.image.repository -}}
{{- if .Values.migration.image.registry -}}
  {{- $repo = printf "%s/%s" .Values.migration.image.registry $repo -}}
{{- end -}}
{{- if .Values.migration.image.digest -}}
  {{- printf "%s@%s" $repo .Values.migration.image.digest -}}
{{- else if .Values.migration.image.tag -}}
  {{- printf "%s:%s" $repo (.Values.migration.image.tag | toString) -}}
{{- else -}}
  {{- printf "%s:%s" $repo (.Capabilities.KubeVersion.Version | regexFind "v[0-9]+\\.[0-9]+\\.[0-9]+") -}}
{{- end -}}
{{- end -}}

{{/*
Only use versions labeled with this chart name. A different chart
can share a name prefix, so require a complete version after stripping it.
Restore SemVer build metadata after removing the chart name.
*/}}
{{- define "migration.versionFromLabels" -}}
{{- $label := index (.labels | default dict) "helm.sh/chart" | default "" -}}
{{- $prefix := printf "%s-" .chartName -}}
{{- if hasPrefix $prefix $label -}}
  {{- $version := trimPrefix $prefix $label | replace "_" "+" -}}
  {{- if regexMatch `^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$` $version -}}
    {{- $version -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* Expose only the live fields needed for migrations. */}}
{{- define "migration.lookup" -}}
{{- $ns := include "x509-certificate-exporter.namespace" .root -}}
{{- $object := lookup .target.apiVersion .target.kind $ns .target.name -}}
{{- if $object -}}
  {{- dict "metadata" (pick $object.metadata "labels" "annotations")
           "spec" (pick ($object.spec | default dict) "clusterIP" "selector") | toJson -}}
{{- else -}}
  {{- dict | toJson -}}
{{- end -}}
{{- end -}}

{{/*
Both v3 and v4 source checkouts use 0.0.0. Only recreate a resource
owned by this Helm release when its immutable fields need to change.
The release namespace can differ from the resource namespace.
*/}}
{{- define "migration.sourceNeedsRecreation" -}}
{{- $root := .root -}}
{{- $meta := .object.metadata -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- if and (eq (index $meta.labels "app.kubernetes.io/managed-by") "Helm")
           (eq (index $annotations "meta.helm.sh/release-name") $root.Release.Name)
           (eq (index $annotations "meta.helm.sh/release-namespace") $root.Release.Namespace) -}}
  {{- $spec := .object.spec -}}
  {{- if eq .target.kind "Service" -}}
    {{- if ne (eq $spec.clusterIP "None") $root.Values.service.headless -}}true{{- end -}}
  {{- else -}}
    {{- $labels := include "x509-certificate-exporter.selectorLabels" $root | fromYaml -}}
    {{- $_ := set $labels "app.kubernetes.io/component" .target.component -}}
    {{- if not (deepEqual $spec.selector (dict "matchLabels" $labels)) -}}true{{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/*
Read each target at most once. A published version on the first existing
resource determines the release-wide migration. For a source checkout,
inspect each target independently and skip unrelated or unversioned objects.
*/}}
{{- define "migration.tasks" -}}
{{- $tasks := dict "deleteService" false "deleteDeployment" false "deleteDaemonsets" (list) -}}
{{- if .Release.IsUpgrade -}}
  {{- $fullname := include "x509-certificate-exporter.fullname" . -}}
  {{- $targets := list -}}
  {{- if .Values.service.create -}}
    {{- $targets = append $targets (dict "apiVersion" "v1" "kind" "Service" "name" $fullname) -}}
  {{- end -}}
  {{- $deployment := or .Values.secretsExporter.enabled .Values.cabundlesExporter.enabled -}}
  {{- if $deployment -}}
    {{- $name := include "x509-certificate-exporter.secretsExporterName" . -}}
    {{- $targets = append $targets (dict "apiVersion" "apps/v1" "kind" "Deployment" "name" $name "component" "secrets") -}}
  {{- end -}}
  {{- $daemonsets := list -}}
  {{- range $key, $_ := .Values.hostPathsExporter.daemonSets -}}
    {{- $name := printf "%s-%s" $fullname $key -}}
    {{- $daemonsets = append $daemonsets $name -}}
    {{- $targets = append $targets (dict "apiVersion" "apps/v1" "kind" "DaemonSet" "name" $name "component" (printf "host-%s" $key)) -}}
  {{- end -}}

  {{- $sourceCheckout := false -}}
  {{- range $target := $targets -}}
    {{- $object := include "migration.lookup" (dict "root" $ "target" $target) | fromJson -}}
    {{- if not $object -}}{{- continue -}}{{- end -}}
    {{- $prev := include "migration.versionFromLabels" (dict "chartName" $.Chart.Name "labels" $object.metadata.labels) -}}
    {{- if not (regexMatch "^v?0[.]0[.]0([+].+)?$" $prev) -}}
      {{- if $sourceCheckout -}}{{- continue -}}{{- end -}}
      {{- if and $prev (semverCompare "<4.0.0" $prev) -}}
        {{- $_ := set $tasks "deleteService" $.Values.service.create -}}
        {{- $_ := set $tasks "deleteDeployment" $deployment -}}
      {{- end -}}
      {{- if and $prev (semverCompare "<4.1.0" $prev) -}}
        {{- $_ := set $tasks "deleteDaemonsets" $daemonsets -}}
      {{- end -}}
      {{- break -}}
    {{- end -}}
    {{- $sourceCheckout = true -}}
    {{- if include "migration.sourceNeedsRecreation" (dict "root" $ "target" $target "object" $object) -}}
      {{- if eq $target.kind "Service" -}}
        {{- $_ := set $tasks "deleteService" true -}}
      {{- else if eq $target.kind "Deployment" -}}
        {{- $_ := set $tasks "deleteDeployment" true -}}
      {{- else -}}
        {{- $_ := set $tasks "deleteDaemonsets" (append $tasks.deleteDaemonsets $target.name) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $tasks | toYaml -}}
{{- end -}}

{{/* Use the same tasks as the Job even if the cluster changes during rendering. */}}
{{- define "migration.roleRules" -}}
{{- $tasks := . -}}
{{- $rules := list -}}
{{- if $tasks.deleteService -}}
{{- $rules = append $rules (dict "apiGroups" (list "") "resources" (list "services") "verbs" (list "get" "list" "delete")) -}}
{{- end -}}
{{- $appsRes := list -}}
{{- if $tasks.deleteDeployment -}}{{- $appsRes = append $appsRes "deployments" -}}{{- end -}}
{{- if $tasks.deleteDaemonsets -}}{{- $appsRes = append $appsRes "daemonsets" -}}{{- end -}}
{{- if $appsRes -}}
{{- $rules = append $rules (dict "apiGroups" (list "apps") "resources" $appsRes "verbs" (list "get" "list" "delete")) -}}
{{- end -}}
{{- $rules | toYaml -}}
{{- end -}}
