{{/*
Match exporter-toolkit TLSConfig.IsEnabled for both the proxy upstream
and monitor endpoints. Version and cipher preferences alone leave HTTP on.
*/}}
{{- define "x509-certificate-exporter.webTLSEnabled" -}}
{{- $tls := .tls_server_config -}}
{{- if kindIs "map" $tls -}}
  {{- range $field := list "cert" "cert_file" "key" "key_file" "client_ca" "client_ca_file" "client_auth_type" -}}
    {{- $value := index $tls $field -}}
    {{- if and (not (kindIs "invalid" $value)) (ne (toString $value) "") -}}
      true
      {{- break -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/*
Deployment flags can select a file Helm cannot read. Kong keeps the last
value of each flag, then ApplyCLI applies a non-empty WebConfigFile over
the selected YAML. DaemonSets do not receive these arguments.
*/}}
{{- define "x509-certificate-exporter.usesChartWebFile" -}}
{{- $chartConfig := "/etc/x509-certificate-exporter/config.yaml" -}}
{{- $config := $chartConfig -}}
{{- $web := "" -}}
{{- if or .secretsExporter.enabled .cabundlesExporter.enabled -}}
  {{- $args := .secretsExporter.extraArgs -}}
  {{- range $i, $arg := $args -}}
    {{- if eq $arg "--" -}}
      {{- break -}}
    {{- else if hasPrefix "--web.config.file=" $arg -}}
      {{- $web = trimPrefix "--web.config.file=" $arg -}}
    {{- else if hasPrefix "--config=" $arg -}}
      {{- $config = trimPrefix "--config=" $arg -}}
    {{- else if and (hasPrefix "-C" $arg) (ne $arg "-C") -}}
      {{- $config = trimPrefix "-C" $arg -}}
    {{- else if lt (add1 $i) (len $args) -}}
      {{- if eq $arg "--web.config.file" -}}
        {{- $web = index $args (add1 $i) -}}
      {{- else if or (eq $arg "--config") (eq $arg "-C") -}}
        {{- $config = index $args (add1 $i) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if or (eq $web "/mnt/webconfig.yaml") (and (not $web) (eq $config $chartConfig)) -}}true{{- end -}}
{{- end -}}

{{/*
Both monitors discover targets by IP. Use the Service DNS name from the
proxy certificate and trust the chart's self-signed certificate by default.
An external certificate uses system roots or the configured CA.
*/}}
{{- define "x509-certificate-exporter.monitorTLS" -}}
{{- $tls := deepCopy (default dict .monitor.tlsConfig) -}}
{{- $values := .root.Values -}}
{{- $proxy := $values.rbacProxy -}}
{{- $scheme := default "http" .monitor.scheme -}}
{{- if $proxy.enabled -}}
  {{- $scheme = "https" -}}
  {{- if .monitor.basicAuth -}}
    {{- fail (printf "%s.basicAuth cannot be combined with rbacProxy.enabled: kube-rbac-proxy authenticates scrapes with the Prometheus ServiceAccount bearer token, and a monitor endpoint must define a single authentication method" .name) -}}
  {{- end -}}
  {{- if not $tls.serverName -}}
    {{- $svc := include "x509-certificate-exporter.fullname" .root -}}
    {{- $ns := include "x509-certificate-exporter.namespace" .root -}}
    {{- $_ := set $tls "serverName" (printf "%s.%s.svc" $svc $ns) -}}
  {{- end -}}
  {{- if not (or $proxy.tls.existingSecretName $tls.ca $tls.caFile $tls.insecureSkipVerify) -}}
    {{- $secret := include "x509-certificate-exporter.rbacProxy.tlsSecretName" .root -}}
    {{- $_ := set $tls "ca" (dict "secret" (dict "name" $secret "key" "tls.crt")) -}}
  {{- end -}}
{{- else if and $values.webConfiguration (not $values.webConfigurationExistingSecret)
                (include "x509-certificate-exporter.usesChartWebFile" $values)
                (include "x509-certificate-exporter.webTLSEnabled" (fromYaml $values.webConfiguration)) -}}
  {{- $scheme = "https" -}}
{{- end -}}
{{- if ne $scheme "https" -}}
  {{- if .monitor.basicAuth -}}
    {{- fail (printf "%s.basicAuth requires scheme: https — scraping with credentials over plaintext HTTP would transmit them in cleartext" .name) -}}
  {{- end -}}
  {{- if (default dict .monitor.authorization).credentials -}}
    {{- fail (printf "%s.authorization requires scheme: https" .name) -}}
  {{- end -}}
{{- end -}}
scheme: {{ $scheme }}
{{- with $tls }}
tlsConfig:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
