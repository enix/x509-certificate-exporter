{{/*
Both monitors discover targets by IP. Use the Service DNS name from the
proxy certificate and trust the chart's self-signed certificate by default.
An external certificate uses system roots or the configured CA.
*/}}
{{- define "x509-certificate-exporter.monitorTLS" -}}
{{- $tls := deepCopy (default dict .monitor.tlsConfig) -}}
{{- $proxy := .root.Values.rbacProxy -}}
{{- if $proxy.enabled -}}
  {{- if not $tls.serverName -}}
    {{- $svc := include "x509-certificate-exporter.fullname" .root -}}
    {{- $ns := include "x509-certificate-exporter.namespace" .root -}}
    {{- $_ := set $tls "serverName" (printf "%s.%s.svc" $svc $ns) -}}
  {{- end -}}
  {{- if not (or $proxy.tls.existingSecretName $tls.ca $tls.caFile $tls.insecureSkipVerify) -}}
    {{- $secret := include "x509-certificate-exporter.rbacProxy.tlsSecretName" .root -}}
    {{- $_ := set $tls "ca" (dict "secret" (dict "name" $secret "key" "tls.crt")) -}}
  {{- end -}}
{{- end -}}
scheme: {{ ternary "https" (default "http" .monitor.scheme) $proxy.enabled }}
{{- with $tls }}
tlsConfig:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
