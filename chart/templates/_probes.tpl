{{/*
Render both probes for one container. Each DaemonSet inherits timing
and HTTP settings independently. The RBAC proxy always checks its own
TCP listener and the exporter uses the dedicated HTTP port in that mode.
*/}}
{{- define "x509-certificate-exporter.probes" -}}
{{- $overrides := .overrides | default dict -}}
{{- range $name := list "readinessProbe" "livenessProbe" -}}
  {{- $base := get $.defaults $name | default dict -}}
  {{- $local := index $overrides $name -}}
  {{- if not (or (kindIs "invalid" $local) (kindIs "map" $local)) -}}
    {{- fail (printf "%s.%s must be an object" $.path $name) -}}
  {{- end -}}
  {{- $probe := mustMergeOverwrite (deepCopy $base) (default dict $local) -}}
  {{- range $handler := list "exec" "grpc" "tcpSocket" -}}
    {{- if and (hasKey $probe $handler) (not (kindIs "invalid" (get $probe $handler))) -}}
      {{- fail (printf "%s.%s.%s conflicts with the chart-managed probe handler" $.path $name $handler) -}}
    {{- end -}}
  {{- end }}
{{ $name }}:
  {{- with omit $probe "httpGet" "exec" "grpc" "tcpSocket" }}
  {{- tpl (toYaml .) $.root | nindent 2 }}
  {{- end }}
  {{- if $.sidecar }}
  tcpSocket: {port: metrics}
  {{- else }}
  {{- $http := dict "path" "/healthz" "port" (ternary "probe" "metrics" (gt $.port 0)) }}
  {{- if not $.root.Values.rbacProxy.enabled }}
    {{- if and (hasKey $probe "httpGet") (not (kindIs "invalid" $probe.httpGet)) (not (kindIs "map" $probe.httpGet)) }}
      {{- fail (printf "%s.%s.httpGet must be an object" $.path $name) }}
    {{- end }}
    {{- range $key, $value := $probe.httpGet }}
      {{- if not (kindIs "invalid" $value) }}
        {{- $_ := set $http $key $value }}
      {{- end }}
    {{- end }}
  {{- end }}
  httpGet:
    {{- tpl (toYaml $http) $.root | nindent 4 }}
  {{- end }}
{{- end -}}
{{- end -}}
