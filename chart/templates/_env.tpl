{{/*
Keep each variable's first position for Kubernetes $(VAR) expansion.
The last definition replaces the whole entry, including valueFrom.
*/}}
{{- define "x509-certificate-exporter.daemonSetEnv" -}}
{{- $names := list -}}
{{- $byName := dict -}}
{{- if not (or (kindIs "invalid" .local) (kindIs "slice" .local)) -}}
  {{- fail (printf "hostPathsExporter.daemonSets.%s.env must be an array" .name) -}}
{{- end -}}
{{- range $entry := concat (default (list) .defaults) (default (list) .local) -}}
  {{- if or (not (kindIs "map" $entry)) (not (kindIs "string" $entry.name)) (not $entry.name) -}}
    {{- fail (printf "hostPathsExporter env entries for DaemonSet %q require a non-empty string name" $.name) -}}
  {{- end -}}
  {{- if not (hasKey $byName $entry.name) -}}
    {{- $names = append $names $entry.name -}}
  {{- end -}}
  {{- $_ := set $byName $entry.name $entry -}}
{{- end -}}
{{- $env := list -}}
{{- range $name := $names -}}
  {{- $env = append $env (index $byName $name) -}}
{{- end -}}
{{- if $env -}}
  {{- toYaml $env -}}
{{- end -}}
{{- end -}}
