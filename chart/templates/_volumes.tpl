{{/*
Check the generated and user-supplied entries together. Inspect the final
Pod spec so tpl runs only once and optional volumes follow the actual
workload. Emit the original text to preserve quoting and formatting.
*/}}
{{- define "x509-certificate-exporter.checkedWorkload" -}}
{{- $doc := fromYaml . -}}
{{- if hasKey $doc "Error" -}}
  {{- fail (printf "cannot parse workload for volume validation: %s" $doc.Error) -}}
{{- end -}}
{{- $workload := printf "%s %q" $doc.kind $doc.metadata.name -}}
{{- $pod := $doc.spec.template.spec -}}
{{- $volumes := dict -}}
{{- range $volume := $pod.volumes -}}
  {{- if and (kindIs "map" $volume) (kindIs "string" $volume.name) $volume.name -}}
    {{- if hasKey $volumes $volume.name -}}
      {{- fail (printf "%s: duplicate volume name %q" $workload $volume.name) -}}
    {{- end -}}
    {{- $_ := set $volumes $volume.name true -}}
  {{- end -}}
{{- end -}}
{{- /* A post-renderer may still provide the referenced volume. */ -}}
{{- range $container := $pod.containers -}}
  {{- $destinations := dict -}}
  {{- range $mount := $container.volumeMounts -}}
    {{- if and (kindIs "map" $mount) (kindIs "string" $mount.mountPath) $mount.mountPath -}}
      {{- $path := clean $mount.mountPath -}}
      {{- if hasKey $destinations $path -}}
        {{- fail (printf "%s: duplicate mountPath %q in container %q" $workload $path $container.name) -}}
      {{- end -}}
      {{- $_ := set $destinations $path true -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- . -}}
{{- end -}}
