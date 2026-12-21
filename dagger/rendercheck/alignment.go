// Package rendercheck validates rendered Helm fixtures without a Dagger session.
package rendercheck

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type watchResource struct {
	Kind     string
	Type     string
	Metadata struct{ Name string }
	Data     map[string]string
	Spec     struct {
		Template struct {
			Metadata struct{ Annotations map[string]string }
			Spec     watchPod
		}
	}
}

type watchPod struct {
	ServiceAccountName string `yaml:"serviceAccountName"`
	Volumes            []struct {
		Name      string
		ConfigMap struct{ Name string } `yaml:"configMap"`
		Secret    struct {
			SecretName string `yaml:"secretName"`
		}
		HostPath struct{ Path string } `yaml:"hostPath"`
	}
	Containers []struct {
		Name   string
		Mounts []struct {
			Name string
			Path string `yaml:"mountPath"`
		} `yaml:"volumeMounts"`
	}
}

// Check the config mount and return host paths visible to the exporter.
func (pod *watchPod) exporterMounts(configKind, configName string) (map[string]string, error) {
	hostPaths := map[string]string{}
	var configVolume string
	for _, v := range pod.Volumes {
		if configKind == "ConfigMap" && v.ConfigMap.Name == configName && v.Secret.SecretName == "" ||
			configKind == "Secret" && v.Secret.SecretName == configName && v.ConfigMap.Name == "" {
			configVolume = v.Name
		}
		if v.HostPath.Path != "" {
			if _, exists := hostPaths[v.Name]; exists {
				return nil, fmt.Errorf("duplicate host-path volume %q", v.Name)
			}
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	for _, c := range pod.Containers {
		if c.Name != "x509-certificate-exporter" {
			continue
		}
		mounts := map[string]string{}
		configMounted := false
		for _, m := range c.Mounts {
			if configVolume != "" && m.Name == configVolume && m.Path == "/etc/x509-certificate-exporter" {
				configMounted = true
			}
			if host := hostPaths[m.Name]; host != "" {
				mp := path.Clean(m.Path)
				if _, exists := mounts[mp]; exists {
					return nil, fmt.Errorf("duplicate host-path mount %q", mp)
				}
				mounts[mp] = host
			}
		}
		if !configMounted {
			return nil, fmt.Errorf("exporter does not mount %s %q", configKind, configName)
		}
		return mounts, nil
	}
	return nil, errors.New("missing exporter container")
}

// daemonSetConfig follows the DaemonSet's mounted ConfigMap and host paths.
func daemonSetConfig(rendered, name string) (string, map[string]string, error) {
	var config string
	var pod *watchPod
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc watchResource
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return "", nil, fmt.Errorf("yaml decode: %w", err)
		}
		if doc.Metadata.Name != name {
			continue
		}
		switch doc.Kind {
		case "DaemonSet":
			if pod != nil {
				return "", nil, fmt.Errorf("duplicate DaemonSet %q", name)
			}
			pod = &doc.Spec.Template.Spec
		case "ConfigMap":
			if config != "" {
				return "", nil, fmt.Errorf("duplicate ConfigMap %q", name)
			}
			config = doc.Data["config.yaml"]
			if strings.TrimSpace(config) == "" {
				return "", nil, fmt.Errorf("ConfigMap %q missing config.yaml", name)
			}
		}
	}
	if config == "" {
		return "", nil, fmt.Errorf("missing ConfigMap %q", name)
	}
	if pod == nil {
		return "", nil, fmt.Errorf("missing DaemonSet %q", name)
	}
	mounts, err := pod.exporterMounts("ConfigMap", name)
	if err != nil {
		return "", nil, fmt.Errorf("DaemonSet %q: %w", name, err)
	}
	return config, mounts, nil
}

// ValidateMountAlignment only runs for test/render/all-watch-modes.yaml.
// Ignore unrelated ConfigMaps, including the cluster cabundle configuration.
func ValidateMountAlignment(rendered string) (string, error) {
	const name = "release-name-x509-certificate-exporter-all-modes"
	config, mounts, err := daemonSetConfig(rendered, name)
	if err != nil {
		return "", err
	}
	byHost := make(map[string]string)
	for mount, host := range mounts {
		if previous, ok := byHost[host]; ok {
			return "", fmt.Errorf("%s: host directory %q mounted twice at %q and %q", name, host, previous, mount)
		}
		byHost[host] = mount
	}
	var cfg struct {
		Sources []struct {
			Kind         string
			Paths        []string
			PathMappings []struct{ From, To string } `yaml:"pathMappings"`
		}
	}
	if err := yaml.Unmarshal([]byte(config), &cfg); err != nil {
		return "", fmt.Errorf("nested config.yaml in %q: %w", name, err)
	}

	// Check the actual host paths, independent of Helm's volume-name hashes.
	// Several scans share a mount, so counting mounts misses dropped globs.
	want := map[string]string{
		"/etc/kubernetes/pki/*":              "file",
		"/var/lib/kubelet/pods/**/*.pem":     "file",
		"/var/lib/kubelet/pods/**/tls/*.crt": "file",
		"/etc/ssl/certs/*.crt":               "file",
		"/etc/ssl/certs/*.pem":               "file",
		"/var/lib/kubelet/pods/*.cer":        "file",
		"/etc/kubernetes/admin-cert.pem":     "file",
		"/etc/kubernetes/worker.crt":         "file",
		"/etc/kubernetes/pki/ca.crt":         "file",
		"/etc/kubernetes/admin.conf":         "kubeconfig",
		"/etc/kubernetes/scheduler.conf":     "kubeconfig",
		"/etc/pki #1/cert: node.pem":         "file",
		"/etc/site: west/client #2.conf":     "kubeconfig",
	}
	total := len(want)
	for _, source := range cfg.Sources {
		if source.Kind != "file" && source.Kind != "kubeconfig" {
			continue
		}
		needed := make(map[string]string)
		for _, scan := range source.Paths {
			scan = path.Clean(scan)
			req := requiredMount(scan)
			host, ok := mounts[req]
			if !ok {
				return "", fmt.Errorf("%s: scan path %q requires mountPath %q, available mounts: %v", name, scan, req, mounts)
			}
			p := path.Join(host, strings.TrimPrefix(scan, req))
			kind, ok := want[p]
			if !ok {
				return "", fmt.Errorf("%s: unexpected or duplicate scan %q on host %q", name, scan, p)
			}
			if kind != source.Kind {
				return "", fmt.Errorf("%s: host path %q has source kind %q, want %q", name, p, source.Kind, kind)
			}
			needed[req] = host
			delete(want, p)
		}
		for _, mapping := range source.PathMappings {
			host, ok := needed[mapping.To]
			if !ok || host != mapping.From {
				return "", fmt.Errorf("%s: invalid or duplicate %s path mapping %q to %q", name, source.Kind, mapping.From, mapping.To)
			}
			delete(needed, mapping.To)
		}
		if len(needed) != 0 {
			return "", fmt.Errorf("%s: missing %s path mappings for %v", name, source.Kind, slices.Sorted(maps.Keys(needed)))
		}
	}
	if len(want) > 0 {
		return "", fmt.Errorf("%s: missing host scan paths: %v", name, slices.Sorted(maps.Keys(want)))
	}
	return fmt.Sprintf("OK — %d scan path(s) aligned in DaemonSet %s\n", total, name), nil
}

// requiredMount returns the parent of the first glob segment, or the
// parent of the file itself for a literal path.
func requiredMount(p string) string {
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		p = p[:i]
	}
	return path.Dir(p)
}
