package rendercheck

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConfigChecksums reads the rollout annotations on the Pod templates.
func ConfigChecksums(rendered string) (map[string]string, error) {
	sums := make(map[string]string)
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc watchResource
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			return sums, nil
		} else if err != nil {
			return nil, err
		}
		if doc.Kind != "Deployment" && doc.Kind != "DaemonSet" {
			continue
		}
		name := doc.Metadata.Name
		sum := doc.Spec.Template.Metadata.Annotations["checksum/config"]
		if sum == "" || sums[name] != "" {
			return nil, fmt.Errorf("expected one checksum/config for %s %q", doc.Kind, name)
		}
		sums[name] = sum
	}
}

// ValidateConfigFixture follows the workload's config volume to its
// backing object. Other workloads may still legitimately use ConfigMaps.
func ValidateConfigFixture(fixture, rendered string) error {
	name, kind, literal := "release-name-x509-certificate-exporter", "Secret", ""
	var interval string
	switch fixture {
	case "hostpaths-interval-override":
		if err := validateFilePollInterval(rendered, name+"-secrets", "1m30s"); err != nil {
			return err
		}
		return validateFilePollInterval(rendered, name+"-fallback", "300s")
	case "config-jks-literal":
		name, literal = "sample", "fixture-jks-literal"
	case "config-pkcs12-literal":
		literal = "fixture-pkcs12-literal"
	case "config-passphrase-refs":
		kind = "ConfigMap"
	case "kubernetes-refresh-interval":
		kind, interval = "ConfigMap", "1h30m"
	case "kubernetes-refresh-interval-default":
		kind, interval = "ConfigMap", "1h"
	case "kubernetes-refresh-interval-disabled":
		kind, interval = "ConfigMap", "0s"
	default:
		return nil
	}
	if literal != "" && strings.Contains(rendered, literal) {
		return errors.New("literal passphrase appears in plaintext in the manifest")
	}

	configName := name + "-secrets"
	var pod *watchPod
	var config string
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc watchResource
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		switch doc.Kind {
		case "Deployment":
			if doc.Metadata.Name == name {
				pod = &doc.Spec.Template.Spec
			}
		case "ConfigMap", "Secret":
			if doc.Metadata.Name != configName {
				continue
			}
			if doc.Kind != kind || config != "" {
				return fmt.Errorf("expected exactly one %s named %q", kind, configName)
			}
			if kind == "Secret" && doc.Type != "x509-certificate-exporter.enix.io/config" {
				return fmt.Errorf("Secret %q must use the dedicated config type, got %q", configName, doc.Type)
			}
			config = doc.Data["config.yaml"]
			if config == "" {
				return fmt.Errorf("%s %q missing config.yaml", kind, configName)
			}
		}
	}
	if config == "" || pod == nil {
		return fmt.Errorf("missing Deployment %q or %s %q", name, kind, configName)
	}
	if _, err := pod.exporterMounts(kind, configName); err != nil {
		return err
	}
	if interval != "" {
		return validateKubernetesInterval(config, interval)
	}
	if kind == "ConfigMap" {
		return nil
	}

	if strings.Count(rendered, config) > 1 {
		return errors.New("encoded Secret config.yaml is duplicated in the manifest")
	}
	data, err := base64.StdEncoding.DecodeString(config)
	if err != nil {
		return fmt.Errorf("decode Secret config.yaml: %w", err)
	}
	type rule struct {
		Format      string
		JKS, PKCS12 struct{ Passphrase string }
	}
	var cfg struct {
		Sources []struct{ Secrets struct{ Types []rule } }
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse Secret config.yaml: %w", err)
	}
	for _, s := range cfg.Sources {
		for _, r := range s.Secrets.Types {
			if r.Format == "jks" && r.JKS.Passphrase == literal ||
				r.Format == "pkcs12" && r.PKCS12.Passphrase == literal {
				return nil
			}
		}
	}
	return errors.New("missing literal passphrase in decoded Secret config.yaml")
}

func validateFilePollInterval(rendered, name, want string) error {
	config, _, err := daemonSetConfig(rendered, name)
	if err != nil {
		return err
	}
	var cfg struct {
		Cache struct {
			FilePoll struct{ Interval string } `yaml:"filePoll"`
		}
	}
	if err := yaml.Unmarshal([]byte(config), &cfg); err != nil {
		return fmt.Errorf("parse config.yaml for %q: %w", name, err)
	}
	if got := cfg.Cache.FilePoll.Interval; got != want {
		return fmt.Errorf("%s cache.filePoll.interval = %q, want %q", name, got, want)
	}
	return nil
}

// A duration nested under secrets or attached to another source would
// still satisfy a plain substring check, but leave the default in effect.
func validateKubernetesInterval(config, want string) error {
	var cfg struct {
		Sources []struct {
			Kind, Name      string
			RefreshInterval string `yaml:"refreshInterval"`
		}
	}
	if err := yaml.Unmarshal([]byte(config), &cfg); err != nil {
		return fmt.Errorf("parse ConfigMap config.yaml: %w", err)
	}
	for _, s := range cfg.Sources {
		if s.Kind == "kubernetes" && s.Name == "cluster-secrets" {
			if s.RefreshInterval != want {
				return fmt.Errorf("cluster-secrets refreshInterval = %q, want %q", s.RefreshInterval, want)
			}
			return nil
		}
	}
	return errors.New("missing Kubernetes source cluster-secrets in config.yaml")
}
