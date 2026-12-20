package rendercheck

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValidateConfigFixture follows the Deployment's config volume to its
// backing object. Other workloads may still legitimately use ConfigMaps.
func ValidateConfigFixture(fixture, rendered string) error {
	name, kind, literal := "release-name-x509-certificate-exporter", "Secret", ""
	switch fixture {
	case "config-jks-literal":
		name, literal = "sample", "fixture-jks-literal"
	case "config-pkcs12-literal":
		literal = "fixture-pkcs12-literal"
	case "config-passphrase-refs":
		kind = "ConfigMap"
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
