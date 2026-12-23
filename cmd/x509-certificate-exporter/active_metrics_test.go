package main

import (
	"crypto/x509"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/internal/config"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

func TestInactiveRulesDoNotChangeMetrics(t *testing.T) {
	// app/name would force a hash suffix onto the watched app-name key.
	unused := config.SecretTypeCfg{Type: "Opaque", Format: cert.FormatJKS}
	cfg := config.Default()
	cfg.Sources = []config.Source{
		{
			Kind: config.KindKubernetes, Name: "tls",
			Secrets: &config.SecretsCfg{
				Types: []config.SecretTypeCfg{
					unused, {Type: "kubernetes.io/tls", KeyPatterns: []string{"cert"}},
				},
				ExposeLabels: []string{"app-name"},
			},
			ConfigMaps: &config.ConfigMapsCfg{Format: cert.FormatPKCS12, ExposeLabels: []string{"app/name"}},
			CABundles:  &config.CABundlesCfg{ExposeLabels: []string{"app/name"}},
		},
		{
			Kind: config.KindKubernetes, Name: "maps",
			Secrets:    &config.SecretsCfg{Types: []config.SecretTypeCfg{unused}, ExposeLabels: []string{"app/name"}},
			ConfigMaps: &config.ConfigMapsCfg{KeyPatterns: []string{"cert"}, ExposeLabels: []string{"app-name"}},
		},
		{
			Kind: config.KindCABundle, Name: "ca",
			CABundles: &config.CABundlesCfg{
				Resources:    config.CABundleResources{Mutating: true},
				ExposeLabels: []string{"app-name"},
			},
			Formats:    []string{cert.FormatPKCS12},
			ConfigMaps: &config.ConfigMapsCfg{KeyPatterns: []string{"cert"}, Format: cert.FormatJKS, ExposeLabels: []string{"other"}},
		},
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	secrets, configmaps, cabundles := exposedLabelsFromConfig(cfg)
	reg := registry.New(registry.Config{
		ExposedSecretLabels:    secrets,
		ExposedConfigMapLabels: configmaps,
		ExposedCABundleLabels:  cabundles,
		Pkcs12InUse:            keystoreInUse(cfg, cert.FormatPKCS12),
		JksInUse:               keystoreInUse(cfg, cert.FormatJKS),
	}, slog.New(slog.DiscardHandler))
	for _, s := range cfg.Sources {
		preInitSourceMetrics(reg, s)
	}
	reg.Upsert(cert.Bundle{
		Source: cert.SourceRef{
			Kind: cert.KindKubeSecret, SourceName: "tls", Location: "ns/web", Key: "cert",
			Attributes: map[string]string{cert.AttrSecretLabelPrefix + "app-name": "shop"},
		},
		Items: []cert.Item{{Cert: &x509.Certificate{}}},
	})
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, family := range families {
		switch family.GetName() {
		case "x509_jks_passphrase_failures_total", "x509_pkcs12_passphrase_failures_total":
			t.Errorf("unexpected counter %s", family.GetName())
		case "x509_cert_not_after":
			for _, m := range family.Metric {
				for _, label := range m.Label {
					if strings.Contains(label.GetName(), "_label_") {
						got[label.GetName()] = label.GetValue()
					}
				}
			}
		}
	}
	want := map[string]string{"secret_label_app_name": "shop", "configmap_label_app_name": "", "cabundle_label_app_name": ""}
	if !maps.Equal(got, want) {
		t.Errorf("exposed labels = %v, want %v", got, want)
	}
}

func TestPassphraseGETBaseline(t *testing.T) {
	reg := registry.New(registry.Config{}, nil)
	ref := &config.SecretRef{Name: "vault", Key: "password"}
	for _, format := range []string{cert.FormatPKCS12, cert.FormatJKS, cert.FormatPEM} {
		preInitSourceMetrics(reg, config.Source{
			Kind: config.KindKubernetes, Name: format,
			Secrets: &config.SecretsCfg{Types: []config.SecretTypeCfg{
				{Format: format, KeyPatterns: []string{"key"},
					Pkcs12: &config.Pkcs12{PassphraseSecretRef: ref},
					Jks:    &config.Jks{PassphraseSecretRef: ref}},
				{Format: cert.FormatJKS, Jks: &config.Jks{PassphraseSecretRef: ref}},
			}},
		})
	}
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, family := range families {
		if family.GetName() != "x509_kube_transport_errors_total" {
			continue
		}
		for _, m := range family.Metric {
			labels := map[string]string{}
			for _, label := range m.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["reason"] == "get_failed" {
				got[labels["source_name"]+"/"+labels["resource"]] = m.GetCounter().GetValue()
			}
		}
	}
	if !maps.Equal(got, map[string]float64{"pkcs12/secrets": 0, "jks/secrets": 0}) {
		t.Fatalf("unexpected GET baselines: %v", got)
	}
}

func TestKeystoreInUse(t *testing.T) {
	for _, format := range []string{cert.FormatJKS, cert.FormatPKCS12} {
		for _, s := range []config.Source{
			{Name: "file", Kind: config.KindFile, Formats: []string{cert.FormatPEM, format}},
			{Name: "secret", Kind: config.KindKubernetes, Secrets: &config.SecretsCfg{
				Types: []config.SecretTypeCfg{{Format: format, KeyPatterns: []string{"key"}}},
			}},
			{Name: "configmap", Kind: config.KindKubernetes, ConfigMaps: &config.ConfigMapsCfg{
				Format: format, KeyPatterns: []string{"key"},
			}},
		} {
			cfg := config.Config{Sources: []config.Source{s}}
			for _, candidate := range []string{cert.FormatJKS, cert.FormatPKCS12} {
				if got := keystoreInUse(cfg, candidate); got != (candidate == format) {
					t.Errorf("%s using %s: keystoreInUse(%q) = %t", s.Name, format, candidate, got)
				}
			}
		}
	}
}
