package main

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/enix/x509-certificate-exporter/v4/dev/scenarios"
	"github.com/enix/x509-certificate-exporter/v4/internal/config"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	k8ssource "github.com/enix/x509-certificate-exporter/v4/pkg/source/k8s"
)

func TestFileSourceReadsOnlyActivePassphraseFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	source := config.Source{
		Name: "test", Kind: config.KindFile, Paths: []string{"/test/certs"},
		Pkcs12: &config.Pkcs12{PassphraseFile: path},
		Jks:    &config.Jks{PassphraseFile: path},
	}
	for _, format := range []string{cert.FormatPEM, cert.FormatDER, cert.FormatJKS, cert.FormatPKCS12} {
		source.Formats = []string{format}
		_, err := buildFileSource(source, config.Default(), nil, nil, slog.New(slog.DiscardHandler))
		if format == cert.FormatJKS || format == cert.FormatPKCS12 {
			if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), format) {
				t.Errorf("%s: expected its own passphraseFile error, got %v", format, err)
			}
		} else if err != nil {
			t.Errorf("%s: unused passphrase file prevented startup: %v", format, err)
		}
	}
}

func TestSecretRulesStaticPassphrase(t *testing.T) {
	ca, _, err := scenarios.Selfsigned(scenarios.CertSpec{CN: "test CA", Algo: scenarios.AlgoECDSAP256, IsCA: true})
	if err != nil {
		t.Fatal(err)
	}
	const phrase = " test fixture "
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(phrase+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p12, err := scenarios.EncodePKCS12TrustStore([]*x509.Certificate{ca}, phrase)
	if err != nil {
		t.Fatal(err)
	}
	jks, err := scenarios.EncodeJKSTrustStore([]*x509.Certificate{ca}, phrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cfg  config.SecretTypeCfg
		data []byte
	}{
		{"pkcs12 literal", config.SecretTypeCfg{Format: cert.FormatPKCS12, Pkcs12: &config.Pkcs12{Passphrase: phrase}}, p12},
		{"pkcs12 file", config.SecretTypeCfg{Format: cert.FormatPKCS12, Pkcs12: &config.Pkcs12{Passphrase: "unused", PassphraseFile: path}}, p12},
		{"jks literal", config.SecretTypeCfg{Format: cert.FormatJKS, Jks: &config.Jks{Passphrase: phrase}}, jks},
		{"jks file", config.SecretTypeCfg{Format: cert.FormatJKS, Jks: &config.Jks{Passphrase: "unused", PassphraseFile: path}}, jks},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Type = "Opaque"
			tc.cfg.KeyPatterns = []string{"^first$", "^second$"}
			rules, err := buildSecretRules(&config.SecretsCfg{Types: []config.SecretTypeCfg{tc.cfg}})
			if err != nil {
				t.Fatal(err)
			}
			if len(rules) != 1 {
				t.Fatalf("got %d rules, want 1", len(rules))
			}
			rule := rules[0]
			if rule.Type != tc.cfg.Type || rule.Parser.Format() != tc.cfg.Format ||
				rule.KeyRe.String() != tc.cfg.KeyPatterns[0] || len(rule.AdditionalKeyPatterns) != 1 ||
				rule.AdditionalKeyPatterns[0].String() != tc.cfg.KeyPatterns[1] {
				t.Fatal("wrong type, patterns or parser")
			}
			if rule.ParseOpts.Pkcs12TryEmpty != (tc.cfg.Format == cert.FormatPKCS12) || rule.ParseOpts.JksTryEmpty != (tc.cfg.Format == cert.FormatJKS) {
				t.Fatal("wrong tryEmptyPassphrase default")
			}
			b := rule.Parser.Parse(tc.data, cert.SourceRef{Kind: cert.KindKubeSecret, Format: tc.cfg.Format}, rule.ParseOpts)
			if len(b.Errors) != 0 || len(b.Items) != 1 || !b.Items[0].Cert.Equal(ca) {
				t.Errorf("want the test CA, got %d certificates, errors: %v", len(b.Items), b.Errors)
			}
		})
	}
}

func TestInvalidAdditionalKeyPattern(t *testing.T) {
	_, err := buildSecretRules(&config.SecretsCfg{Types: []config.SecretTypeCfg{
		{Type: "Opaque", KeyPatterns: []string{".*", "["}},
	}})
	if err == nil || !strings.Contains(err.Error(), "Opaque") || !strings.Contains(err.Error(), "[") {
		t.Errorf("want the rule type and invalid pattern, got %v", err)
	}
}

func TestSecretRulesMissingPassphraseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	const literal = "ignore-this-test-value"
	for _, cfg := range []config.SecretTypeCfg{
		{Format: cert.FormatPKCS12, Pkcs12: &config.Pkcs12{Passphrase: literal, PassphraseFile: path}},
		{Format: cert.FormatJKS, Jks: &config.Jks{Passphrase: literal, PassphraseFile: path}},
	} {
		cfg.Type = "Opaque"
		cfg.KeyPatterns = []string{"^store$"}
		_, err := buildSecretRules(&config.SecretsCfg{Types: []config.SecretTypeCfg{cfg}})
		if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), cfg.Type) ||
			!strings.Contains(err.Error(), cfg.Format) || !strings.Contains(err.Error(), "passphraseFile") || strings.Contains(err.Error(), literal) {
			t.Errorf("%s: want a contextual file error without the passphrase, got %v", cfg.Format, err)
		}
	}
}

func TestSecretRulesDynamicPassphrasesTakePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	ref := &config.SecretRef{Namespace: "ns", Name: "credentials", Key: "password"}
	disabled := false
	for _, tc := range []struct {
		name string
		key  string
		ref  *config.SecretRef
	}{
		{"key", "local", nil},
		{"ref", "", ref},
		{"both", "local", ref},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &config.Pkcs12{
				Passphrase: "unused", PassphraseFile: path, TryEmptyPassphrase: &disabled,
				PassphraseKey: tc.key, PassphraseSecretRef: tc.ref,
			}
			j := &config.Jks{
				Passphrase: "unused", PassphraseFile: path, TryEmptyPassphrase: &disabled,
				PassphraseKey: tc.key, PassphraseSecretRef: tc.ref,
			}
			rules, err := buildSecretRules(&config.SecretsCfg{Types: []config.SecretTypeCfg{
				{Format: cert.FormatPKCS12, KeyPatterns: []string{"p12"}, Pkcs12: p, Jks: j},
				{Format: cert.FormatJKS, KeyPatterns: []string{"jks"}, Pkcs12: p, Jks: j},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if len(rules) != 2 {
				t.Fatalf("got %d rules, want 2", len(rules))
			}
			p12, jks := rules[0], rules[1]
			wantRef := (*k8ssource.PassphraseSecretRef)(tc.ref)
			if p12.ParseOpts != (cert.ParseOptions{}) || jks.ParseOpts != (cert.ParseOptions{}) {
				t.Error("unexpected static passphrase or tryEmptyPassphrase enabled")
			}
			if p12.PassphraseKey != tc.key || !reflect.DeepEqual(p12.PassphraseSecretRef, wantRef) ||
				jks.JksPassphraseKey != tc.key || !reflect.DeepEqual(jks.JksPassphraseSecretRef, wantRef) {
				t.Error("dynamic references were not preserved")
			}
			if p12.JksPassphraseKey != "" || p12.JksPassphraseSecretRef != nil ||
				jks.PassphraseKey != "" || jks.PassphraseSecretRef != nil {
				t.Error("unexpected dynamic references for the other format")
			}
		})
	}
}

func TestSecretRulesIgnoreUnusedPassphraseFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	p := &config.Pkcs12{PassphraseFile: path}
	j := &config.Jks{PassphraseFile: path}
	rules, err := buildSecretRules(&config.SecretsCfg{Types: []config.SecretTypeCfg{
		{Format: cert.FormatPKCS12, Pkcs12: p},
		{Format: cert.FormatJKS, Jks: j},
		{KeyPatterns: []string{"pem"}, Pkcs12: p, Jks: j},
		{Format: cert.FormatPKCS12, KeyPatterns: []string{"p12"}, Jks: j},
		{Format: cert.FormatJKS, KeyPatterns: []string{"jks"}, Pkcs12: p},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 || rules[0].Parser.Format() != cert.FormatPEM {
		t.Fatal("expected a default PEM rule and two keystore rules")
	}
	for i, rule := range rules {
		if rule.ParseOpts != (cert.ParseOptions{}) {
			t.Errorf("rule %d used options from an inactive format", i)
		}
	}
}
