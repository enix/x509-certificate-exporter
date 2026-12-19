package registry

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

func TestExposedLabelNamesAcrossConfigChanges(t *testing.T) {
	const prefix = "secret_label_"
	names := func(keys ...string) map[string]string {
		s := newSchema(Config{ExposedSecretLabels: keys})
		got := make(map[string]string)
		for i, key := range s.exposedSecretLabels {
			got[key] = s.names[s.idxSecretLabelStart+i]
		}
		return got
	}
	pair := map[string]string{
		"app-name": prefix + "app_name_h8ea81629",
		"app/name": prefix + "app_name_h99fffaa3",
	}
	if got := names("app/name", "app-name"); !maps.Equal(got, pair) {
		t.Fatalf("two conflicting keys: %v", got)
	}
	// Inserting a key between the two others must not renumber either.
	trio := maps.Clone(pair)
	trio["app.name"] = prefix + "app_name_h7f75361a"
	if got := names("app-name", "app.name", "app/name"); !maps.Equal(got, trio) {
		t.Fatalf("adding a third key changed the mapping: %v", got)
	}
	if got := names("app.name", "app/name"); got["app/name"] != pair["app/name"] || got["app.name"] != trio["app.name"] {
		t.Fatalf("removing one of three keys changed the mapping: %v", got)
	}
	if got := names("app/name", "app/name"); len(got) != 1 || got["app/name"] != prefix+"app_name" {
		t.Fatalf("expected the original unsuffixed name for a single key: %v", got)
	}
}

func TestExposedLabelNameConflicts(t *testing.T) {
	keys := []string{"app/name", "app-name", "app_name_h8ea81629", "app/name", "team"}
	c := mkCert(t, "leaf", 1)
	crl := mkCRL(t, "ca", 1, time.Now().Add(time.Hour))
	for range 2 {
		input := slices.Clone(keys)
		r := New(Config{
			ExposedSecretLabels: keys, ExposedConfigMapLabels: keys,
			ExposedCABundleLabels: []string{"app/name"}, ExposePerCertError: true,
		}, nopLogger())
		if !slices.Equal(keys, input) {
			t.Fatal("building the schema reordered the caller's keys")
		}
		g := prometheus.NewPedanticRegistry()
		if err := g.Register(r); err != nil {
			t.Fatal(err)
		}
		for kind, prefix := range map[string]string{
			cert.KindKubeSecret: cert.AttrSecretLabelPrefix, cert.KindKubeConfigMap: cert.AttrConfigMapLabelPrefix,
			cert.KindKubeCABundle: cert.AttrCABundleLabelPrefix,
		} {
			r.Upsert(cert.Bundle{
				Source: cert.SourceRef{
					Kind: kind, Location: "ns/object", SourceName: "cluster",
					Attributes: map[string]string{
						prefix + "app-name": "dash", prefix + "app/name": "slash",
						prefix + "app_name_h8ea81629": "reserved", prefix + "team": "blue",
					},
				},
				Items:           []cert.Item{{Cert: c}},
				RevocationItems: []cert.RevocationItem{{CRL: crl}},
			})
		}
		families, err := g.Gather()
		if err != nil {
			t.Fatal(err)
		}
		checked := 0
		for _, f := range families {
			switch f.GetName() {
			case "x509_cert_not_after", "x509_crl_next_update", "x509_cert_error":
			default:
				continue
			}
			got := map[string]string{}
			for _, m := range f.Metric {
				for _, l := range m.Label {
					if strings.Contains(l.GetName(), "_label_") && l.GetValue() != "" {
						got[l.GetName()] = l.GetValue()
					}
				}
			}
			want := map[string]string{"cabundle_label_app_name": "slash"}
			for _, prefix := range []string{"secret_label_", "configmap_label_"} {
				want[prefix+"app_name_h8ea81629"] = "reserved"
				want[prefix+"app_name_h8ea816290"] = "dash"
				want[prefix+"app_name_h99fffaa3"] = "slash"
				want[prefix+"team"] = "blue"
			}
			if len(f.Metric) != 3 || !maps.Equal(got, want) {
				t.Fatalf("%s: got %d rows with %v, want three rows with %v", f.GetName(), len(f.Metric), got, want)
			}
			checked++
		}
		if checked != 3 {
			t.Fatalf("checked %d families, want 3", checked)
		}
		slices.Reverse(keys)
	}
}
