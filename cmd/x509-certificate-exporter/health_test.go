package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/enix/x509-certificate-exporter/v4/internal/config"
	"github.com/enix/x509-certificate-exporter/v4/internal/server"
	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
	"github.com/enix/x509-certificate-exporter/v4/pkg/registry"
)

type stoppedSource struct{ panicOnRun bool }

func (stoppedSource) Name() string { return "test" }

func (s stoppedSource) Run(context.Context, cert.Sink) error {
	if s.panicOnRun {
		panic("source failed")
	}
	return errors.New("source failed")
}

func sourceHealthCheck(t *testing.T, reg *registry.Registry) func(float64) {
	t.Helper()
	gatherer := prometheus.NewPedanticRegistry()
	gatherer.MustRegister(reg)
	return func(want float64) {
		t.Helper()
		families, err := gatherer.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range families {
			if f.GetName() == "x509_source_up" {
				if len(f.Metric) != 1 {
					t.Fatalf("got %d source_up series, want 1", len(f.Metric))
				}
				if got := f.Metric[0].GetGauge().GetValue(); got != want {
					t.Fatalf("source_up = %v, want %v", got, want)
				}
				return
			}
		}
		t.Fatal("source_up missing")
	}
}

func TestPreInitOnlyWatchedResources(t *testing.T) {
	for _, tc := range []struct {
		resource, kind string
	}{
		{"secrets", cert.KindKubeSecret},
		{"configmaps", cert.KindKubeConfigMap},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			s := config.Source{
				Kind: config.KindKubernetes, Name: "cluster",
				Secrets:    &config.SecretsCfg{Types: []config.SecretTypeCfg{{}, {}}},
				ConfigMaps: &config.ConfigMapsCfg{},
			}
			if tc.resource == "secrets" {
				s.Secrets.Types[1].KeyPatterns = []string{"cert"}
			} else {
				s.ConfigMaps.KeyPatterns = []string{"cert"}
			}
			reg := registry.New(registry.Config{}, slog.New(slog.DiscardHandler))
			preInitSourceMetrics(reg, s)
			g := prometheus.NewPedanticRegistry()
			g.MustRegister(reg)
			families, err := g.Gather()
			if err != nil {
				t.Fatal(err)
			}
			want := map[string][2]string{
				"x509_kube_watch_resyncs_total":    {"resource", tc.resource},
				"x509_kube_transport_errors_total": {"resource", tc.resource},
				"x509_source_errors_total":         {"source_kind", tc.kind},
			}
			for _, family := range families {
				label, ok := want[family.GetName()]
				if !ok {
					continue
				}
				for _, m := range family.Metric {
					for _, pair := range m.Label {
						if pair.GetName() == label[0] {
							if pair.GetValue() != label[1] {
								t.Errorf("%s: %s = %q, want %q", family.GetName(), label[0], pair.GetValue(), label[1])
							}
							delete(want, family.GetName())
						}
					}
				}
			}
			if len(want) > 0 {
				t.Fatalf("missing metrics: %v", want)
			}
		})
	}
}

func TestPreInitOnlyEnabledInformers(t *testing.T) {
	reg := registry.New(registry.Config{}, slog.New(slog.DiscardHandler))
	preInitSourceMetrics(reg, config.Source{
		Name: "cluster", Kind: config.KindKubernetes,
		Namespaces: &config.Namespaces{ExcludeLabels: []string{"ignore"}},
		ConfigMaps: &config.ConfigMapsCfg{KeyPatterns: []string{"cert"}},
	})
	preInitSourceMetrics(reg, config.Source{
		Name: "admission", Kind: config.KindCABundle,
		CABundles: &config.CABundlesCfg{Resources: config.CABundleResources{Validating: true, CRDConversion: true}},
	})
	g := prometheus.NewPedanticRegistry()
	g.MustRegister(reg)
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var got, want, resyncs []string
	for _, family := range families {
		if family.GetName() != "x509_kube_watch_resyncs_total" && family.GetName() != "x509_kube_transport_errors_total" {
			continue
		}
		for _, m := range family.Metric {
			labels := map[string]string{}
			for _, pair := range m.Label {
				labels[pair.GetName()] = pair.GetValue()
			}
			if m.GetCounter().GetValue() != 0 {
				t.Errorf("nonzero initial counter for %v", labels)
			}
			resource := labels["source_name"] + "/" + labels["resource"]
			if family.GetName() == "x509_kube_watch_resyncs_total" {
				resyncs = append(resyncs, resource)
			} else {
				got = append(got, resource+"/"+labels["reason"])
			}
		}
	}
	if !slices.Equal(resyncs, []string{"cluster/configmaps"}) {
		t.Errorf("resync counters = %v, want only cluster/configmaps", resyncs)
	}
	for _, resource := range []string{"cluster/namespaces", "cluster/configmaps", "admission/ValidatingWebhookConfiguration", "admission/CustomResourceDefinition"} {
		for _, reason := range []string{"list_failed", "watch_start_failed", "watch_error_event"} {
			want = append(want, resource+"/"+reason)
		}
	}
	want = append(want, "cluster/namespaces/namespace_sync_failed", "cluster/configmaps/watch_flapped")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("transport counters = %v, want %v", got, want)
	}
}

func TestSourceHealthAtStartupAndExit(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	reg := registry.New(registry.Config{}, logger)
	check := sourceHealthCheck(t, reg)
	s := config.Source{Name: "test", Kind: config.KindKubernetes}
	preInitSourceMetrics(reg, s)
	check(0)
	for _, panicOnRun := range []bool{false, true} {
		reg.MarkSourceUp(s.Kind, s.Name, true)
		check(1)
		runSource(t.Context(), s, stoppedSource{panicOnRun: panicOnRun}, reg, logger)
		check(0)
	}
}

func TestSourceHealthRecoveryDoesNotAdvanceReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "kubeconfig")
		s := config.Source{Name: "test", Kind: config.KindKubeconfig, Paths: []string{path}, RefreshInterval: new(time.Minute)}
		logger := slog.New(slog.DiscardHandler)
		reg := registry.New(registry.Config{}, logger)
		check := sourceHealthCheck(t, reg)
		readiness := &server.Readiness{}
		agg := server.NewAggregate(readiness, 2)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		src, err := buildSource(ctx, s, config.Default(), agg.Reach(), reg, logger)
		if err != nil {
			t.Fatal(err)
		}
		preInitSourceMetrics(reg, s)
		go runSource(ctx, s, src, reg, logger)
		synctest.Wait()
		check(0)
		if err := os.WriteFile(path, []byte("clusters: []\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		check(1)
		if readiness.IsReady() {
			t.Fatal("one source counted twice towards /readyz")
		}
		agg.Reach()(true) // The other source finished initial sync.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		check(0)
		if !readiness.IsReady() {
			t.Fatal("source health reset /readyz")
		}
	})
}
