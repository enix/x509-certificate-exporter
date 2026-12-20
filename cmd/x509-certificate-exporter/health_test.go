package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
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
