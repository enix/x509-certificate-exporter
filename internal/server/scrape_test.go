package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
)

func status(h http.Handler, path string) int {
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, path, nil))
	return resp.Code
}

func TestMetricsCollectsOneRequestAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		collections, finish := make(chan struct{}, 100), make(chan struct{})
		var logs bytes.Buffer
		h := Build(Options{
			Registry: prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
				collections <- struct{}{}
				<-finish
				return nil, nil
			}),
			Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		}).Handler

		const surplus = 3
		codes := make(chan int, 100)
		for range maxOpenScrapes + surplus {
			go func() { codes <- status(h, "/metrics") }()
		}
		synctest.Wait()
		if len(collections) != 1 {
			t.Fatalf("%d collections at the same time", len(collections))
		}
		start := time.Now()
		for _, path := range []string{"/", "/healthz", "/readyz"} {
			if got := status(h, path); got != http.StatusOK || time.Since(start) != 0 {
				t.Errorf("%s while all places are taken: %d after %s", path, got, time.Since(start))
			}
		}

		// Only the request that collects is still served after the wait.
		time.Sleep(scrapeWait)
		synctest.Wait()
		if len(codes) != maxOpenScrapes+surplus-1 {
			t.Fatalf("%d answers after the wait", len(codes))
		}
		for len(codes) > 0 {
			if got := <-codes; got != http.StatusServiceUnavailable {
				t.Errorf("request without a turn: %d", got)
			}
		}
		if got := strings.Count(logs.String(), "too many simultaneous requests"); got != 1 {
			t.Errorf("want one warning for all refused requests, got %d", got)
		}
		close(finish)
		if first, next := <-codes, status(h, "/metrics"); first != http.StatusOK || next != http.StatusOK {
			t.Errorf("first request %d, next request %d", first, next)
		}
	})
}

// slowClient takes its answer when the test allows it.
type slowClient struct {
	http.ResponseWriter
	read chan struct{}
}

func (c slowClient) Write(p []byte) (int, error) {
	<-c.read
	return len(p), nil
}

func TestMetricsSlowClients(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := prometheus.NewRegistry()
		reg.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "test"}))
		h := Build(Options{Registry: reg, Logger: nopLogger()}).Handler
		read := make(chan struct{})
		slow := func(n int) {
			for range n {
				go h.ServeHTTP(slowClient{httptest.NewRecorder(), read}, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			}
			synctest.Wait()
		}
		expect := func(code int, wait time.Duration) {
			t.Helper()
			start := time.Now()
			if got := status(h, "/metrics"); got != code || time.Since(start) != wait {
				t.Errorf("want %d after %s, got %d after %s", code, wait, got, time.Since(start))
			}
		}

		slow(maxOpenScrapes - 1)
		expect(http.StatusOK, 0)
		slow(1)
		expect(http.StatusServiceUnavailable, scrapeWait)

		// A waiting request takes the first free place.
		time.AfterFunc(time.Second, func() { read <- struct{}{} })
		expect(http.StatusOK, time.Second)

		// A client that disconnects stops waiting.
		slow(1)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil))
		if time.Since(start) != time.Second {
			t.Errorf("waited %s for a client that left", time.Since(start))
		}
		close(read)
	})
}

// The answer to a request without a turn must arrive before the server closes
// the connection.
func TestMetricsShortWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		finish := make(chan struct{})
		srv := httptest.NewTestServer(t, nil)
		srv.Config = Build(Options{
			Registry: prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
				<-finish
				return nil, nil
			}),
			Logger:       nopLogger(),
			WriteTimeout: 10 * time.Second,
		})
		get := func() (int, error) {
			resp, err := srv.Client().Get("http://example.com/metrics")
			if err != nil {
				return 0, err
			}
			return resp.StatusCode, resp.Body.Close()
		}
		go func() { _, _ = get() }()
		synctest.Wait()
		if code, err := get(); err != nil || code != http.StatusServiceUnavailable {
			t.Errorf("got status %d and error %v", code, err)
		}
		close(finish)
	})
}

func TestAnswerIsKeptCompressed(t *testing.T) {
	g := newScrapeGate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("series 1\n", 10_000))
	}), nopLogger(), time.Minute)
	g.collecting <- struct{}{}
	a := g.collect(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if a.body.Len() > 10_000 {
		t.Errorf("%d bytes in memory", a.body.Len())
	}
}

type answer struct {
	Proto    string
	Status   int
	Header   http.Header
	Length   int64
	Transfer []string
	Body     string
}

// The limit on simultaneous requests must not alter an answer.
func TestMetricsAnswer(t *testing.T) {
	series := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "test", Help: "Test."}, []string{"id"})
	for i := range 300 {
		series.WithLabelValues(strconv.Itoa(i)).Set(float64(i))
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(series)
	partial := prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
		families, _ := reg.Gather()
		return families, errors.New("one series is invalid")
	})
	failed := prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) { return nil, errors.New("no metrics") })
	const protobuf = "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited"

	for _, tc := range []struct {
		name, method, query, accept, encoding string
		gatherer                              prometheus.Gatherer
	}{
		{name: "text", gatherer: reg},
		{name: "text gzip", encoding: "gzip", gatherer: reg},
		{name: "text zstd", encoding: "zstd", gatherer: reg},
		{name: "protobuf", accept: protobuf, gatherer: reg},
		{name: "protobuf gzip", accept: protobuf, encoding: "gzip", gatherer: reg},
		{name: "openmetrics", accept: "application/openmetrics-text;version=1.0.0", encoding: "gzip", gatherer: reg},
		{name: "selected metric", query: "?name[]=other", gatherer: reg},
		{name: "head", method: http.MethodHead, gatherer: reg},
		{name: "head gzip", method: http.MethodHead, encoding: "gzip", gatherer: reg},
		{name: "post", method: http.MethodPost, gatherer: reg},
		{name: "partial error", encoding: "gzip", gatherer: partial},
		{name: "no metrics", gatherer: failed},
		{name: "no metrics gzip", encoding: "gzip", gatherer: failed},
	} {
		for _, http2 := range []bool{false, true} {
			t.Run(tc.name+" http2="+strconv.FormatBool(http2), func(t *testing.T) {
				ask := func(h http.Handler) answer {
					ts := httptest.NewUnstartedServer(h)
					if ts.EnableHTTP2 = http2; http2 {
						ts.StartTLS()
					} else {
						ts.Start()
					}
					defer ts.Close()
					req, err := http.NewRequest(tc.method, ts.URL+"/metrics"+tc.query, nil)
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Accept", tc.accept)
					req.Header.Set("Accept-Encoding", tc.encoding)
					resp, err := ts.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = resp.Body.Close() }()
					body, err := io.ReadAll(resp.Body)
					if err != nil {
						t.Fatal(err)
					}
					resp.Header.Del("Date")
					return answer{resp.Proto, resp.StatusCode, resp.Header, resp.ContentLength, resp.TransferEncoding, string(body)}
				}
				want := ask(promhttp.HandlerFor(tc.gatherer, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError}))
				got := ask(Build(Options{Registry: tc.gatherer, Logger: nopLogger()}).Handler)
				if got.Body != want.Body {
					t.Errorf("body differs: want %d bytes, got %d", len(want.Body), len(got.Body))
				}
				got.Body, want.Body = "", ""
				if !reflect.DeepEqual(got, want) {
					t.Errorf("want %+v\ngot  %+v", want, got)
				}
			})
		}
	}
}
