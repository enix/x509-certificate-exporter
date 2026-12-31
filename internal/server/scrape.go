package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/time/rate"
)

const (
	// maxOpenScrapes is the number of /metrics requests served at a time. A
	// request keeps its place until its client has taken the answer.
	maxOpenScrapes = 5
	// scrapeWait is how long a request waits for its turn. The wait is
	// shorter if the server has a short write timeout.
	scrapeWait = 20 * time.Second
)

// scrapeGate bounds the memory used by /metrics. One request at a time
// collects and encodes the metrics. The answer goes to memory first, so that
// a slow client does not delay the next collection. The other requests wait,
// and receive 503 if their turn does not come.
type scrapeGate struct {
	next       http.Handler
	log        *slog.Logger
	wait       time.Duration
	places     chan struct{}
	collecting chan struct{}
	warnings   rate.Sometimes
}

func newScrapeGate(next http.Handler, log *slog.Logger, writeTimeout time.Duration) *scrapeGate {
	return &scrapeGate{
		next: next,
		log:  log,
		// The rest of the write timeout is needed to send the answer.
		wait:       min(scrapeWait, writeTimeout-writeTimeout/10),
		places:     make(chan struct{}, maxOpenScrapes),
		collecting: make(chan struct{}, 1),
		warnings:   rate.Sometimes{Interval: time.Minute},
	}
}

func (g *scrapeGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), g.wait)
	defer cancel()
	if !acquire(ctx, g.places) {
		g.refuse(w)
		return
	}
	defer release(g.places)
	if !acquire(ctx, g.collecting) {
		g.refuse(w)
		return
	}
	g.collect(w, r).send()
}

func (g *scrapeGate) collect(w http.ResponseWriter, r *http.Request) *scrapeAnswer {
	defer release(g.collecting)
	a := &scrapeAnswer{ResponseWriter: w}
	g.next.ServeHTTP(a, r)
	if a.packer != nil {
		_ = a.packer.Close()
	}
	return a
}

func (g *scrapeGate) refuse(w http.ResponseWriter) {
	g.warnings.Do(func() {
		g.log.Warn("too many simultaneous requests for /metrics, a request was not served", "limit", maxOpenScrapes, "wait", g.wait)
	})
	http.Error(w, "Too many simultaneous requests for /metrics.", http.StatusServiceUnavailable)
}

func acquire(ctx context.Context, slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func release(slots chan struct{}) { <-slots }

// scrapeAnswer keeps an answer in memory. An answer that the client wants
// without compression is much larger, so it is compressed here and unpacked
// while it is sent.
type scrapeAnswer struct {
	http.ResponseWriter
	body   bytes.Buffer
	packer *gzip.Writer
}

func (a *scrapeAnswer) Write(p []byte) (int, error) {
	if a.Header().Get("Content-Encoding") != "" {
		return a.body.Write(p)
	}
	if a.packer == nil {
		a.packer, _ = gzip.NewWriterLevel(&a.body, gzip.BestSpeed)
	}
	return a.packer.Write(p)
}

func (a *scrapeAnswer) send() {
	if a.packer == nil {
		_, _ = a.body.WriteTo(a.ResponseWriter)
		return
	}
	if unpacker, err := gzip.NewReader(&a.body); err == nil {
		_, _ = io.Copy(a.ResponseWriter, unpacker) //nolint:gosec // Write compressed this data.
	}
}
