package k8s

import (
	"context"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// A connection that accepts the request but never sends response headers.
// The server-side watch timeout cannot protect us from a stalled proxy.
type silentTransport struct{}

func (silentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestDirectWatchStartTimeout(t *testing.T) {
	for _, resource := range []string{"secrets", "configmaps"} {
		t.Run(resource, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, err := kubernetes.NewForConfig(&rest.Config{
					Host: "https://cluster.invalid", Transport: silentTransport{},
				})
				if err != nil {
					t.Fatal(err)
				}
				rec := &recordingRecorder{}
				src := New(Options{Name: "test", Client: client, Recorder: rec, DisablePeriodicResync: true}, nopLogger())
				open := src.watchSecretLoop
				if resource == "configmaps" {
					open = src.watchConfigMapLoop
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*ListRequestTimeout)
				defer cancel()
				start := time.Now()
				relist, backoff := open(ctx, &fakeSink{}, "1")
				if elapsed := time.Since(start); elapsed != ListRequestTimeout {
					t.Fatalf("opening WATCH took %v, want %v", elapsed, ListRequestTimeout)
				}
				if !relist || !backoff || len(rec.calls) != 1 || rec.calls[0] != [3]string{"test", resource, cert.ReasonWatchStartFailed} {
					t.Fatalf("relist=%t, backoff=%t, errors=%v, want a failed start and retry", relist, backoff, rec.calls)
				}
			})
		})
	}
}
