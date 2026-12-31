package registry

import (
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// The series of a certificate share their labels. Building them again for
// each series needs almost twice as many allocations.
func TestCollectAllocations(t *testing.T) {
	const certificates, limit = 100, 140
	r := New(Config{ExposeExpired: true}, nopLogger())
	for i := range certificates {
		r.Upsert(bundleFile(mkCert(t, "host-"+strconv.Itoa(i), int64(i+1)), "/certs/"+strconv.Itoa(i)+".pem"))
	}
	g := prometheus.NewRegistry()
	g.MustRegister(r)
	perCertificate := testing.AllocsPerRun(5, func() {
		if _, err := g.Gather(); err != nil {
			t.Fatal(err)
		}
	}) / certificates
	if perCertificate > limit {
		t.Errorf("%.0f allocations per certificate, want at most %d", perCertificate, limit)
	}
	t.Logf("%.0f allocations per certificate", perCertificate)
}
