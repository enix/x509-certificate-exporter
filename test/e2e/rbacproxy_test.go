//go:build e2e

// rbacproxy e2e: scrapes /metrics on the auxiliary `x509ce-rbacproxy`
// release where the chart fronts the exporter with kube-rbac-proxy.
// Asserts that the proxy's Bearer-token gating actually rejects what
// it should reject — a regression in the chart's wiring (e.g. typo on
// `rbacProxy.enable` vs `rbacProxy.enabled`) would make `NoToken`
// return 200 instead of 401.
//
// `dev/seed/auxiliary.go` pre-creates two ServiceAccounts in the
// `x509ce-rbacproxy` namespace (one bound to a ClusterRole that allows
// GET /metrics, one not). We fetch a Bearer token for each via the
// TokenRequest API and assert the matching response code.
//
// It also asserts the proxy can't be bypassed: the exporter's own
// plain-HTTP listener must not answer on the Pod IP, only on loopback
// for the sidecar.
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	defaultRbacproxyURL     = "https://127.0.0.1:19896/metrics"
	rbacproxyNamespace      = "x509ce-rbacproxy"
	rbacproxyService        = "x509ce-rbacproxy-x509-certificate-exporter"
	rbacproxyAuthorizedSA   = "e2e-scraper-authorized"
	rbacproxyUnauthorizedSA = "e2e-scraper-unauthorized"
	// Chart defaults: `rbacProxy.upstreamListenPort`, and the probe port
	// auto-enabled whenever `rbacProxy.enabled`.
	rbacproxyUpstreamPort = 9091
	rbacproxyProbePort    = 8080
	// Where the bypass attempt runs from: a Pod of the main e2e release,
	// i.e. another Pod in another namespace. Its busybox image ships wget.
	outsiderNamespace = "x509ce-e2e"
	outsiderWorkload  = "deployment/x509-certificate-exporter"
)

func rbacproxyURL() string {
	if v := os.Getenv("E2E_RBACPROXY_URL"); v != "" {
		return v
	}
	return defaultRbacproxyURL
}

func k8sClient(t *testing.T) *kubernetes.Clientset {
	t.Helper()
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	return cs
}

// requestToken issues a TokenRequest for the named ServiceAccount and
// returns the resulting Bearer token. Lifetime is intentionally short —
// the test will use it within seconds.
func requestToken(t *testing.T, cs *kubernetes.Clientset, ns, sa string) string {
	t.Helper()
	ttl := int64(600)
	tr := &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{ExpirationSeconds: &ttl},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := cs.CoreV1().ServiceAccounts(ns).CreateToken(ctx, sa, tr, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("token request for %s/%s: %v", ns, sa, err)
	}
	return got.Status.Token
}

func rbacproxySecret(t *testing.T, cs *kubernetes.Clientset) *corev1.Secret {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const secretName = rbacproxyService + "-rbac-proxy-tls"
	secret, err := cs.CoreV1().Secrets(rbacproxyNamespace).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get proxy TLS Secret %s: %v", secretName, err)
	}
	return secret
}

// Match the monitors' trust anchor and Service DNS name even though
// the e2e client reaches the proxy through a localhost port-forward.
func newRbacproxyClient(t *testing.T, cs *kubernetes.Clientset) *http.Client {
	t.Helper()
	secret := rbacproxySecret(t, cs)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(secret.Data[corev1.TLSCertKey]) {
		t.Fatalf("no valid certificate in %s/%s", secret.Name, corev1.TLSCertKey)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: rbacproxyService + "." + rbacproxyNamespace + ".svc",
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// Exercise lookup against the installed Secret without disrupting live scrapes.
func TestRbacproxyRotation(t *testing.T) {
	const annotation = "x509-certificate-exporter.enix.io/rotation-id"
	live := rbacproxySecret(t, k8sClient(t))
	if live.Annotations[annotation] != "fixture-1" {
		t.Fatal("expected the initial rotation ID on the installed Secret")
	}
	for _, tc := range []struct {
		name, requested, want string
		rotate                bool
	}{
		{"Repeat", "fixture-1", "fixture-1", false},
		{"Clear", "", "fixture-1", false},
		{"Change", "fixture-2", "fixture-2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "helm", "template", rbacproxyNamespace, "../../chart",
				"--namespace", rbacproxyNamespace, "--values", "values-rbacproxy.yaml",
				"--is-upgrade", "--dry-run=server", "--show-only", "templates/rbacproxy-tls.secret.yaml",
				"--set-string", "rbacProxy.tls.rotationId="+tc.requested)
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("render proxy TLS Secret: %v", err)
			}
			var got corev1.Secret
			if err := yaml.Unmarshal(out, &got); err != nil {
				t.Fatalf("decode proxy TLS Secret: %v", err)
			}
			if id := got.Annotations[annotation]; id != tc.want {
				t.Errorf("rotation ID = %q, want %q", id, tc.want)
			}
			for _, k := range []string{corev1.TLSCertKey, corev1.TLSPrivateKeyKey} {
				if changed := !bytes.Equal(got.Data[k], live.Data[k]); changed != tc.rotate {
					t.Errorf("%s changed = %t, want %t", k, changed, tc.rotate)
				}
			}
			if _, err := tls.X509KeyPair(got.Data[corev1.TLSCertKey], got.Data[corev1.TLSPrivateKeyKey]); err != nil {
				t.Errorf("invalid proxy TLS pair: %v", err)
			}
		})
	}
}

func scrapeRbacproxy(t *testing.T, client *http.Client, bearer string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rbacproxyURL(), nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("scrape: %v", err)
	}
	return resp
}

// TestRbacproxy groups the three sub-cases. Tokens are fetched once
// per parent test (TokenRequest is fast but adds latency).
func TestRbacproxy(t *testing.T) {
	cs := k8sClient(t)
	authorizedToken := requestToken(t, cs, rbacproxyNamespace, rbacproxyAuthorizedSA)
	unauthorizedToken := requestToken(t, cs, rbacproxyNamespace, rbacproxyUnauthorizedSA)
	client := newRbacproxyClient(t, cs)

	t.Run("Authorized", func(t *testing.T) {
		// Same converge-then-assert pattern as secauth: the exporter
		// pod may still be coming up when the test starts.
		var resp *http.Response
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			resp = scrapeRbacproxy(t, client, authorizedToken)
			if resp.StatusCode == 200 {
				break
			}
			resp.Body.Close()
			time.Sleep(2 * time.Second)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status: got %d, want 200", resp.StatusCode)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "deny" {
			t.Errorf("exporter header through proxy: got %q, want deny", got)
		}
	})

	t.Run("NoToken", func(t *testing.T) {
		resp := scrapeRbacproxy(t, client, "")
		defer resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("status: got %d, want 401", resp.StatusCode)
		}
	})

	t.Run("Forbidden", func(t *testing.T) {
		resp := scrapeRbacproxy(t, client, unauthorizedToken)
		defer resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("status: got %d, want 403", resp.StatusCode)
		}
	})
}

// TestRbacproxyUpstreamLoopback dials the rbacproxy exporter Pod's IP
// from another Pod. The upstream port must refuse the connection: the
// exporter binds it to loopback, so /metrics is only reachable through
// kube-rbac-proxy. The probe port on that same IP must answer — it
// proves the route and the client tooling work, so a refusal can only
// come from the bind address.
func TestRbacproxyUpstreamLoopback(t *testing.T) {
	cs := k8sClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	pods, err := cs.CoreV1().Pods(rbacproxyNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/instance=x509ce-rbacproxy,app.kubernetes.io/component=secrets",
		FieldSelector: "status.phase=Running",
	})
	if err != nil {
		t.Fatalf("list rbacproxy pods: %v", err)
	}
	if len(pods.Items) == 0 || pods.Items[0].Status.PodIP == "" {
		t.Fatalf("no running rbacproxy exporter Pod with an IP in %s", rbacproxyNamespace)
	}
	podIP := pods.Items[0].Status.PodIP

	wget := func(port int, path string) (string, error) {
		url := fmt.Sprintf("http://%s%s", net.JoinHostPort(podIP, strconv.Itoa(port)), path)
		out, err := exec.CommandContext(ctx, "kubectl", "--namespace="+outsiderNamespace,
			"exec", outsiderWorkload, "--", "wget", "-q", "-T", "5", "-O", "-", url).CombinedOutput()
		return string(out), err
	}

	if !t.Run("ProbeReachable", func(t *testing.T) {
		var out string
		var err error
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if out, err = wget(rbacproxyProbePort, "/healthz"); err == nil {
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Fatalf("probe port %d on %s unreachable from another Pod: %v\n%s", rbacproxyProbePort, podIP, err, out)
	}) {
		t.Fatal("no working path from another Pod; the upstream check would be meaningless")
	}

	t.Run("UpstreamRefused", func(t *testing.T) {
		out, err := wget(rbacproxyUpstreamPort, "/metrics")
		if err == nil {
			t.Fatalf("upstream port %d on %s served /metrics to another Pod, bypassing kube-rbac-proxy", rbacproxyUpstreamPort, podIP)
		}
		if !strings.Contains(out, "Connection refused") {
			t.Fatalf("upstream port %d on %s: want connection refused, got %v\n%s", rbacproxyUpstreamPort, podIP, err, out)
		}
	})
}
