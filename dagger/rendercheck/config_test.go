package rendercheck

import (
	"fmt"
	"testing"
)

func TestValidateConfigFixtureFilePollIntervals(t *testing.T) {
	const fixture = "hostpaths-interval-override"
	render := func(ds, interval string) string {
		return fmt.Sprintf(`---
kind: DaemonSet
metadata: {name: %[1]s}
spec:
  template:
    spec:
      volumes:
        - {name: config, configMap: {name: %[1]s}}
      containers:
        - name: x509-certificate-exporter
          volumeMounts:
            - {name: config, mountPath: /etc/x509-certificate-exporter}
---
kind: ConfigMap
metadata: {name: %[1]s}
data:
  config.yaml: |
    cache: {filePoll: {interval: "%[2]s"}}
`, "release-name-x509-certificate-exporter-"+ds, interval)
	}
	if err := ValidateConfigFixture(fixture, render("fallback", "300s")+render("secrets", "1m30s")); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfigFixture(fixture, render("fallback", "1m30s")+render("secrets", "300s")); err == nil {
		t.Error("accepted swapped DaemonSet intervals")
	}
}

func TestValidateConfigFixtureRefreshInterval(t *testing.T) {
	const rendered = `
kind: Deployment
metadata: {name: release-name-x509-certificate-exporter}
spec:
  template:
    spec:
      volumes:
        - {name: config, configMap: {name: release-name-x509-certificate-exporter-secrets}}
      containers:
        - name: x509-certificate-exporter
          volumeMounts:
            - {name: config, mountPath: /etc/x509-certificate-exporter}
---
kind: ConfigMap
metadata: {name: release-name-x509-certificate-exporter-secrets}
data:
  config.yaml: |
    sources:
      - kind: kubernetes
        name: cluster-secrets
`
	const fixture = "kubernetes-refresh-interval-disabled"
	if err := ValidateConfigFixture(fixture, rendered+`        refreshInterval: "0s"`); err != nil {
		t.Fatal(err)
	}
	for _, misplaced := range []string{
		`        secrets:
          refreshInterval: "0s"`,
		`      - kind: kubernetes
        name: other
        refreshInterval: "0s"`,
	} {
		if err := ValidateConfigFixture(fixture, rendered+misplaced); err == nil {
			t.Errorf("accepted misplaced interval:\n%s", misplaced)
		}
	}
}
