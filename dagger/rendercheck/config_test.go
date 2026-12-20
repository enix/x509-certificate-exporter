package rendercheck

import "testing"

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
