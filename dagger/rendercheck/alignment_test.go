package rendercheck

import (
	"strings"
	"testing"
)

func TestValidateMountAlignment(t *testing.T) {
	// Use short volume names so the test doesn't depend on Helm's hashing.
	const config = `
kind: ConfigMap
metadata: {name: release-name-x509-certificate-exporter-all-modes}
data:
  config.yaml: |
    sources:
      - kind: file
        paths:
          - /mnt/dir-pki/*
          - /mnt/dir-pods/**/*.pem
          - /mnt/dir-pods/**/tls/*.crt
          - /mnt/dir-certs/*.crt
          - /mnt/dir-certs/*.pem
          - /mnt/dir-pods/*.cer
          - /mnt/file-admin/admin-cert.pem
          - /mnt/file-admin/worker.crt
          - /mnt/dir-pki/ca.crt
          - "/mnt/file-site/cert: node.pem"
        pathMappings:
          - {from: /etc/kubernetes/pki, to: /mnt/dir-pki}
          - {from: /var/lib/kubelet/pods, to: /mnt/dir-pods}
          - {from: /etc/ssl/certs, to: /mnt/dir-certs}
          - {from: /etc/kubernetes, to: /mnt/file-admin}
          - {from: "/etc/pki #1", to: /mnt/file-site}
      - kind: kubeconfig
        paths: [/mnt/file-admin/admin.conf, /mnt/file-admin/scheduler.conf, "/mnt/kube-site/client #2.conf"]
        pathMappings:
          - {from: /etc/kubernetes, to: /mnt/file-admin}
          - {from: "/etc/site: west", to: /mnt/kube-site}
`
	const daemonSet = `
kind: DaemonSet
metadata: {name: release-name-x509-certificate-exporter-all-modes}
spec:
  template:
    spec:
      volumes:
        - {name: config, configMap: {name: release-name-x509-certificate-exporter-all-modes}}
        - {name: dir-pki, hostPath: {path: /etc/kubernetes/pki}}
        - {name: dir-pods, hostPath: {path: /var/lib/kubelet/pods}}
        - {name: dir-certs, hostPath: {path: /etc/ssl/certs}}
        - {name: file-admin, hostPath: {path: /etc/kubernetes}}
        - {name: file-site, hostPath: {path: "/etc/pki #1"}}
        - {name: kube-site, hostPath: {path: "/etc/site: west"}}
      containers:
        - name: x509-certificate-exporter
          volumeMounts:
            - {name: config, mountPath: /etc/x509-certificate-exporter}
            - {name: dir-pki, mountPath: /mnt/dir-pki}
            - {name: dir-pods, mountPath: /mnt/dir-pods}
            - {name: dir-certs, mountPath: /mnt/dir-certs}
            - {name: file-admin, mountPath: /mnt/file-admin}
            - {name: file-site, mountPath: /mnt/file-site}
            - {name: kube-site, mountPath: /mnt/kube-site}
`
	const rendered = config + "---\n" + daemonSet
	const unrelated = `---
kind: ConfigMap
metadata: {name: release-name-x509-certificate-exporter-secrets}
data:
  config.yaml: |
    sources: [{kind: cabundle}]
`
	report, err := ValidateMountAlignment(rendered + unrelated)
	if err != nil || !strings.Contains(report, "13 scan path(s) aligned in DaemonSet release-name-x509-certificate-exporter-all-modes") {
		t.Errorf("unexpected report %q, err %v", report, err)
	}

	for _, tc := range []struct{ name, manifest, want string }{
		{"empty", "", "ConfigMap"},
		{"truncated trailing document", rendered + "---\nkind: [", "yaml decode"},
		{"malformed config", strings.Replace(rendered, "sources:", "sources: [", 1), "nested config.yaml"},
		{"unrelated", unrelated, "ConfigMap"},
		{"missing config", daemonSet, "ConfigMap"},
		{"missing daemonset", config, "DaemonSet"},
		{"missing exporter", strings.Replace(rendered, "- name: x509-certificate-exporter", "- name: sidecar", 1), "missing exporter"},
		{"duplicate daemonset", rendered + "---\n" + daemonSet, "duplicate DaemonSet"},
		{"duplicate config", rendered + "---\n" + config, "duplicate ConfigMap"},
		{"empty paths", strings.Replace(rendered, `[/mnt/file-admin/admin.conf, /mnt/file-admin/scheduler.conf, "/mnt/kube-site/client #2.conf"]`, "[]", 1), "path mapping"},
		{"wrong pair", strings.ReplaceAll(rendered, "-all-modes", "-other"), "ConfigMap"},
		{"missing data", strings.Replace(rendered, "config.yaml", "other.yaml", 1), "config.yaml"},
		{"wrong config volume", strings.Replace(rendered, "configMap: {name: release-name", "configMap: {name: other", 1), "ConfigMap"},
		{"sidecar mount", strings.Replace(rendered, "    - {name: kube-site, mountPath:", "- name: sidecar\n          volumeMounts:\n            - {name: kube-site, mountPath:", 1), "requires mountPath"},
		{"missing sources", strings.Replace(rendered, "sources:", "other:", 1), "missing host scan paths"},
		{"missing file source", strings.Replace(rendered, "kind: file", "kind: other", 1), "admin-cert.pem"},
		{"missing kubeconfig source", strings.Replace(rendered, "kind: kubeconfig", "kind: other", 1), "admin.conf"},
		{"wrong source type", strings.Replace(rendered, "kind: kubeconfig", "kind: file", 1), "kubeconfig"},
		{"missing scan on shared mount", strings.Replace(rendered, "- /mnt/dir-pods/**/tls/*.crt", "", 1), "**/tls/*.crt"},
		{"duplicate scan", strings.Replace(rendered, "/mnt/dir-certs/*.pem", "/mnt/dir-certs/*.crt", 1), "duplicate scan"},
		{"wrong host path", strings.Replace(rendered, "path: /etc/ssl/certs", "path: /etc/wrong", 1), "/etc/wrong"},
		{"duplicate volume", strings.Replace(rendered, "name: file-site, hostPath", "name: file-admin, hostPath", 1), "duplicate host-path volume"},
		{"duplicate mapping", strings.Replace(rendered, "to: /mnt/file-site", "to: /mnt/file-admin", 1), "duplicate file path mapping"},
		{"missing mapping", strings.Replace(rendered, `- {from: "/etc/site: west", to: /mnt/kube-site}`, "", 1), "missing kubeconfig path mappings"},
		{"duplicate host directory", strings.Replace(rendered, "path: /etc/ssl/certs", "path: /etc/kubernetes", 1), "mounted twice"},
		{"file-only directory in kubeconfig", strings.Replace(rendered, `- {from: "/etc/site: west", to: /mnt/kube-site}`, `- {from: /etc/ssl/certs, to: /mnt/dir-certs}`, 1), "invalid or duplicate kubeconfig"},
		{"wrong mapping", strings.Replace(rendered, "from: /etc/kubernetes", "from: /wrong", 1), "invalid or duplicate"},
		{"misaligned", strings.Replace(rendered, "mountPath: /mnt/dir-pki", "mountPath: /mnt", 1), "/mnt/dir-pki"},
		{"duplicate mount", strings.Replace(rendered, "mountPath: /mnt/dir-pki", "mountPath: /mnt/dir-pods", 1), "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateMountAlignment(tc.manifest)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
