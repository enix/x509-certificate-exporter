# Helm values examples

Choose one distribution file for the Linux nodes in your cluster. Check
the node labels, taints and host paths before installing. The chart also
watches TLS Secrets by default. Set `secretsExporter.enabled=false` for
node certificates only.

## Node certificates

| Example | What to check |
| --- | --- |
| [kubeadm](./distros/kubeadm.values.yaml) | Assumes [stacked etcd](https://kubernetes.io/docs/setup/best-practices/certificates/). Only the initial node gets `super-admin.conf`, so the shared watch omits it. |
| [VKS / TKGS](./distros/tkgs.values.yaml) | Guest cluster only. The reported layout is from Kubernetes v1.33.3+vmware.1-fips on Photon OS 5.0. Check the kubelet serving certificate on other releases. |
| [K3s](./distros/k3s.values.yaml) | Uses [default K3s paths](https://docs.k3s.io/cli/certificate). Even SQLite servers can have etcd certificates. Agentless servers cannot run a DaemonSet. |
| [RKE2](./distros/rke2.values.yaml) | Covers [dedicated etcd and control plane roles](https://docs.rke2.io/install/server_roles). Adjust the Rancher data directory and admin kubeconfig if relocated. |
| [k0s](./distros/k0s.values.yaml) | [Standalone controllers](https://docs.k0sproject.io/stable/architecture/) have no kubelet. The controller watch requires `--enable-worker` or `--single`. With no local etcd directory, omit the controller's `securityContext` override. |
| [Talos](./distros/talos.values.yaml) | Only the control plane watch skips the kubelet's directory check for `/system/secrets`. It reads the API server and etcd certificates plus the scheduler and controller manager kubeconfigs. |
| [OpenShift](./distros/openshift.values.yaml) | Follows the stable `*-certs` trees under `/etc/kubernetes/static-pod-resources`. The operators [replace directories on rotation](https://github.com/openshift/library-go/blob/release-4.22/pkg/operator/staticpod/internal/atomicdir/sync.go). Old static Pod revisions are excluded. |

Local checks covered K3s v1.37.4+k3s1, k0s v1.37.4+k0s.0 (both
`--single` and `--enable-worker`), Talos v1.14.9 and a kubeadm control
plane using `kindest/node:v1.36.4`. RKE2 and OpenShift paths were checked
against upstream sources.

On kubeadm, VKS and Talos, check whether the kubelet uses
[`serverTLSBootstrap`](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-certs/).
If it does, replace `kubelet.crt` with `kubelet-server-current.pem`.
Watch the rotating client certificate directly. Adding `kubelet.conf`
can produce `read_failed` when it references a file outside the
[kubeconfig mounts](../../chart/README.md#metrics-for-node-certificates-hostpath).

## Permissions

Use a dedicated namespace where the admission policy allows `hostPath`.
Both [Baseline and Restricted](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
forbid these volumes. The chart mounts entire directories read-only.
The exporter can also read private keys if the mount and file permissions
allow it. Restrict access to these Pods.

The Talos and k0s control plane examples add `DAC_READ_SEARCH` to read
files or list directories owned by other users. This bypasses Unix read
and directory search permissions. Check SELinux policy separately.

On OpenShift, grant the node ServiceAccount the
[`hostmount-anyuid` SCC](https://github.com/openshift/cluster-kube-apiserver-operator/blob/release-4.22/bindata/bootkube/scc-manifests/0000_20_kube-apiserver-operator_00_scc-hostmount-anyuid.yaml)
in the release namespace. For the release name below, run
`oc adm policy add-scc-to-user hostmount-anyuid -z x509-certificate-exporter-node -n x509-monitoring`.
For a different name, check `spec.template.spec.serviceAccountName` in
the rendered DaemonSet. The Secrets Deployment uses a separate account.

## Install and verify

Run from the repository root after preparing the namespace. Replace
`kubeadm.values.yaml` with your distribution file.

```sh
kubectl get nodes --show-labels
helm install x509-certificate-exporter \
  oci://quay.io/enix/charts/x509-certificate-exporter \
  --namespace x509-monitoring \
  --values docs/examples/distros/kubeadm.values.yaml
kubectl -n x509-monitoring get daemonsets,pods -o wide
```

Without the Prometheus Operator CRDs, add
`--set prometheusServiceMonitor.create=false,prometheusRules.create=false`
to the Helm command and configure scraping separately.

Check the expected nodes for each DaemonSet. In Prometheus, look for
`x509_source_up == 0` and inspect `x509_source_errors_total` by reason.
Compare the `filepath` labels on `x509_cert_not_after` with the files on
each node. A pattern can match nothing while the source stays healthy.

## Other examples

- [NetworkPolicy](./network-policy.values.yaml) admits only the `monitoring`
  namespace to the metrics port. Adapt the namespace selector.
- [RBAC proxy with cert-manager](./rbac-proxy-cert-manager.values.yaml)
  uses a `ClusterIssuer` that can issue certificates for Service DNS names.
  Supply the trusted CA in `monitoring-ca/ca.crt` (a ConfigMap in the
  monitor namespace). Choose a unique serving Secret name for each
  release. For existing installations, follow the
  [proxy migration steps](../../chart/README.md#renewing-the-rbac-proxy-certificate).
- The [node pool example](./hostpath-rich.values.yaml) shows separate selectors and
  watches for kubeadm, Ceph and strongSwan. Use it in place of a distribution file.
- [Secrets and ConfigMaps](./secrets-tuned.values.yaml) can be supplied as
  a second values file. Adapt the scheduling rules, namespace labels and
  keystore references. Replace the bcrypt placeholder. All exporter Pods
  mount `x509-exporter-server-tls` with the server certificate, key and
  client CA. The ServiceMonitor reads `username`, `password`, `ca.crt`,
  `tls.crt` and `tls.key` from `x509-exporter-scrape-creds` in its namespace.
