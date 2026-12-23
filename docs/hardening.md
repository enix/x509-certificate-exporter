# Hardening

Operational guidance for running the x509-certificate-exporter with a
strong supply-chain and runtime posture. The page is grouped by concern;
sections are independent and can be applied piecemeal.

- [Verifying release authenticity](#verifying-release-authenticity) —
  cosign / SLSA / SBOM commands and what each one proves
- [Trust chain](#trust-chain) — the keyless model and why it's
  designed-in
- [Pinning to immutable digests](#pinning-to-immutable-digests) — the
  difference between a tag and a digest, and why pinning matters even
  with signed images
- [Automating verification](#automating-verification) — how to wire
  cosign verification into CI and into cluster admission

## Verifying release authenticity

Every tagged release is signed and attested by the
[release workflow](../.github/workflows/release.yaml) running on
GitHub Actions. Consumers can verify what they pull before trusting it
— no vendor key distribution required, no GPG dance.

### Container images

The release workflow signs the multi-platform index with
[Cosign](https://docs.sigstore.dev/cosign/overview/). Each Linux image
(`amd64`, `arm64`, `riscv64`) has its own signed [CycloneDX](https://cyclonedx.org)
SBOM attestation. The index lists the digest of each platform manifest.

**Migration for SBOM consumers.** Keep verifying the signature on the
index. Change `cosign verify-attestation` to target the platform manifest
digest. A policy requiring an SBOM on the index will reject new releases.
If the deployment can run on multiple architectures, check every eligible
platform before deployment and pin the verified index digest.

#### Verify the index and select a platform

Use Bash with Cosign 3, Docker Buildx and jq. Set `VERSION` to a release
using per-platform SBOMs, without the leading `v`. The same steps work
with `quay.io/enix/...` and `docker.io/enix/...`.

```bash
set -euo pipefail
repo=ghcr.io/enix/x509-certificate-exporter
tag="${VERSION:?Set VERSION to the release version}"  # or "${VERSION}-busybox"
arch=arm64
trust=(
  --certificate-identity "https://github.com/enix/x509-certificate-exporter/.github/workflows/release.yaml@refs/tags/v${VERSION}"
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
)

index=$(cosign verify "${trust[@]}" --output json "$repo:$tag" |
  jq -er '.[0].critical.image["docker-manifest-digest"]')

child=$(docker buildx imagetools inspect --raw "$repo@$index" |
  jq -er --arg arch "$arch" '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch)]
    | if length == 1 then .[0].digest else error("expected one platform manifest") end')
```

The first command verifies the index against the release workflow identity
for that Git tag. The second reads the verified index by digest, so moving
the image tag between commands cannot change the selected manifest.

#### Verify the platform SBOM

Continue in the same shell. The signed attestation must refer to the
selected manifest. This example saves the SBOM and looks up a Go dependency.

```bash
cosign verify-attestation "${trust[@]}" --type cyclonedx "$repo@$child" |
  jq -e '.payload | @base64d | fromjson | .predicate' > sbom.cdx.json

jq -r '.components[] | select(.name | contains("k8s.io/client-go"))
       | "\(.name)@\(.version)"' sbom.cdx.json
```

Earlier releases, including 4.2.7, attached the `linux/amd64` SBOM to the
index. For those releases only, use `"$repo@$index"` as the attestation
target. Never fall back to it automatically when a platform check fails.

### Helm chart

The Helm chart is published as a cosign-signed OCI artifact.

```sh
helm pull oci://quay.io/enix/charts/x509-certificate-exporter --version 4.0.0
cosign verify quay.io/enix/charts/x509-certificate-exporter:4.0.0 \
  --certificate-identity-regexp '^https://github\.com/enix/x509-certificate-exporter/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The chart's `image.digest` Helm value lets you pin the rendered Pod
spec to a specific image digest (see [Pinning to immutable digests](#pinning-to-immutable-digests)
below).

### Binary releases

Binaries ship with a
[SLSA Build Level 3](https://slsa.dev/spec/v1.0/levels#build-l3)
provenance attestation, signed via Sigstore (Fulcio + Rekor) and
uploaded to GitHub's native [Attestations API][gh-attest]. Verify with
the GitHub CLI:

```sh
gh attestation verify x509-certificate-exporter-v4.0.0-linux-amd64.tar.gz \
  --owner enix \
  --source-ref refs/tags/v4.0.0
```

[gh-attest]: https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds

A passing verification proves the archive was produced by this repo's
release workflow at the named tag, on a GitHub-hosted runner. SLSA-3
implies the build ran in a non-tampered, ephemeral, isolated environment —
an attacker who compromises a maintainer's local laptop cannot forge a
release that passes this check.

A `checksums.txt` file is also published next to each release for
byte-level integrity checks. It carries its own cosign keyless
signature in a sigstore bundle (`checksums.txt.sigstore.json`) — a
faster path than SLSA when you only need "the maintainer of this repo
signed these hashes":

```sh
# Verify the cosign signature on checksums.txt, then verify each
# archive's hash from there.
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/enix/x509-certificate-exporter/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

The bundle is a single self-contained file (introduced as the cosign
v3 default — replaces the legacy `.sig` + `.pem` pair). For the
strongest binary provenance signal, prefer `gh attestation verify`
above; the bundle is the lighter alternative when you don't need the
full SLSA-3 contract.

### Stricter verification: pinning identity to workflow and tag

The verification commands above use `--certificate-identity-regexp` for
ergonomics — the same command works across releases and survives a future
rename of the release workflow. A more defensive consumer can pin the
certificate identity to **exactly this workflow file at exactly this tag**:

```sh
cosign verify ghcr.io/enix/x509-certificate-exporter:4.0.0 \
  --certificate-identity \
    'https://github.com/enix/x509-certificate-exporter/.github/workflows/release.yaml@refs/tags/v4.0.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

This tightens the contract to *exactly that workflow, exactly that tag*:
no other workflow path in the repo, no other ref, can produce a signature
that passes — even one signed legitimately by an unrelated job in the
same repository. The trade-off is that the command must be updated on
every release.

Paranoid consumers (compliance-driven environments, supply-chain audit
tooling, downstream integrators rebuilding their own images on top) should
prefer this form and parameterize the tag in their automation.

## Trust chain

The whole pipeline is **keyless** — there is no long-lived private
key held by a maintainer or CI secret. Each release run mints a
short-lived (~10 minutes) signing certificate from
[Fulcio](https://docs.sigstore.dev/fulcio/overview/), signs the
artifacts, and immediately discards the key. The mapping from
"signature on disk" to "person/system that signed" is enforced by
three independent properties:

- **OIDC binding**. Fulcio issues the certificate only after
  validating an OIDC token from a trusted issuer (here:
  `https://token.actions.githubusercontent.com`). The token's claims —
  workflow path, repository, ref, run ID — are baked into the
  certificate's SAN and OID extensions.
- **Transparency log**. Rekor records the signing event in a public
  append-only Merkle tree. Any later attempt to swap an artifact and
  re-sign it leaves a visible trail.
- **TUF-rooted CA chain**. The Fulcio root CA is delivered through
  [The Update Framework](https://theupdateframework.io/) so cosign
  clients can detect compromise of the Sigstore infrastructure itself.

The practical consequence: an attacker who compromises a maintainer's
laptop, GitHub account password, or even a runner secret cannot
produce a passing `cosign verify` — they would also need to make the
release flow run **inside the official workflow**, on an official
runner, and that signing event would still appear in Rekor.

## Pinning to immutable digests

A tag (`:4.0.0`, `:latest`, …) is mutable. A digest (`@sha256:abc…`)
is not. Cosign signatures are anchored to digests, not tags — so a
verification on a tag implicitly resolves the tag *now* and then
verifies the digest. Two consequences:

1. **Pin in production manifests** to the digest, not the tag. The
   chart's `image.digest` value handles this:

   ```yaml
   image:
     repository: quay.io/enix/x509-certificate-exporter
     tag: "4.0.0"               # cosmetic, for readability
     digest: "sha256:abcdef…"   # actually used by Pod spec
   ```

   To find the current digest for a tag:

   ```sh
   crane digest quay.io/enix/x509-certificate-exporter:4.0.0
   # or, without crane:
   docker buildx imagetools inspect quay.io/enix/x509-certificate-exporter:4.0.0 \
     --format '{{ .Manifest.Digest }}'
   ```

2. **Verify the digest, not the tag**, in scripted contexts. Otherwise
   a TOCTOU window exists between "I checked tag X" and "the runtime
   pulled tag X" — they could resolve to different images.

   ```sh
   ref="quay.io/enix/x509-certificate-exporter:4.0.0"
   digest=$(crane digest "$ref")
   cosign verify "${ref%:*}@${digest}" \
     --certificate-identity-regexp '^https://github\.com/enix/x509-certificate-exporter/' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

The [release script](../scripts/attest-image-sboms.py) reads each index
by the digest recorded at push time. It checks the platform list against
GoReleaser's build metadata before scanning and attesting the individual
manifest digests.

## Automating verification

### In a CI pipeline

Drop a verification step before any deploy stage. A typical GitHub
Actions snippet:

```yaml
- uses: sigstore/cosign-installer@<sha>  # SHA-pinned in your repo
- name: Verify exporter image
  run: |
    cosign verify quay.io/enix/x509-certificate-exporter:${{ env.VERSION }} \
      --certificate-identity-regexp '^https://github\.com/enix/x509-certificate-exporter/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The verification is offline-friendly past the initial Sigstore TUF
fetch — useful for air-gapped CI runners that can reach the registry
but not the public internet.

### At cluster admission

For Kubernetes clusters, enforce the verification on every Pod admission
rather than trusting CI alone. Two production-grade options:

- **[sigstore/policy-controller](https://github.com/sigstore/policy-controller)**
  — a dedicated admission controller for cosign signatures. Declarative
  `ClusterImagePolicy` resources match images by repository pattern and
  require a passing keyless cosign verification with a configured
  identity:

  ```yaml
  apiVersion: policy.sigstore.dev/v1beta1
  kind: ClusterImagePolicy
  metadata:
    name: enix-x509-exporter
  spec:
    images:
      - glob: "**/enix/x509-certificate-exporter*"
    authorities:
      - keyless:
          identities:
            - issuer: https://token.actions.githubusercontent.com
              subjectRegExp: ^https://github\.com/enix/x509-certificate-exporter/
  ```

- **[Kyverno](https://kyverno.io/)** with the `verifyImages` rule —
  same outcome, broader policy framework. Useful if you already run
  Kyverno for other admission rules.

Both controllers cache verification results per-digest, so the
runtime cost is one-shot per image even at high pod-churn rates.
