# Bugs and correctness

Functional defects, inconsistent state, concurrency, configuration, error handling and compatibility. Security, deployment and observability defects are in [report 02](02-security-deployment-and-ci.md), performance defects in [report 04](04-architecture-and-maintainability.md). Priorities and statuses are defined in the [README](README.md#priorities-and-statuses). All references are to the audited commit, or to v4.2.7 where the text says so.

## Summary

| ID | Priority | Status | Finding |
| --- | --- | --- | --- |
| [BUG-01](#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line) | P1 | Reproduced | A watched file that is absent or deleted leaves its source healthy, without an error or a log line |
| [BUG-02](#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole) | P2 | Reproduced | PKCS#12 stores with several keys, without a key or in BER are refused as a whole |
| [BUG-03](#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store) | P2 | Reproduced | One certificate refused by Go hides every other certificate of a JKS or PKCS#12 store |
| [BUG-04](#bug-04-certificates-that-cryptox509-refuses-expose-no-expiration-date) | P2 | Reproduced | Certificates that crypto/x509 refuses expose no expiration date |
| [BUG-05](#bug-05-the-migration-guide-says-that-version-3-metrics-are-unchanged-but-labels-and-meaning-differ) | P2 | Reproduced | The migration guide says that version 3 metrics are unchanged, but labels and meaning differ |
| [BUG-06](#bug-06-an-unreadable-home-directory-stops-an-exporter-that-only-uses-command-line-flags) | P2 | Reproduced | An unreadable home directory stops an exporter that only uses command line flags |
| [BUG-07](#bug-07-a-utf-8-byte-order-mark-hides-a-pem-certificate-without-any-error) | P3 | Reproduced | A UTF-8 byte order mark hides a PEM certificate without any error |
| [BUG-08](#bug-08-a-jceks-store-that-contains-a-secret-key-is-refused-as-a-whole) | P3 | Reproduced | A JCEKS store that contains a secret key is refused as a whole |
| [BUG-09](#bug-09-bytes-after-the-first-crl-in-a-der-file-or-pem-block-are-ignored-without-an-error) | P3 | Reproduced | Bytes after the first CRL in a DER file or PEM block are ignored without an error |
| [BUG-10](#bug-10-the-der-parser-reports-a-refused-crl-as-a-malformed-certificate-and-refuses-version-1-crls) | P3 | Reproduced | The DER parser reports a refused CRL as a malformed certificate, and refuses version 1 CRLs |
| [BUG-11](#bug-11-with-several-formats-a-parser-that-does-not-know-the-file-can-hide-the-real-error) | P3 | Reproduced | With several formats, a parser that does not know the file can hide the real error |
| [BUG-12](#bug-12-pem-blocks-with-the-older-label-x509-certificate-are-ignored-without-an-error) | P3 | Reproduced | PEM blocks with the older label `X509 CERTIFICATE` are ignored without an error |
| [BUG-13](#bug-13-the-kubeconfig-source-does-not-resolve-absolute-symbolic-links-through-the-path-mappings) | P3 | Reproduced | The kubeconfig source does not resolve absolute symbolic links through the path mappings |
| [BUG-14](#bug-14-an-emptied-kubeconfig-drops-its-certificates-without-an-error-or-a-log-line) | P3 | Reproduced | An emptied kubeconfig drops its certificates without an error or a log line |
| [BUG-15](#bug-15-recursive-patterns-export-each-certificate-of-a-secret-configmap-or-projected-volume-twice) | P3 | Reproduced | Recursive patterns export each certificate of a Secret, ConfigMap or projected volume twice |
| [BUG-16](#bug-16-a-rotated-passphrasefile-is-ignored-until-the-exporter-restarts) | P3 | Reproduced | A rotated `passphraseFile` is ignored until the exporter restarts |
| [BUG-17](#bug-17-a-negated-class--in-a-file-pattern-selects-the-characters-that-it-should-exclude) | P3 | Reproduced | A negated class `[^...]` in a file pattern selects the characters that it should exclude |
| [BUG-18](#bug-18-file-sources-reject-native-windows-paths-and-neither-the-error-nor-the-documentation-names-the-accepted-form) | P3 | Code inspection | File sources reject native Windows paths, and neither the error nor the documentation names the accepted form |
| [BUG-19](#bug-19---watch-kubeconf-no-longer-expands-patterns-and-the-migration-guide-does-not-mention-the-change-from-v3) | P3 | Reproduced | `--watch-kubeconf` no longer expands patterns, and the migration guide does not mention the change from v3 |
| [BUG-20](#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1) | P3 | Reproduced | A LIST that outlives its continue token starts again at page 1 |
| [BUG-21](#bug-21-kubeapiratelimitsenabled-false-still-limits-the-client-to-5-requests-per-second) | P3 | Reproduced | `kubeApiRateLimits.enabled: false` still limits the client to 5 requests per second |
| [BUG-22](#bug-22-a-new-keystore-stays-unread-for-up-to-an-hour-if-its-passphrase-get-fails-twice-in-two-seconds) | P3 | Reproduced | A new keystore stays unread for up to an hour if its passphrase GET fails twice in two seconds |
| [BUG-23](#bug-23-a-missing-serviceaccount-token-is-reported-as-not-running-in-cluster) | P3 | Reproduced | A missing ServiceAccount token is reported as "not running in-cluster" |
| [BUG-24](#bug-24-the-watchlist-fallback-of-client-go-is-counted-as-a-failed-watch) | P3 | Reproduced | The WatchList fallback of client-go is counted as a failed WATCH |
| [BUG-25](#bug-25-the-30-s-limit-on-opening-a-watch-fails-behind-nginx-with-response-buffering) | P3 | Reproduced | The 30 s limit on opening a WATCH fails behind nginx with response buffering |
| [BUG-26](#bug-26-the-exporter-keeps-running-without-its-probe-listener-when-the-address-cannot-be-bound) | P3 | Reproduced | The exporter keeps running without its probe listener when the address cannot be bound |
| [BUG-27](#bug-27-blocks-and-passphrase-settings-that-a-source-kind-does-not-use-are-ignored-without-a-warning) | P3 | Reproduced | Blocks and passphrase settings that a source kind does not use are ignored without a warning |
| [BUG-28](#bug-28-an-unfixed-panic-in-the-archived-yaml-parser-stops-a-kubeconfig-source-until-restart) | P3 | Reproduced | An unfixed panic in the archived YAML parser stops a kubeconfig source until restart |
| [BUG-29](#bug-29-one-failed-scan-of-a-file-or-directory-withdraws-its-certificates-and-resolves-firing-expiry-alerts) | P3 | Reproduced | One failed scan of a file or directory withdraws its certificates and resolves firing expiry alerts |
| [BUG-30](#bug-30-an-excludepaths-entry-without-a-leading-slash-or--excludes-nothing-and-no-message-says-so) | P3 | Reproduced | An `excludePaths` entry without a leading slash or `**/` excludes nothing, and no message says so |

## Findings

### BUG-01: A watched file that is absent or deleted leaves its source healthy, without an error or a log line

**P1** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `pkg/fileglob/fileglob.go:261` (a literal name is only compared with the directory entries that exist)
- `pkg/fileglob/fileglob.go:650`
- `pkg/source/file/file.go:236`
- `README.md:118` (promises an error reason)
- `docs/faq.md:47` (promises source errors)
- `chart/README.md.gotmpl:497` (names SourceErrors and SourceDown as the warning)
- `docs/migration-v3-to-v4.md:365` (replacement for the v3 alert, which covered missing files)
- `docs/examples/README.md:72` (the only passage that describes the real behavior)

**Trigger:** A `file` source (chart value `watchFiles`) names a literal path that does not exist while its parent directory can be listed: a typing error, a path of another Kubernetes distribution, or a certificate that is moved or deleted after a successful scan.

**Expected:** An absent literal path is reported, as `README.md`, the FAQ and the chart README state. The `kubeconfig` source does this for absent kubeconfigs and references, and v3.21.0 did it for files (`x509_read_errors 1`).

**Observed:** `x509_source_up` stays at 1, no error counter moves and no log line names the path. A path that never existed has no `x509_source_bundles` series, and a file deleted later loses its certificate series while that gauge falls to 0. The same silence applies when the path is a directory, a FIFO or a link that is not followed, and when a wildcard matches nothing. A missing or unreadable parent directory (`not_found`, `permission_denied`) and a broken link (`broken_symlink`) are reported and set the gauge to 0.

**Impact:** An operator believes that a certificate is monitored although no expiration alert can ever fire for it. When a watched file disappears, a firing expiration alert resolves as if the certificate had been renewed. Users who migrate from v3 lose a signal that they had.

**Evidence:** Eighteen file cases and five kubeconfig cases were run with this tag and with v4.2.7; both are silent for absent and deleted files. On a Kubernetes 1.37.4 node, the chart with an existing file and a misspelled name in the same directory exported `x509_source_up` 1, no errors and no warning, while an absent directory kept the Pod in `Pending` with `hostPath type check failed`. v3.21.0 reported `x509_read_errors 1` for an absent literal path, a wildcard without a match and a deleted file.

**Reproduction:**

The first source names an absent file. The other two show the signals that exist for an absent directory and an absent kubeconfig.

```bash
T=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -out "$T/ca.crt" -subj /CN=ca -days 90 2>/dev/null
cat > "$T/config.yaml" <<Y
server: {listen: "127.0.0.1:19793"}
sources:
- {kind: file, name: absent-file, refreshInterval: 1s, paths: ["$T/typo.crt"]}
- {kind: file, name: absent-directory, refreshInterval: 1s, paths: ["$T/no-such-dir/ca.crt"]}
- {kind: kubeconfig, name: absent-kubeconfig, refreshInterval: 1s, paths: ["$T/typo.conf"]}
Y
CGO_ENABLED=0 go build -o "$T/exporter" ./cmd/x509-certificate-exporter
env -u KUBECONFIG HOME="$T" timeout 4 "$T/exporter" --config "$T/config.yaml" >"$T/log" 2>&1 &
sleep 3
curl -s 127.0.0.1:19793/metrics | grep -E '^x509_source_(up|errors_total.* [1-9])'
wait; echo "log lines that name typo.crt: $(grep -c typo.crt "$T/log")"; rm -r "$T"
```

Result: `absent-file` has `x509_source_up` 1 and no error, `absent-directory` and `absent-kubeconfig` have 0 with `not_found` and `read_failed`, and no log line names `typo.crt`.

**Fix:** Recommended: after a scan, publish a failed input with the reason `not_found` for every include pattern without wildcards that produced neither an entry nor an error. The gauge, the log line and the lasting alert proposed in [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert) then cover this case without a second mechanism. Leave `x509_source_up` unchanged: the chart puts all file paths of a DaemonSet into one source, so a path that exists only on some nodes would keep the critical `SourceDown` alert active on the others and hide a later real failure. The new warning of [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert) then stays active on those nodes until the path has its own DaemonSet entry, so mention this in the upgrade notes. The chart escapes special characters as one-character classes such as `[[]`, which must count as literal. Alternative: also set `x509_source_up` to 0. This needs an opt-out for each path, a longer hold time for `SourceDown` and an upgrade note. `SourceErrors` cannot cover this case at the chart's 300-second interval, because one persistent error adds about three counts in 15 minutes. Correct the cited documents in both cases, and state that wildcards may match nothing.

**Regression test:** Run a file source over an absent literal path and over a file that is deleted after the first scan. Expect a failed input with the reason `not_found` in both cases, an unchanged `x509_source_up`, and no signal for a wildcard without a match. `TestReadErrorBundleDeletedWithPath`, `TestMultiFormatReplacement` and `TestWalkFailureTrackedUntilDisappearance` use literal paths and need new expectations.

**Priority:** A mistyped, moved or deleted certificate path in a supported configuration ends monitoring without an alert, an error count or a log line, and several documents promise one. For a path that was found before, the only trace is a lower `x509_source_bundles`; the FAQ has a query for it, but no rule of the chart uses it. It is not P0 because the operator can compare the exported `filepath` labels with the configuration, and v4.2.7 behaves the same.

**Related:** [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert), [OBS-06](02-security-deployment-and-ci.md#obs-06-one-failed-scan-of-a-host-file-source-can-raise-the-critical-sourcedown-alert).

### BUG-02: PKCS#12 stores with several keys, without a key or in BER are refused as a whole

**P2** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `pkg/cert/pkcs12/pkcs12.go:88` (accepts one container, and only certificates with the Java trust attribute)
- `pkg/cert/pkcs12/pkcs12.go:96` (requires one or two containers, exactly one private key and a key that Go can parse)
- `pkg/cert/pkcs12/pkcs12.go:106` (`Decode` calls `DecodeChain` again, so it adds nothing)
- `README.md:43` (announced without a restriction)
- `docs/metrics.md:852` (the listed causes do not include these files)
- `docs/faq.md:154` (only the passphrase alphabet is documented as a limit)

**Trigger:** Default output of common tools: a `keytool` store with two private keys (PKCS#12 is the default type since JDK 9); `openssl pkcs12 -export -nokeys` without `-jdktrust`; `pk12util` of NSS and the BouncyCastle provider, which write BER with indefinite lengths; `certtool` of GnuTLS with a key and more than one certificate, or with certificates only; a .NET export of several keys or of certificates only. Less common, on request: archives without a MAC that have a passphrase, SHA-384 as MAC or PRF, RSA-PSS or Ed448 private keys, Camellia encryption.

**Expected:** The exporter needs only the certificates. When the passphrase opens the archive, every certificate is exported, as the JKS parser already does for stores with several entries.

**Observed:** The archive yields no certificate and one `bad_pkcs12` error: `expected exactly one key bag`, `private key missing`, `indefinite length found (not DER)`, `expected between 1 and 2 items in the authenticated safe, but this file has 3`, `no MAC in data`, `MAC digest algorithm not supported` or `private key with unknown algorithm`. When a second key is added to a store that was monitored, the existing series disappear. The message appears only in the debug log.

**Impact:** Operators of Java servers with several certificates, of truststores made with OpenSSL, and of NSS, BouncyCastle or GnuTLS tooling get no expiration series for these files. The default `SourceErrors` alert needs more than five errors in 15 minutes, so a single refused store stays unnoticed. The workaround is to export the certificates to PEM next to the store and to repeat that at each renewal.

**Evidence:** Archives made with OpenSSL 4.0.4, keytool 25, NSS and GnuTLS 3.8.14: 7 of 14 are refused, while `openssl pkcs12 -nokeys` lists the certificates of all 14. Files written by .NET 8, BouncyCastle and the JDK 8, 17 and 21 behave in the same way. Running exporter: `keytool` adds a second key to a monitored store, `x509_cert_not_after` disappears, `bad_pkcs12` goes from 0 to 1, `x509_source_up` stays 1 and no log line appears at the default level. RFC 7292 declares `macData MacData OPTIONAL` and describes BER contents. The README of `go-pkcs12` v0.8.0 states that only DER files are supported. Archives with one key and its chain, made with the encoders of that library, which cert-manager uses, decode correctly.

**Reproduction:**

```bash
d=$(mktemp -d)
for n in web api; do keytool -genkeypair -keyalg RSA -alias $n -dname CN=$n -keystore "$d/two.p12" -storepass secret 2>/dev/null; [ $n = web ] && cp "$d/two.p12" "$d/one.p12"; done
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$d/k" -out "$d/c.pem" -days 30 -subj /CN=ca 2>/dev/null
openssl pkcs12 -export -passout pass:secret -inkey "$d/k" -in "$d/c.pem" -out "$d/openssl.p12"
openssl pkcs12 -export -passout pass:secret -nokeys -in "$d/c.pem" -out "$d/openssl-nokeys.p12"
openssl pkcs12 -export -passout pass:secret -nomac -inkey "$d/k" -in "$d/c.pem" -out "$d/openssl-nomac.p12"
cat > "$d/probe.go" <<G
package main

import (
    "fmt"
    "os"

    "github.com/enix/x509-certificate-exporter/v4/pkg/cert"
    "github.com/enix/x509-certificate-exporter/v4/pkg/cert/pkcs12"
)

func main() {
    for _, f := range os.Args[1:] {
        data, _ := os.ReadFile(f)
        b := pkcs12.New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: "secret", JksPassphrase: "secret"})
        fmt.Println(f, "certificates:", len(b.Items), "errors:", b.Errors)
    }
}
G
go run "$d/probe.go" "$d"/*.p12; rm -rf "$d"
```

`one.p12` and `openssl.p12` are the controls. The other three archives return no certificate.

**Fix:** No entry point of `go-pkcs12` v0.8.0 solves this. The deprecated `ToPEM` accepts only two of the shapes (two RSA or ECDSA keys, and exactly two containers), decrypts the keys and rejects the Java trust attribute. Recommended: a certificate-only reader in `pkg/cert/pkcs12` that has the limits of [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source) from the start, converts BER to DER, verifies the MAC when there is one, opens any number of containers and steps over key bags without decrypting them. A prototype of about 430 lines plus RC2 reads every shape above except Camellia (certificates that `crypto/x509` refuses remain refused), keeps the item order of the 35 archives that already worked, and also accepts passphrases outside the Unicode BMP, so `TestOpenSSLUnicodePassphrase` and the FAQ must change. The maintainers must decide whether to own this code (PKCS#12 key derivation, RC2, BER) or to contribute it upstream, where BER (issue 87), several keys (issue 62) and SHA-384 (pull request 77) are open requests. Until then, list the accepted shapes in the FAQ and in the `bad_pkcs12` row.

**Regression test:** Commit small fixtures from `keytool` (two keys), `openssl -nokeys`, `openssl -nomac`, `pk12util`, `certtool` (key and chain) and an RSA-PSS key. Each must return all its certificates in file order and no error.

**Priority:** The format is opt-in, the most common shape in Kubernetes (one key and its chain, or a Java truststore) works, and each refusal increments `x509_source_errors_total{reason="bad_pkcs12"}`. It is not P3 because a normal Java or OpenSSL operation produces the refused files, no default alert fires and the documentation does not mention the limits.

**Related:** [BUG-03](#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store), [SEC-03](02-security-deployment-and-ci.md#sec-03-a-tiny-pkcs12-file-with-a-huge-iteration-count-silently-stops-a-whole-source), [TST-17](03-tests-and-coverage.md#tst-17-no-pkcs12-test-reads-a-key-archive-that-another-tool-wrote).

### BUG-03: One certificate refused by Go hides every other certificate of a JKS or PKCS#12 store

**P2** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/jks/jks.go:360` (decision of the exporter: the first refused certificate ends the loop and drops the items already read)
- `pkg/cert/jks/jks.go:106` (reported as an error of the complete store)
- `pkg/cert/pkcs12/pkcs12.go:96` (for PKCS#12, the library stops at the first refused certificate)
- `pkg/cert/pem/pem.go:70` (the PEM parser records an item error and continues)
- `docs/metrics.md:849` (documents that behavior for PEM)
- `docs/metrics.md:853` (says nothing about it for JKS)

**Trigger:** A JKS, JCEKS or PKCS#12 store contains at least one certificate that `crypto/x509` refuses, for example a CA with a negative serial number or a Brainpool key. The system truststore of images from 2021 qualifies because it contains the EC-ACC root.

**Expected:** The behavior of the PEM parser: one error with the index of the refused certificate, and items for all the others.

**Observed:** The store yields zero items and one `bad_jks` or `bad_pkcs12` error with index -1. Server certificates of unrelated entries get no series. Because the index is negative, `x509_cert_error` is not emitted either, even when it is enabled.

**Impact:** One old root certificate removes all expiration series of a truststore or mixed keystore. The operator sees one counter increment, which is below the threshold of the default alert, and must enable debug logs to learn which entry is responsible.

**Evidence:** `/etc/pki/java/cacerts` from the image `quay.io/keycloak/keycloak:12.0.4`: `keytool` lists 136 certificates, the JKS parser returns 0 items and `entry "ec-acc" cert[0]: x509: negative serial number`. The same store converted to PKCS#12 also returns 0 items, while the PEM bundle of the same image returns 135 items and one item error. A current truststore (113 certificates, December 2026) contains no refused certificate. RFC 5280 section 4.1.2.2 says that certificate users should be prepared to gracefully handle certificates with negative serial numbers.

**Reproduction:**

```bash
d=$(mktemp -d)
for serial in 1 -5 3; do
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -set_serial $serial -out "$d/ca$serial.pem" -days 30 -subj "/CN=ca $serial" 2>/dev/null
  keytool -importcert -noprompt -alias "ca$serial" -file "$d/ca$serial.pem" -keystore "$d/trust.jks" -storetype JKS -storepass secret 2>/dev/null
done
keytool -list -keystore "$d/trust.jks" -storepass secret 2>/dev/null | grep -c trustedCertEntry
cat > "$d/probe.go" <<G
package main

import (
    "fmt"
    "os"

    "github.com/enix/x509-certificate-exporter/v4/pkg/cert"
    "github.com/enix/x509-certificate-exporter/v4/pkg/cert/jks"
)

func main() {
    for _, f := range os.Args[1:] {
        data, _ := os.ReadFile(f)
        b := jks.New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: "secret", JksPassphrase: "secret"})
        fmt.Println(f, "certificates:", len(b.Items), "errors:", b.Errors)
    }
}
G
go run "$d/probe.go" "$d/trust.jks"; rm -rf "$d"
```

`keytool` counts 3 certificates and the parser returns 0. Without `-5` in the list of serial numbers, both counts are 2.

**Fix:** In `pkg/cert/jks/jks.go`, let `items()` collect an `ItemError` with the running index for a refused certificate and continue; keep the store-level error for a bad layout or digest. A prototype of this change returns 135 items and one error with index 41 for the Keycloak truststore, and all existing JKS tests pass. `go-pkcs12` offers no way to continue after a refused certificate, so the PKCS#12 half needs the certificate-only reader proposed in [BUG-02](#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole).

**Regression test:** A JKS, a JCEKS and a PKCS#12 truststore with three entries, the second with a truncated certificate: expect two items with indices 0 and 2 and one item error with index 1. A negative serial number is not suitable for this test, because the correction of [BUG-04](#bug-04-certificates-that-cryptox509-refuses-expose-no-expiration-date) makes such a certificate readable.

**Priority:** It needs an opt-in JKS or PKCS#12 rule and one certificate that Go refuses, which limits the reach, but one irrelevant certificate then hides all the others of the store. The error is counted, so it is not P1; unrelated certificates are lost, so it is not P3.

**Related:** [BUG-02](#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [BUG-04](#bug-04-certificates-that-cryptox509-refuses-expose-no-expiration-date).

### BUG-04: Certificates that crypto/x509 refuses expose no expiration date

**P2** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `pkg/cert/pem/trusted.go:15` (PEM)
- `pkg/cert/der/der.go:51` (DER)
- `pkg/cert/jks/jks.go:358` (JKS and JCEKS)
- `pkg/registry/collector.go:211` (an error without an index, as in DER files, never reaches `x509_cert_error`)
- `docs/metrics.md:849` (describes these certificates as malformed)

**Trigger:** A certificate that OpenSSL reads and `crypto/x509` of Go 1.27 refuses: a public key on a Brainpool curve, on secp256k1 or on P-192, explicit curve parameters, a negative serial number, a URI in `subjectAltName` that `net/url` refuses, or an underscore in a PrintableString. Brainpool curves are used in German health and public administration PKIs.

**Expected:** The exporter publishes the serial number, the names and the validity, which are intact in all these certificates. If it cannot, the documentation names the limit.

**Observed:** The parser returns `bad_pem`, `bad_der`, `bad_jks` or `bad_pkcs12` and no item. The cause, for example `x509: unsupported elliptic curve`, appears only in the debug log. `x509_cert_error` is disabled by default, and for a DER file it stays absent even when enabled.

**Impact:** The expiration of these certificates cannot be monitored at all. The documentation describes the reason codes as malformed data, so the operator searches for a damaged file.

**Evidence:** The public root certificate GEM.RCA3 of the German health telematics infrastructure (<https://download.tsl.ti-dienste.de/ECC/ROOT-CA/GEM.RCA3.der>, brainpoolP256r1, valid until October 15, 2027) returns `bad_der: x509: unsupported elliptic curve`; GEM.RCA5 (valid until 2031) as well, while GEM.RCA7 on P-256 is accepted. The EC-ACC root (valid until 2031, serial number `-11D4C214...`) is refused with `x509: negative serial number`. The refusals come from the standard library: `crypto/x509/parser.go` of Go 1.27.5, lines 353 and 1009. Ed448, RSA-PSS and 512-bit RSA certificates are accepted.

**Reproduction:**

```bash
d=$(mktemp -d)
curl -s -o "$d/gem.der" https://download.tsl.ti-dienste.de/ECC/ROOT-CA/GEM.RCA3.der
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:brainpoolP256r1 -nodes -keyout /dev/null -outform der -out "$d/brainpool.der" -days 30 -subj /CN=brainpool 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -set_serial -5 -outform der -out "$d/negative-serial.der" -days 30 -subj /CN=neg 2>/dev/null
for f in "$d"/*.der; do openssl x509 -inform der -in "$f" -noout -subject -enddate; done
cat > "$d/probe.go" <<G
package main

import (
    "fmt"
    "os"

    "github.com/enix/x509-certificate-exporter/v4/pkg/cert"
    "github.com/enix/x509-certificate-exporter/v4/pkg/cert/der"
)

func main() {
    for _, f := range os.Args[1:] {
        data, _ := os.ReadFile(f)
        b := der.New().Parse(data, cert.SourceRef{}, cert.ParseOptions{Pkcs12Passphrase: "secret", JksPassphrase: "secret"})
        fmt.Println(f, "certificates:", len(b.Items), "errors:", b.Errors)
    }
}
G
go run "$d/probe.go" "$d"/*.der; rm -rf "$d"
```

OpenSSL prints the expiration date of each file; the parser returns no certificate for any of them. The recipe downloads one public certificate.

**Fix:** Add one helper, used by the PEM, DER and JKS parsers, that calls `x509.ParseCertificate` and, on failure, reads only the serial number, the names and the validity from the TBSCertificate with `cryptobyte`. The registry and the labels use no other field than these and `Raw`. A prototype of about 80 lines exports all certificates listed above, still refuses truncated DER, and the existing PEM, DER and JKS tests pass. Decide whether the public type `cert.Item` may carry such a partial certificate, for example with a flag. As a smaller step, `//go:debug x509negativeserial=1` in the main package restores negative serial numbers only; it makes the 2021 truststore parse completely. Without either change, document the limit in the FAQ and in the reason table.

**Regression test:** Fixtures with a Brainpool key, a negative serial number and an underscore in a PrintableString must produce items with the right `NotAfter` in the PEM, DER and JKS formats. Truncated DER must still return an error.

**Priority:** Only certificates with unusual keys or encodings are concerned and an error is counted, so it is not P1. It is not P3 because real, currently valid CA certificates are affected in all formats including the default one, and for an unsupported key neither the configuration nor a conversion of the file helps. Only negative serial numbers have an undocumented workaround, the environment variable `GODEBUG=x509negativeserial=1`.

**Related:** [BUG-03](#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store).

### BUG-05: The migration guide says that version 3 metrics are unchanged, but labels and meaning differ

**P2** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `docs/migration-v3-to-v4.md:374`
- `docs/migration-v3-to-v4.md:387`
- `docs/migration-v3-to-v4.md:388`
- `docs/migration-v3-to-v4.md:393` (Version 3 already read ConfigMaps)
- `docs/metrics.md:302` (Describes the new meaning of `x509_cert_error`)
- `internal/product/version.go:81`
- `pkg/registry/labels.go:54`
- `cmd/x509-certificate-exporter/main.go:194` (No Go or process collector is registered)

**Trigger:** Upgrade from version 3 with queries on these series and trust the statement that no change is needed.

**Expected:** The guide lists each series whose labels or meaning change.

**Observed:** Version 3 sets `x509_cert_error` to 1 for every file without a valid certificate. Version 4 does this only for a damaged certificate or CRL block in a PEM file. A file that cannot be read or that contains no such block has no sample and is only counted in `x509_source_errors_total`. Four labels of `x509_exporter_build_info` have new names, and `embedded_kind` changes from `clusters[:]` to `cluster`. The `ST` labels contained the street address and now contain the state. ConfigMap certificates move from `filename` and `filepath` to `configmap_*` labels, and the `go_*`, `process_*` and `promhttp_*` series are gone.

**Impact:** Alerts and joins on these labels stop matching without an error. In particular, an alert on `x509_cert_error > 0` no longer reports files that cannot be read or that contain no certificate block. Alerts that only use `x509_cert_not_after` and `subject_CN` continue to work.

**Evidence:** Version 3.21.0 and this version read the same files and, on a k3s cluster, the same Secrets and ConfigMap. The two outputs were compared by label name and value. Version 4.2.7 behaves like this version for the invalid file and for the build information.

**Reproduction:**

```bash
# From a checkout of the tag, with Go, OpenSSL and curl.
d=$(mktemp -d); mkdir "$d/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 60 -keyout "$d/key.pem" \
  -out "$d/certs/street.pem" -subj "/C=FR/ST=Bretagne/street=1 rue X/CN=street" 2>/dev/null
echo garbage > "$d/certs/bad.pem"
src=$(go mod download -json github.com/enix/x509-certificate-exporter/v3@v3.21.0 |
  sed -n 's/.*"Dir": "\(.*\)".*/\1/p')
cp -r "$src" "$d/src"; chmod -R u+w "$d/src"
(cd "$d/src" && go build -o "$d/v3" ./cmd/x509-certificate-exporter)
go build -o "$d/v4" ./cmd/x509-certificate-exporter
cat > "$d/v4.yaml" <<YAML
server: {listen: "127.0.0.1:19794"}
metrics: {exposePerCertError: true}
sources: [{kind: file, name: files, paths: ["$d/certs/*.pem"]}]
YAML
"$d/v3" --expose-per-cert-error-metrics -b 127.0.0.1:19793 -d "$d/certs" 2>/dev/null & v3=$!
"$d/v4" --config "$d/v4.yaml" 2>/dev/null & v4=$!
sleep 4
for port in 19793 19794; do
  echo "== port $port"
  curl -s "http://127.0.0.1:$port/metrics" > "$d/m"
  grep '^x509_exporter_build_info' "$d/m"
  grep '^x509_cert_error' "$d/m" | sed 's/[a-zA-Z_]*="",\{0,1\}//g'
  grep '^x509_cert_not_after' "$d/m" | grep -o 'subject_ST="[^"]*"'
  echo "runtime series: $(grep -cE '^(go|process)_' "$d/m")"
done
kill "$v3" "$v4"; rm -r "$d"
```

**Fix:** Replace "kept verbatim" with a table of the differences and the query to change for each one. State that runtime metrics are not exported, or register the standard Go and process collectors ([OBS-15](02-security-deployment-and-ci.md#obs-15-the-exporter-exposes-no-process-or-go-runtime-metrics)).

**Regression test:** Compare the label names of each compatibility metric with a stored list, and refer to the migration guide in that test.

**Priority:** Every upgrade from version 3 that follows the guide is concerned if alerts or dashboards use these series. The main expiry alerts are not affected.

### BUG-06: An unreadable home directory stops an exporter that only uses command line flags

**P2** · Reproduced · New since v4.2.7 · Fix: needs a maintainer decision

**References:**

- `internal/config/config.go:354` (Implicit location derived from HOME)
- `internal/config/config.go:362` (Every error of Stat other than a missing file ends the search)
- `internal/config/config.go:317` in v4.2.7 (Skipped any location that it could not reach)
- `cmd/x509-certificate-exporter/main.go:90`
- `docs/faq.md:306`
- `docs/faq.md:351` (The documented unit passes --config, so it is not affected itself)

**Trigger:** Start the exporter with `--watch-file`, `--watch-dir` or `--watch-kubeconf` and without `--config`, as a regular user whose `HOME` lies below a directory that the process cannot traverse. A systemd service with `User=` and `ProtectHome=yes` is in this situation when the home directory of the account is below `/home`. `HOME=/dev/null` has the same effect.

**Expected:** The exporter starts with the sources given on the command line, as v4.2.7 does. A location that nobody configured should not be able to stop it.

**Observed:** The exporter exits with status 1 and prints `fatal: load config: stat /home/x509-exporter/.config/x509-certificate-exporter/config.yaml: permission denied`. The FAQ documents that such errors stop startup, but nothing presents it as a change for users of an earlier v4 version.

**Impact:** After an update of the binary, the service fails at every start and no certificate of the host is monitored until an operator changes the unit. The error names a file that the operator never created. Kubernetes installations are not affected, because the chart always passes `--config`.

**Evidence:** Both versions were started in transient systemd user units with `HOME=/home/x509-exporter`. With `ProtectHome=no` both listen. With `ProtectHome=yes`, v4.2.7 listens and v4.3.0-rc.1 exits with the message above. `HOME` was set explicitly in this test. For system services, the systemd.exec manual page states that `$HOME` is set for units that have `User=`. A system unit was not run.

**Reproduction:**

Run this in a checkout of the tag. The first case prints the `Listening on` line and the second one prints the fatal error. In a checkout of v4.2.7, both cases print `Listening on`.

```sh
# Run as a regular user. Root bypasses the directory permissions.
d=$(mktemp -d)
go build -o "$d/exporter" ./cmd/x509-certificate-exporter
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=demo -days 30 \
  -keyout "$d/key.pem" -out "$d/cert.pem" 2>/dev/null
mkdir "$d/home" && chmod 000 "$d/home"   # what ProtectHome=yes does to /home
run() { env -u XDG_CONFIG_HOME -u KUBECONFIG HOME="$1" timeout 3 \
  "$d/exporter" -f "$d/cert.pem" -b 127.0.0.1:18939 2>&1 | grep -E 'fatal|Listening'; }
echo "readable home:";   run "$d"
echo "unreadable home:"; run "$d/home/user"
chmod 700 "$d/home" && rm -rf "$d"
```

**Fix:** In `FindAndLoad`, continue the search when `Stat` fails on the location derived from `HOME`, and log a warning with the path and the error. Keep the failure for a file that exists but cannot be read or parsed, for `XDG_CONFIG_HOME`, which is an explicit setting, and for `/etc`. The maintainers have to accept that a personal configuration file in an unreachable home directory is then skipped with a warning. If the current behavior is preferred, list it in the upgrade notes with the remedy `--config`.

**Regression test:** Unset `XDG_CONFIG_HOME`, point `HOME` at a regular file, and call `FindAndLoad("")`. It must return `os.ErrNotExist` with an empty path. The existing test for an invalid `XDG_CONFIG_HOME` directory must continue to pass.

**Priority:** A minor update stops a standalone installation that worked, and ordinary hardening of a systemd unit is enough to trigger it. It is not P1 because the failure is immediate and names the path, `--config` avoids it, and Kubernetes installations are not affected.

### BUG-07: A UTF-8 byte order mark hides a PEM certificate without any error

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/pem/pem.go:53` (`encoding/pem` requires the BEGIN marker at the start of a line)
- `pkg/cert/pem/pem.go:57` (the line starts with the mark, so the damaged envelope is not reported)
- `pkg/cert/pem/pem.go:146` (a mark in front of a later block also hides the block boundary)
- `pkg/cert/pem/pem.go:8` (the package promises an error for a malformed block of a known kind)

**Trigger:** A PEM chain starts with the bytes EF BB BF, or a file with this mark was appended to another one. Windows PowerShell 5 writes the mark with `-Encoding utf8`. The first certificate of a chain is normally the server certificate.

**Expected:** The block is parsed, as in OpenSSL 3.0 and later and in Java, or at least reported as `bad_pem`.

**Observed:** With the mark in front of a chain of two certificates, the parser returns only the second one and no error. With the mark in the middle, it returns only the first one. A file with a single certificate gives `no_certificate_found`.

**Impact:** The server certificate gets no expiration series while the CA certificate of the same file does, so the file looks covered.

**Evidence:** nginx 1.30 with OpenSSL 3.5.9 loads the file with the mark and serves the leaf certificate and its CA; `openssl storeutl` and Java find 2 certificates; the parser finds 1 and reports 0 errors. `tls.LoadX509KeyPair` of Go and `kubectl create secret tls` fail with `private key does not match public key` on the same file. The change log of OpenSSL 3.0 says that the byte order mark is ignored at the beginning of a PEM-formatted file. OpenSSL 3.5 and Java also accept the mark in front of a later block.

**Reproduction:**

Put the three bytes EF BB BF in front of a PEM file with a leaf certificate and its CA, and parse it with `pem.New().Parse`: one item, no error. Without the bytes the result is two items.

**Fix:** Remove the mark in front of every BEGIN marker before the blocks are split: drop the bytes EF BB BF wherever `-----BEGIN` follows them. Trimming only the start of the file does not repair two concatenated files that both carry the mark. A prototype parses all four variants and the existing PEM tests pass.

**Regression test:** Parse a leaf and its CA with the mark before the first block, before the second block and before both, and a single certificate with the mark. Expect every certificate, consecutive indices and no error.

**Related:** [BUG-12](#bug-12-pem-blocks-with-the-older-label-x509-certificate-are-ignored-without-an-error).

### BUG-08: A JCEKS store that contains a secret key is refused as a whole

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/jks/jks.go:251` (ends the walk at the first secret key)
- `pkg/cert/jks/jks.go:61` (the comment states that the entry cannot be stepped over)
- `README.md:46` (announced without a restriction)
- `docs/metrics.md:853` (the cause is not listed)

**Trigger:** A JCEKS store holds at least one `SecretKeyEntry` next to certificates. Java accepts secret keys in JCEKS and PKCS#12 but not in JKS, so this is a normal use of the format.

**Expected:** The certificates of the other entries are exported, or the user documentation names the restriction.

**Observed:** The parser returns `bad_jks` with `JCEKS SecretKey entries are not supported` and zero items, wherever the entry is in the store. The refusal is a decision of the exporter and is documented only in code comments.

**Impact:** Certificates in such stores get no expiration series. Converting the store to PKCS#12 is a workaround when the application accepts it.

**Evidence:** A store made with keytool 25 (one key pair, one CA, one AES key) gives 0 items; the same store before the AES key was added gives 2. The PKCS#12 store with a secret key written by the JDK 8, 17 and 21 parses.

**Reproduction:**

Create a JCEKS store with `keytool -genkeypair`, `-importcert` and `-genseckey`, and parse it with `jks.New().Parse` before and after the last command.

**Fix:** Step over the serialized object by walking the Java serialization grammar, without creating any object. A prototype walker needs only six token types (object, class descriptor, array, string, reference, null) and finds the next entry in stores written by the JDK 8, 17, 21 and 25; the digest that follows the last entry matches in all of them, which proves that the walk stays aligned. Bound the recursion and every length, and keep the current error for any other token. If this is not wanted, state the restriction in the FAQ and in the `bad_jks` row.

**Regression test:** A `keytool` JCEKS fixture with a key pair, a secret key and a CA: expect the certificates of both other entries and no store-level error. Add a truncated secret key to the fuzz corpus.

**Related:** [BUG-03](#bug-03-one-certificate-refused-by-go-hides-every-other-certificate-of-a-jks-or-pkcs12-store).

### BUG-09: Bytes after the first CRL in a DER file or PEM block are ignored without an error

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/der/der.go:60` (reads the first object and ignores the rest)
- `pkg/cert/der/der.go:11` (the comment says that the entire input is parsed)
- `pkg/cert/pem/pem.go:85` (same call for a PEM block)
- `pkg/cert/der/der.go:18` (concatenated DER is documented as unsupported in the code)

**Trigger:** A DER file, or the body of one `X509 CRL` PEM block, contains a CRL followed by other bytes, for example two concatenated CRLs.

**Expected:** A signal that part of the input was not read. A certificate followed by any byte returns `bad_der` with `x509: trailing data`.

**Observed:** The first CRL is exported, the rest is dropped and no error is counted.

**Impact:** A second CRL in the same file is never monitored and can become stale without an alert.

**Evidence:** Two concatenated CRLs and a CRL followed by the word `garbage` both give one CRL and no error; two concatenated certificates give `bad_der`. `x509.ParseRevocationList` of Go 1.27.5 reads one SEQUENCE and does not check the remaining input.

**Reproduction:**

Concatenate a DER CRL with itself and parse the result with `der.New().Parse`: one revocation item and no error. Do the same with a DER certificate: `bad_der`.

**Fix:** After a successful parse, compare the length of `crl.Raw` with the length of the input. Keep the first CRL and add an item error with index 1 and the text `trailing data`. Returning only an error would remove the series of files that work today, for example a CRL followed by a line feed.

**Regression test:** In both parsers, two concatenated CRLs must give one item and one item error; a single CRL must give no error.

**Related:** [BUG-10](#bug-10-the-der-parser-reports-a-refused-crl-as-a-malformed-certificate-and-refuses-version-1-crls), [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits).

### BUG-10: The DER parser reports a refused CRL as a malformed certificate, and refuses version 1 CRLs

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/der/der.go:73` (keeps the certificate error and drops the CRL error)
- `pkg/cert/der/der.go:67` (the comment explains this choice)
- `pkg/cert/pem/pem.go:89` (the PEM parser reports the real cause)
- `README.md:51` (DER CRL files are an announced use of this format)

**Trigger:** A file with format `der` contains a CRL that `crypto/x509` refuses: a damaged CRL, or a version 1 CRL as written by `openssl ca -gencrl` when neither `crlnumber` nor `crl_extensions` is configured.

**Expected:** The message names the CRL problem, for example `unsupported crl version`. RFC 5280 section 5 requires issuers to create version 2 CRLs, but it also requires applications that support CRLs to process complete version 1 CRLs, so the dates should be exported.

**Observed:** A version 1 CRL gives `bad_der` with `x509: malformed serial number`, and a CRL cut by one byte gives `x509: malformed certificate`. In PEM, the same version 1 CRL gives `bad_crl` with `x509: unsupported crl version`. No `x509_crl_next_update` series exists in either case.

**Impact:** The operator of a DER CRL looks for a certificate problem that does not exist. Private CAs with version 1 CRLs cannot monitor their update date.

**Evidence:** Two CRLs generated with OpenSSL 4.0.4 from the same CA: without `crlnumber`, `openssl crl -text` prints `Version 1 (0x0)` and a next update date, and both parsers refuse it; with `crlnumber` it is version 2 and accepted. The default `openssl.cnf` explains how to obtain a version 1 CRL.

**Reproduction:**

Run `openssl ca -gencrl` with a configuration that has no `crlnumber`, convert the result to DER, and parse it with `der.New().Parse` and `pem.New().Parse`.

**Fix:** Return both errors, each with a prefix (`not a certificate: ...; not a CRL: ...`), for example with `errors.Join`. The header reader proposed in [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits) also accepts version 1 when the version field is absent.

**Regression test:** A version 1 CRL and a truncated CRL in DER: the error text must contain the CRL error. If version 1 becomes supported, assert its next update date in both formats.

**Related:** [BUG-09](#bug-09-bytes-after-the-first-crl-in-a-der-file-or-pem-block-are-ignored-without-an-error), [PERF-01](04-architecture-and-maintainability.md#perf-01-crls-keep-7-to-9-times-their-size-in-memory-and-can-exceed-the-default-limits).

### BUG-11: With several formats, a parser that does not know the file can hide the real error

**P3** · Reproduced · New since v4.2.7 · Fix: one component

**References:**

- `pkg/source/internal/parse/parse.go:55` (a wrong magic number ranks as high as a recognized but refused store)
- `pkg/source/internal/parse/parse.go:38` (the stated goal is to prefer evidence that the format was recognized)
- `pkg/cert/jks/jks.go:95` (a pure format mismatch)
- `docs/metrics.md:843` (the tie rule is documented)
- `chart/README.md:246` (same for Kubernetes rules)

**Trigger:** A file source with `formats: [jks, pkcs12]` or `[der, pkcs12]`, or overlapping Kubernetes rules in that order, meets a store that the second parser recognizes and refuses. Listing both keystore formats is natural because `keytool` writes PKCS#12 into files named `.jks` since JDK 9.

**Expected:** The reason and the message come from the parser that recognized the file.

**Observed:** For a PKCS#12 store with two keys, `[jks, pkcs12]` reports `bad_jks` with `magic bytes do not match`, `[der, pkcs12]` reports `bad_der`, and only `[pkcs12, jks]` reports `bad_pkcs12` with `expected exactly one key bag`. In the other direction, `[pkcs12, jks]` hides the message about secret keys in a JCEKS store.

**Impact:** The metric and the debug log point to a format that is not involved.

**Evidence:** Debug log of the exporter for five format orders on the same file. v4.2.7 has no such rule: its file source publishes no error at all when every format of a list fails, so this candidate improves the situation but keeps the ambiguity.

**Reproduction:**

Run the exporter with `--debug` on a two-key PKCS#12 store, once with `formats: [jks, pkcs12]` and once with `formats: [pkcs12, jks]`, and compare the `bundle parse error` lines.

**Fix:** Add an error value to `pkg/cert` that means that the input is not in the format of the parser. Wrap it for a wrong JKS magic number, for a DER input whose outer SEQUENCE does not begin with another SEQUENCE, and for a PKCS#12 input that does not start with a SEQUENCE and an INTEGER. Rank it above a generic `no_certificate_found` and below the other format errors; ranking both equally breaks `TestOverlappingRulesPreserveKeystoreDiagnostics`. With this change in a prototype, all five orders report `expected exactly one key bag` and the tests of the parsers and of both sources pass.

**Regression test:** A table test for `PreferredFailure`, which has no test of its own, that covers each pair of failure kinds in both orders, including a two-key PKCS#12 store after the JKS and DER parsers.

**Related:** [BUG-02](#bug-02-pkcs12-stores-with-several-keys-without-a-key-or-in-ber-are-refused-as-a-whole), [BUG-08](#bug-08-a-jceks-store-that-contains-a-secret-key-is-refused-as-a-whole).

### BUG-12: PEM blocks with the older label `X509 CERTIFICATE` are ignored without an error

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/cert/pem/pem.go:67` (only two labels are accepted)
- `pkg/cert/pem/pem.go:57` (same list for damaged envelopes)
- `pkg/cert/pem/pem.go:101` (every other block is skipped silently)

**Trigger:** A PEM file contains a block with the label `X509 CERTIFICATE`, the former name of `CERTIFICATE`, which OpenSSL and Java still accept.

**Expected:** The block is parsed as a certificate.

**Observed:** The block is treated like a private key: no item and no error. A file with only such blocks gives `no_certificate_found`.

**Impact:** A certificate that nginx serves gets no expiration series.

**Evidence:** A chain whose leaf has the older label: nginx 1.30 with OpenSSL 3.5.9 serves the leaf and its CA, `openssl storeutl` and Java find 2 certificates, the parser finds 1 and reports no error. `tls.LoadX509KeyPair` of Go and `kubectl create secret tls` refuse the file. `include/openssl/pem.h` of OpenSSL 3.5 defines the label as `PEM_STRING_X509_OLD`, and `crypto/pem/pem_lib.c` accepts it wherever a certificate is expected.

**Reproduction:**

Rename the BEGIN and END labels of the first certificate of a chain to `X509 CERTIFICATE` and parse the file with `pem.New().Parse`.

**Fix:** Add the label to both switch statements in `pkg/cert/pem/pem.go`. A prototype returns both certificates and the existing PEM tests pass.

**Regression test:** A chain with one block of each accepted label, expecting one item for each, and a damaged block with the older label, expecting `bad_pem`.

**Related:** [BUG-07](#bug-07-a-utf-8-byte-order-mark-hides-a-pem-certificate-without-any-error).

### BUG-13: The kubeconfig source does not resolve absolute symbolic links through the path mappings

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/kubeconfig/kubeconfig.go:183` (follows the link in the container's own filesystem)
- `pkg/source/kubeconfig/kubeconfig.go:316` (refuses every absolute link behind a reference)
- `pkg/fileglob/target.go:99` (the `file` source resolves the link before this call)
- `chart/README.md.gotmpl:408` (documented workaround for references)
- `docs/examples/distros/k3s.values.yaml:43`

**Trigger:** With the chart, a watched kubeconfig is a symbolic link with an absolute target, or it references a file through such a link. K3s creates the first form when `--write-kubeconfig` names another file, and the kubelet creates the second form for `kubelet-client-current.pem`.

**Expected:** Both host sources resolve links in the same way: through the mappings when the target is mounted, and with `out_of_scope_symlink` when it is not.

**Observed:** The link is resolved inside the container, where the host path does not exist, so the source reports `read_failed` and `x509_source_up` 0. If a file exists there under the same name, it is read although it lies outside every mapping. The `file` source exports the target of the same link correctly.

**Impact:** A valid host setup makes the kubeconfig source fail permanently, and the reason `read_failed` does not point to the link. The advice to use relative targets does not help for links that K3s or the kubelet own.

**Evidence:** On a Kubernetes 1.37.4 node, an absolute link to a mounted kubeconfig and an absolute link behind a reference both gave `read_failed`, while a relative link and the `file` source worked. The shipped K3s example failed in the same way on a k3d node, where `/etc/rancher/k3s/k3s.yaml` links to `/output/kubeconfig.yaml`. K3s v1.37.4 creates that link in `pkg/server/server.go` (`writeConfigSymlink`), and client-go v0.37.4 makes the target absolute in `util/certificate/certificate_store.go`.

**Fix:** Resolve the kubeconfig path and its references with the `Mounts` resolver of `pkg/fileglob`, which already handles absolute links and containment for the `file` source, and use its reasons.

**Regression test:** With a mapping from a host path to a temporary directory, read a kubeconfig through an absolute link inside the mapping and through a reference with an absolute link, and expect the certificates. Expect `out_of_scope_symlink` for a target outside the mapping.

**Related:** [SEC-04](02-security-deployment-and-ci.md#sec-04-a-huge-or-special-file-in-a-watched-directory-crashes-or-freezes-the-host-certificate-sources).

### BUG-14: An emptied kubeconfig drops its certificates without an error or a log line

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/kubeconfig/kubeconfig.go:195` (an empty document is valid YAML)
- `pkg/source/kubeconfig/kubeconfig.go:205` (no check for a document without clusters and users)
- `pkg/source/kubeconfig/kubeconfig.go:139`

**Trigger:** A watched kubeconfig is truncated to 0 bytes, or only `kind: Config` remains.

**Expected:** A kubeconfig without content is reported, as an empty certificate file is (`no_certificate_found`).

**Observed:** All series of the kubeconfig disappear and `x509_source_bundles` falls to 0. `x509_source_up` stays at 1, no error counter moves and nothing is logged.

**Impact:** The certificates of a component are no longer monitored, and a firing expiration alert for them resolves.

**Evidence:** Two monitored kubeconfigs were emptied while the exporter ran, one completely and one to `kind: Config`: both gave `x509_source_up` 1, `x509_source_bundles` 0 and no error. A PEM file truncated at the same time counted `no_certificate_found`. v4.2.7 gives the same result.

**Fix:** Report `decode_failed` for a document that has neither clusters nor users, and lower `x509_source_up` as for invalid YAML. A kubeconfig that has clusters and uses tokens only is valid and must stay healthy.

**Regression test:** Scan a valid kubeconfig, truncate it and scan again; assert a `decode_failed` error and an unhealthy result. Assert that a token-only kubeconfig stays healthy without errors.

**Related:** [BUG-01](#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line), [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert).

### BUG-15: Recursive patterns export each certificate of a Secret, ConfigMap or projected volume twice

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/fileglob/fileglob.go:670` (`**` also descends into the timestamped data directory)
- `chart/values.yaml:702` (this pattern is affected)

**Trigger:** A `**` pattern covers a volume that the kubelet writes atomically, for example `/var/lib/kubelet/pods/**/*.crt`.

**Expected:** One file in a volume gives one set of series, with a `filepath` that does not change when the volume is updated.

**Observed:** The kubelet stores the data in a directory named `..<timestamp>` and links to it. Both `<volume>/tls.crt` and `<volume>/..<timestamp>/tls.crt` are exported, and the second path changes at every update of the volume.

**Impact:** Series, renewal alerts and expiration alerts are doubled for each certificate, and every rotation adds new label values to Prometheus.

**Evidence:** On a Kubernetes 1.37.4 node, the documented pattern exported each Secret and projected certificate under both paths, and the timestamp in the path changed after a Secret update. With `/var/lib/kubelet/pods/*/volumes/kubernetes.io~secret/*/*.crt` each certificate appeared once.

**Fix:** When symbolic links are followed, do not descend through `**` into directories whose name starts with `..`. Keep descending when links are not followed, because the timestamped path is then the only one that finds the file. The non-recursive patterns recommended for Pod volumes avoid the duplicates as well.

**Regression test:** Build a volume with `..<timestamp>`, `..data` and a linked `tls.crt`, and walk it with a `**` pattern: expect exactly one entry with links followed and one without.

**Related:** [DEP-01](02-security-deployment-and-ci.md#dep-01-the-daemonsets-never-see-secret-projected-or-csi-volumes-that-are-mounted-after-the-exporter-started), [DEP-02](02-security-deployment-and-ci.md#dep-02-the-documented-pod-volume-pattern-keeps-x509_source_up-at-0-when-a-pod-has-a-private-data-directory).

### BUG-16: A rotated `passphraseFile` is ignored until the exporter restarts

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `cmd/x509-certificate-exporter/main.go:461` (reads the file while the sources are built)
- `cmd/x509-certificate-exporter/main.go:492`
- `cmd/x509-certificate-exporter/main.go:575` (same pattern for Secret rules)
- `pkg/source/file/file.go:265` (an unchanged keystore is not parsed again)
- `docs/metrics.md:606` (points to the file, not to the exporter)

**Trigger:** A PKCS#12 or JKS keystore is configured with `passphraseFile`, and the keystore and its passphrase file are replaced together.

**Expected:** The exporter uses the current content of the file. The chart README says that the Pods must be restarted after a rotation (`chart/README.md.gotmpl:253`), but the comments of the values, `docs/metrics.md` and the pages for use without the chart do not.

**Observed:** The passphrase is read once at startup. After the rotation the certificate series disappear and `bad_passphrase` is counted once. The failure is not retried until the keystore changes again.

**Impact:** A correct rotation ends the monitoring of the keystore. `docs/metrics.md` suggests that the file is outdated, although only the exporter's copy is.

**Evidence:** A keystore and its passphrase file were rotated together while the exporter ran: the certificate was gone with `bad_passphrase` 1. A restart with the same two files exported the new certificate. v4.2.7 behaves the same.

**Fix:** Read the file at each scan or when its metadata changes, and add the passphrase to the cache key of the keystore, so that a changed passphrase alone also triggers a new attempt. For Secret rules, read it when an object is parsed. As a minimum, document the restart in `chart/values.yaml` and in `docs/metrics.md`.

**Regression test:** Scan a keystore with a passphrase file, replace both files and scan again; assert the new certificate and no `bad_passphrase`. Add a case in which only the passphrase file is corrected after a failure.

**Related:** [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert).

### BUG-17: A negated class `[^...]` in a file pattern selects the characters that it should exclude

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/fileglob/fileglob.go:230` (`^` becomes an ordinary member of the class)
- `pkg/fileglob/fileglob.go:11` (the supported form, documented in the package only)
- `pkg/source/k8s/k8s.go:1335` (here `^` negates and `!` is literal)

**Trigger:** A file source uses a negated class with a caret, such as `[^0-9]*.crt`.

**Expected:** The class is negated, as in Bash and in the exporter's Kubernetes name filters, or the pattern is rejected at startup like other unsupported syntax.

**Observed:** `[^0-9].crt` selects `1.crt` and `^.crt` and leaves out `a.crt`. The name filters for Secrets and namespaces use Go's `path.Match`, which has the opposite convention: `[^k]*` excludes names that start with `k`, and `[!k]*` selects them.

**Impact:** The wrong files are monitored and no message says so. The two kinds of patterns in one configuration need different syntax for the same meaning, and no user document describes it.

**Evidence:** The patterns `[^0-9].crt` and `[!0-9].crt` were run with this tag and v4.2.7 on the names `1.crt`, `a.crt` and `^.crt`. The first one selects `1.crt` and `^.crt`, the second one `a.crt` and `^.crt`. A short Go program shows that `path.Match("[!k]*", "kube-ca")` is true and `path.Match("[^k]*", "kube-ca")` is false.

**Fix:** Treat `^` like `!` at the start of a class in `pkg/fileglob`. Add a short table of the pattern syntax for file paths and for name filters to the documentation, and mention that `[!...]` is not a negation in name filters.

**Regression test:** Add `[^0-9].crt` to the table tests of `Compile`, matching `a.crt` and not `1.crt`.

**Related:** [BUG-01](#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line).

### BUG-18: File sources reject native Windows paths, and neither the error nor the documentation names the accepted form

**P3** · Code inspection · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/fileglob/fileglob.go:92` (no platform condition)
- `pkg/fileglob/fileglob.go:97` (a drive path counts as relative)
- `README.md:127` (Windows is a supported platform)

**Trigger:** The released Windows binary is configured with a file path such as `C:\certs\*.crt`.

**Expected:** The path works, or the message explains that `C:/certs/*.crt` is the accepted form.

**Observed:** Startup fails with `unsupported meta-character in pattern` and the note that braces and backslash escapes are not allowed. The documentation has no Windows path example.

**Impact:** The first configuration of a Windows user fails without a hint about the solution. Nothing is monitored incorrectly.

**Evidence:** The error was produced on Linux with this tag and v4.2.7; the check in `Compile` does not depend on the platform. Nothing was run on Windows, so the form with forward slashes is an expectation from the code.

**Fix:** On Windows, apply `filepath.ToSlash` before `Compile` and recognize volume names as absolute paths. The smaller change is to name the form with forward slashes in the error message and in the documentation.

**Regression test:** On a Windows runner, scan a temporary directory with a native path and with forward slashes, and expect the certificate in both cases.

### BUG-19: `--watch-kubeconf` no longer expands patterns, and the migration guide does not mention the change from v3

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/kubeconfig/kubeconfig.go:183` (the path is used literally)
- `cmd/x509-certificate-exporter/main.go:59`
- `docs/migration-v3-to-v4.md:329`
- `chart/README.md.gotmpl:386` (documented for the chart only)

**Trigger:** A standalone exporter is started with `-k '/etc/kubernetes/*.conf'`, which v3 accepts.

**Expected:** The pattern is expanded as with `-f` and `-d`, or the migration guide lists the difference.

**Observed:** The exporter tries to open a file whose name contains the asterisk. It exports no certificate, `x509_source_up` is 0 and each scan logs a `read kubeconfig` warning.

**Impact:** After an upgrade from v3, the client and CA certificates of the kubeconfigs are no longer monitored until the operator reads the log or the source gauge.

**Evidence:** With two valid kubeconfigs and the same argument, v3.21.0 exports both files with `x509_read_errors 0`, while v4.2.7 and this tag give `x509_source_up` 0 and `read_failed`. A literal path works in all three.

**Fix:** Expand kubeconfig paths with `pkg/fileglob`, as the `file` source does. Otherwise refuse a path with pattern characters that does not exist literally, and list the change in the migration guide next to `--watch-kubeconf`.

**Regression test:** Start a kubeconfig source with a pattern that matches two files and expect certificates from both, or expect a configuration error that names the path.

### BUG-20: A LIST that outlives its continue token starts again at page 1

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/k8s.go:599` (Any page error, including 410 Expired, abandons the pass)
- `pkg/source/k8s/k8s.go:596` (The replacement token of the 410 answer is not used)
- `pkg/source/k8s/k8s.go:612` (The WATCH starts from the last page, which matters for the correction)
- `pkg/source/k8s/k8s.go:841` (Same loop for ConfigMaps)

**Trigger:** The paginated LIST lasts longer than the lifetime of the continue token. The API server compacts etcd every five minutes by default, which gives a token a lifetime between five and ten minutes. At 5 requests per second and 50 objects per page, five minutes correspond to about 75,000 objects and ten minutes to about 150,000. Each keystore with `passphraseSecretRef` costs one more request.

**Expected:** The LIST ends in spite of the expired token, either with the replacement token that the API server returns or with a full list as in the pager of client-go.

**Observed:** The source logs `secret list failed, will retry` with the text of the 410 error and starts again at page 1 after a backoff. A LIST that lasts between one and two compaction intervals succeeds in some attempts. A LIST that lasts longer than two intervals never succeeds: `x509_source_up` stays 0, `/readyz` stays at 503, the WATCH never opens and the objects of the last pages are never read.

**Impact:** Very large inventories, or a few thousand keystores with passphrase references, are only partly monitored. The objects of the first pages are published and refreshed at each attempt. After a successful first sync, a failing repeated LIST leaves the previous certificates in place without updates.

**Evidence:** Kubernetes 1.37.4 with `--etcd-compaction-interval=60s` and 5,000 Secrets, page sizes chosen to stretch the LIST at the default client rate. LISTs of 18 s and 57 s always completed (12 of 12). LISTs of 89 s completed 10 times and expired 5 times. LISTs of 141 s expired 6 times out of 6. The 410 answer has reason `Expired` and carries a new token in `metadata.continue`, and a request with that token returns the remaining objects. The default interval is `DefaultCompactInterval = 5 * time.Minute` in k8s.io/apiserver v0.37.4, pkg/storage/storagebackend/config.go line 38.

**Reproduction:**

Start a disposable cluster with `--kube-apiserver-arg=etcd-compaction-interval=60s` and embedded etcd, create 5,000 small Secrets, and run the exporter with `listPageSize: 7`. The LIST then needs 715 requests, about 141 s, and each attempt ends with the 410 error.

**Fix:** When a page after the first one fails with `apierrors.IsResourceExpired` and the status contains a continue token, go on with that token. The remaining pages then come from a newer resource version, so the WATCH must start from the resource version of page 1. Otherwise changes made to the objects of the first pages during the LIST are lost. If this WATCH answers 410, the existing resync path takes over with a published inventory. Put this into one helper for Secrets and ConfigMaps. Sharing passphrase reads and lifting the default client rate remove the realistic causes.

**Regression test:** Fake client reactor that returns page 1 with resource version 10, a 410 error with a new token for page 2, and page 2 with resource version 20. Assert that both pages are processed once and that the function returns 10. At this tag it returns the 410 error after one page.

**Related:** [BUG-21](#bug-21-kubeapiratelimitsenabled-false-still-limits-the-client-to-5-requests-per-second), [TST-02](03-tests-and-coverage.md#tst-02-no-test-serves-a-second-list-page-so-an-exporter-that-reads-only-the-first-page-passes-the-suite), [ARC-03](04-architecture-and-maintainability.md#arc-03-the-list-and-watch-protocol-is-implemented-twice-once-for-secrets-and-once-for-configmaps), [PERF-04](04-architecture-and-maintainability.md#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret).

### BUG-21: `kubeApiRateLimits.enabled: false` still limits the client to 5 requests per second

**P3** · Reproduced · Already in v4.2.7 · Fix: needs a maintainer decision

**References:**

- `chart/values.yaml:471`
- `chart/values.yaml:472`
- `chart/values.yaml:475` (0 is accepted and also means 5 requests per second)
- `chart/templates/configmap.yaml:41` (Nothing is rendered when the switch is off, and never for the caBundle source)
- `cmd/x509-certificate-exporter/main.go:611` (Otherwise QPS and Burst stay 0, which client-go replaces with 5 and 10)
- `docs/examples/secrets-tuned.values.yaml:118` (Enabling the limit in this example doubles the rate)

**Trigger:** Default chart values, `queriesPerSecond: 0`, or an exporter configuration without `rateLimit`.

**Expected:** `enabled: false` means that the client adds no limit, or the description says which limit applies.

**Observed:** The LIST pages, passphrase reads and namespace requests of a source share 5 requests per second with a burst of 10. `enabled: true` with the chart's own numbers gives the same rate, and the values of the tuned example make the exporter faster. A `rateLimit` with `qps` and without `burst` stops the process with a client-go message that does not name the option.

**Impact:** A first sync takes about 40 s per 10,000 objects, against about one second without the limit on the test server. Nothing in the logs or the values points to the limit. It also makes the period without a WATCH during each full LIST longer, see [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source).

**Evidence:** Kubernetes 1.37.4 with 5,000 TLS Secrets, 100 pages: 18.0 s without `rateLimit`, 18.0 s with `{qps: 0, burst: 10}`, 18.0 s with `{qps: 5, burst: 10}`, 8.0 s with the tuned example, 0.28 s with `{qps: 1000, burst: 1000}` and 0.42 s with `{qps: -1}`. k8s.io/client-go v0.38.0, rest/config.go lines 48 and 49 define the defaults 5 and 10, and the comment of `QPS` says that a negative value disables the limit.

**Fix:** Recommended: set `QPS` to -1 when no limit is configured. Each source runs at most a few sequential request loops, so its concurrency stays low, and API Priority and Fairness protects the server. If a default limit is preferred, describe the switch as an override of 5 requests per second and a burst of 10 in `chart/values.yaml`, `chart/README.md.gotmpl` and the exporter documentation. In both cases require a positive `queriesPerSecond`, report a missing `burst` with its YAML path, and render `rateLimit` for the caBundle source too.

**Regression test:** Extract the creation of the `rest.Config` and assert `QPS` for a source without `rateLimit`. Add a render test for `rateLimit` in both sources, an invalid schema fixture with `queriesPerSecond: 0`, and a configuration test for `qps` without `burst`.

**Related:** [BUG-20](#bug-20-a-list-that-outlives-its-continue-token-starts-again-at-page-1), [PERF-04](04-architecture-and-maintainability.md#perf-04-every-full-list-sends-one-get-per-keystore-for-the-same-passphrase-secret), [PERF-06](04-architecture-and-maintainability.md#perf-06-with-namespace-label-filters-each-new-namespace-triggers-a-cluster-wide-list).

### BUG-22: A new keystore stays unread for up to an hour if its passphrase GET fails twice in two seconds

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `pkg/source/k8s/passphrase.go:188` (A failed retry is not scheduled again)
- `pkg/source/k8s/k8s.go:687` (The only retry, after 2 s)
- `pkg/source/k8s/k8s.go:1119` (Deliberate: no work is chained from a retry)
- `docs/faq.md:115` (Documented)

**Trigger:** The GET of a `passphraseSecretRef` fails with a 5xx answer or a network error for more than about two seconds, while the LIST succeeds, and the keystore has no earlier result: at startup, or when it is new or changed.

**Expected:** The exporter keeps retrying with an increasing delay, as it does for LIST and WATCH failures.

**Observed:** One retry follows after 2 s. If it fails too, the next attempt is the next event on the keystore or its reference, or the next full LIST, which the API server causes after 30 to 60 minutes. `x509_source_up` is 1 in the meantime.

**Impact:** A short API problem while the exporter starts can hide the certificates of the affected keystores for up to an hour. The counters reach 2 (`get_failed`) and 1 (`read_failed`), below the thresholds of the default alerts. The log contains warnings for both failures.

**Evidence:** Exporter behind a small proxy that answered 503 to the GET of the passphrase Secret and forwarded everything else to a real API server (Kubernetes 1.37.4). After a failure of 1 s the certificate appeared after 2.2 s. After a failure of 5 s it appeared after 87 s, when the API server ended the WATCH. That server used `--min-request-timeout=60`; with the default of 1800 s the wait is 30 to 60 minutes.

**Fix:** Keep the reference in `retryRefs` after a failed retry and double the delay up to `MaxBackoff`, until the GET succeeds, fails permanently, or a LIST replaces the entry. Keep the rule that a retry does not chain other references.

**Regression test:** In a `synctest` bubble, let the GET fail with 503 for 30 s and then succeed: assert that the keystore is published without a second LIST and that the delay between attempts grows.

**Related:** [PERF-05](04-architecture-and-maintainability.md#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect).

### BUG-23: A missing ServiceAccount token is reported as "not running in-cluster"

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:833` (The real error is visible at debug level only)
- `cmd/x509-certificate-exporter/main.go:842`

**Trigger:** The exporter runs in a Pod without a mounted token, for example because the ServiceAccount that the chart references has `automountServiceAccountToken: false`.

**Expected:** The fatal error names the token file that cannot be opened.

**Observed:** The process exits with `no kubeconfig found and not running in-cluster`, although it runs in a cluster.

**Impact:** The operator of a Pod in a crash loop looks for a kubeconfig problem instead of the missing token.

**Evidence:** Binary started with `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` set, no token file and no kubeconfig: exit code 1 with the message above. With `--debug`, the log also contains `open /var/run/secrets/kubernetes.io/serviceaccount/token: no such file or directory`.

**Fix:** Keep the error of `rest.InClusterConfig` when it is not `rest.ErrNotInCluster` and wrap it in the final error with `%w`.

**Regression test:** Call `buildKubeClientConfig` with the two service variables set, an empty home directory and no `KUBECONFIG`, and assert that the error contains the token path. The test fails at this tag.

### BUG-24: The WatchList fallback of client-go is counted as a failed WATCH

**P3** · Reproduced · New since v4.2.7 · Fix: local change

**References:**

- `pkg/source/internal/kubeinformer/watch.go:71` (Also runs when the server refuses `sendInitialEvents`)
- `docs/metrics.md:575`

**Trigger:** A caBundle source or a namespace label filter on an API server where the `WatchList` feature gate is off. This is the default of Kubernetes 1.33 and of versions up to 1.31. The versions that upstream supports today (1.35 to 1.38) enable it. The project does not state which versions it supports, and one of its examples refers to 1.33.3.

**Expected:** A refused streaming LIST, which client-go replaces with an ordinary LIST, is not an error.

**Observed:** `x509_kube_transport_errors_total{reason="watch_start_failed"}` is 1 for each informer after a healthy start: `namespaces` and each of the four caBundle kinds. `x509_source_up` is 1 and nothing is logged.

**Impact:** A permanent small error count in dashboards of affected clusters, which sends the reader to a WATCH problem that does not exist. Collection works.

**Evidence:** Kubernetes 1.37.4 started with `--feature-gates=WatchList=false`: five series at 1 within seconds of the start, both sources up. The API server answers 422 with reason `Invalid` and the message `sendInitialEvents is forbidden for watch unless the WatchList feature gate is enabled`. v4.2.7 shows no such count on the same server. Gate history: k8s.io/apiserver v0.37.4, pkg/features/kube_features.go lines 487 to 493.

**Fix:** Do not record a failed start when `sendInitialEvents` was requested and `apierrors.IsInvalid(err)` is true. Keep counting other errors of the streaming request, because client-go retries a refused connection there without an ordinary LIST.

**Regression test:** Informer whose WATCH returns `errors.NewInvalid` for `sendInitialEvents`: assert that no transport error is recorded. The test must not pass the fake clientset to `New`, because client-go then skips the streaming LIST.

**Related:** [OBS-08](02-security-deployment-and-ci.md#obs-08-informer-sources-retry-a-refused-connection-without-any-log-line), [OBS-16](02-security-deployment-and-ci.md#obs-16-a-10-second-api-server-outage-raises-kubetransporterrors-after-the-cabundle-source-has-recovered).

### BUG-25: The 30 s limit on opening a WATCH fails behind nginx with response buffering

**P3** · Reproduced · New since v4.2.7 · Fix: local change

**References:**

- `pkg/source/internal/kubeinformer/watch.go:103`
- `pkg/source/internal/kubeinformer/watch.go:22` (Shorter than the bookmark interval of the API server)
- `pkg/source/k8s/k8s.go:656`
- `docs/metrics.md:550` (Documents the limit, not the proxy requirement)

**Trigger:** The exporter uses a kubeconfig that points to an nginx HTTP proxy with buffering enabled and a long `proxy_read_timeout`, and no matching object changes. nginx then sends the response headers with the first event, which is the bookmark that the API server sends after about 60 s.

**Expected:** The WATCH opens when the first event or bookmark arrives, as in v4.2.7. A connection that never answers is still abandoned.

**Observed:** Each attempt is canceled after 30 s with `context deadline exceeded`, followed by a backoff and a full LIST. `x509_source_up` stays 0. An informer source starts normally, because its first stream carries data, but it is down for about 30 s when a quiet stream is renewed.

**Impact:** After an upgrade from v4.2.7, such an installation gets permanent `SourceDown` and `KubeTransportErrors` alerts. Certificates are still refreshed by the repeated LISTs. Setting `proxy_buffering off`, which proxies for Kubernetes need anyway for timely events, solves it.

**Evidence:** Real proxies in front of a real API server (Kubernetes 1.37.4), quiet namespace. Response headers of a WATCH: 60 s through nginx 1.30.9 with default buffering, less than 0.3 s through the same nginx with `proxy_buffering off`, HAProxy 3.4, Traefik 3.7 and `kubectl proxy`. Exporter through the buffering nginx for 14 minutes: v4.3.0-rc.1 had 12 failed starts and was never up, v4.2.7 reported no error. The nginx documentation gives `proxy_buffering on` as the default, the nginx example of the Rancher documentation and the ingress-nginx defaults turn it off. A comment in client-go v0.38.0, tools/cache/reflector.go line 583 says that `some proxies won't flush headers until after the first watch event is sent`.

**Fix:** Give the opening of a WATCH its own limit above the bookmark interval of one minute, for example 90 s, and keep 30 s for LIST pages. Adapt `docs/metrics.md` and mention `proxy_buffering off` there.

**Regression test:** In a `synctest` bubble, let the WATCH request return after 65 s and assert that `OpenWatch` succeeds. Keep the existing case of a request that never answers with the new limit.

**Related:** [OBS-21](02-security-deployment-and-ci.md#obs-21-x509_source_up-drops-to-0-during-every-planned-list-of-a-healthy-kubernetes-source).

### BUG-26: The exporter keeps running without its probe listener when the address cannot be bound

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:267` (Logged before the bind)
- `cmd/x509-certificate-exporter/main.go:271` (Only logged, not returned)
- `internal/server/pprof.go:47` (Same order for the pprof listener)

**Trigger:** `server.probeListen` uses a port that is already taken, for example with host networking, an invalid address, or the same address as `server.listen` in a hand-written configuration.

**Expected:** Start-up fails with a clear error, as it does when the main address is occupied (exit code 1).

**Observed:** The log first says `probe listening`, then an ERROR reports that the address is in use, and the process continues without probes and exits with 0 on SIGTERM. With identical addresses the outcome is random: 13 of 20 starts kept running without probes and 7 ended with exit code 1. The pprof listener behaves like the probe listener.

**Impact:** Kubernetes probes fail or reach another process on the node, and the first message misleads the diagnosis. With identical addresses, the same configuration works or fails from one start to the next.

**Evidence:** Each listener was tested with an occupied port, with the main port as a control, and identical addresses were started 20 times.

**Reproduction:**

Occupy a port on the loopback interface, start the exporter with `--probe.listen-address` set to that port and another main address, and observe that the process keeps running. For the random case, use the same address for `--listen-address` and `--probe.listen-address` and repeat the start.

**Fix:** Open the probe socket with `net.Listen` before the goroutine starts, return the error from the run function, and log the address after the bind. Reject identical addresses in the configuration check. A pprof failure can stay non-fatal, but its message should also follow the bind.

**Regression test:** Occupy a port, start the run function with it as the probe address, and expect an error that names the address. Add a validation case for identical addresses.

**Related:** [BUG-27](#bug-27-blocks-and-passphrase-settings-that-a-source-kind-does-not-use-are-ignored-without-a-warning).

### BUG-27: Blocks and passphrase settings that a source kind does not use are ignored without a warning

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `internal/config/config.go:430` (Checks only the fields that the kind uses)
- `cmd/x509-certificate-exporter/main.go:492` (A file source ignores passphraseKey and passphraseSecretRef, and passphraseFile replaces passphrase)
- `internal/log/log.go:53` (Harmless variant: every unknown format becomes text)
- `pkg/registry/labels.go:42` (Unknown field names are dropped)

**Trigger:** A user copies a block to another source kind, or uses `passphraseSecretRef` or `passphraseKey` for a keystore on a file source.

**Expected:** A setting that cannot have an effect is rejected with its path, as unknown keys are.

**Observed:** The exporter starts, reports `x509_source_up` 1 and logs nothing at the default level, while data stays unmonitored: a `cabundles` block on a `kubernetes` source, a `secrets` block on a `cabundle` or `file` source, `passphraseSecretRef` and `passphraseKey` on a file source, a wrong `passphraseFile` next to a correct `passphrase`, a `pkcs12` block without `pkcs12` in `formats`, and a file path that contains only spaces (an empty path stops the start). Other cases only change the output: `log.format: xml` gives text logs, and `exposeSubjectFields: [CommonName]` removes all subject labels.

**Impact:** Users believe that certificates or keystores are monitored when they are not. The passphrase cases leave one `bad_passphrase` count and the `pkcs12` block without its format one `no_certificate_found` count; the unused blocks and the blank path leave no trace at all.

**Evidence:** A matrix of single-setting configurations was run against the binary, each with a working control. Negative values for `trimPathComponents`, `listPageSize` and `collisionDiscriminatorLength` are replaced by usable values and need no change. A missing `rateLimit.burst`, a missing web configuration file and an empty kubeconfig path are already reported.

**Reproduction:**

Write a configuration with one `kubernetes` source that contains both a `secrets` and a `cabundles` block, start the exporter, and compare the series with those of a `cabundle` source. Repeat with a file source for a `pkcs12` keystore that uses `passphraseKey` instead of `passphraseFile`.

**Fix:** In `validateSource`, reject blocks and passphrase origins that the source kind does not use, several passphrase origins at once, blank paths and format blocks whose format is not enabled. Also reject unknown log formats and unknown DN fields, but keep accepting the full label names that the chart passes. If rejecting is too strict for a minor release, log a WARN with the path of the field.

**Regression test:** Table test of `Validate` with one case per rejected setting that expects the path of the field in the error, and the rendered chart examples as positive cases.

**Related:** [BUG-26](#bug-26-the-exporter-keeps-running-without-its-probe-listener-when-the-address-cannot-be-bound), [DEP-06](02-security-deployment-and-ci.md#dep-06-misspelled-keys-in-daemonset-overrides-and-alert-override-maps-are-ignored-without-a-message), [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert).

### BUG-28: An unfixed panic in the archived YAML parser stops a kubeconfig source until restart

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `go.mod:17` (last release, May 2022)
- `go.mod:52` (maintained successor, already in the module graph)
- `pkg/source/kubeconfig/kubeconfig.go:195`
- `internal/config/config.go:323`
- `cmd/x509-certificate-exporter/main.go:311` (the source goroutine ends here)
- `dagger/go.mod:15`

**Trigger:** A file matched by a `kubeconfig` source contains a mapping with a list as key together with a merge key (`<<`).

**Expected:** The file is reported as invalid and the other files of the source are still read, as with any other syntax error.

**Observed:** The parser panics with `hash of unhashable type []interface {}`. The exporter recovers the panic, sets `x509_panic_total` to 1 and `x509_source_up` to 0, but the source ends. Valid files in the same source are not exported, and correcting the file has no effect until a restart. In the main configuration file, the same content ends the start with a Go stack trace.

**Impact:** One malformed file stops the monitoring of all files of its source. If another account can write a file that the source reads, it can cause this on purpose. Further parser errors will not be corrected upstream.

**Evidence:** A binary built from the tag was run with one such file and one valid kubeconfig: no certificate was exported, before and after the correction of the file. With `go.yaml.in/yaml/v3` 3.0.6, the valid file is exported at once and the corrected one at the next refresh. The upstream repository is archived and its README says "THIS PROJECT IS UNMAINTAINED". The YAML organization maintains the successor, whose latest release is of October 2026. The Go vulnerability database has no entry for this panic.

**Reproduction:**

```sh
set -eu
tmp=$(mktemp -d); pid=; trap 'kill $pid 2>/dev/null || true; rm -rf "$tmp"' EXIT
CGO_ENABLED=0 go build -o "$tmp/x509ce" ./cmd/x509-certificate-exporter
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=good -days 9 -keyout /dev/null -out "$tmp/ca.pem" 2>/dev/null
printf 'clusters: [{name: c, cluster: {certificate-authority: %s}}]\n' "$tmp/ca.pem" > "$tmp/good.conf"
printf '? [a]\n: 1\n<<: {b: 1}\n' > "$tmp/odd.conf"
cat > "$tmp/config.yaml" <<YAML
server: {listen: "127.0.0.1:19874"}
sources:
  - {kind: kubeconfig, name: host, paths: ["$tmp/odd.conf", "$tmp/good.conf"], refreshInterval: 1s}
YAML
env -u KUBECONFIG "$tmp/x509ce" --config "$tmp/config.yaml" > "$tmp/log" 2>&1 & pid=$!
show() { sleep 3; echo "== $1"; curl -s http://127.0.0.1:19874/metrics | grep -E '^x509_(source_up|panic.*|cert_not_after)' | grep -vE '^x509_panic.* 0$' | cut -c1-120; }
show "odd.conf present"
rm "$tmp/odd.conf"; cp "$tmp/good.conf" "$tmp/odd.conf"
show "odd.conf replaced by a valid file"
grep -c 'goroutine panic' "$tmp/log" || true
```

**Fix:** Replace `gopkg.in/yaml.v3` by `go.yaml.in/yaml/v3` in the imports of both modules and run `go mod tidy`. The API is the same. Prevent the return of the old import with a `depguard` rule. Independently, restart a source after a recovered panic or handle it for each file, so that one file cannot end the source.

**Regression test:** Add the content `? [a]\n: 1\n<<: {b: 1}` to the tests of the kubeconfig source and of the configuration loader, and to the seeds of their fuzz targets. Expect an error and no panic; a valid second file must still be exported. Both tests panic today.

**Related:** [ARC-01](04-architecture-and-maintainability.md#arc-01-a-panic-while-a-watched-object-is-parsed-ends-the-process-instead-of-being-recovered).

### BUG-29: One failed scan of a file or directory withdraws its certificates and resolves firing expiry alerts

**P3** · Reproduced · Already in v4.2.7 · Fix: one component

**References:**

- `pkg/source/file/file.go:328` (The last good result of the file is replaced by a bundle that contains only the error)
- `pkg/source/file/file.go:221` (Files below a directory that could not be listed are treated like deleted files)
- `pkg/source/kubeconfig/kubeconfig.go:187` (An unreadable kubeconfig loses all its entries in the same way)
- `chart/values.yaml:569` (The gap lasts until the next scan)
- `docs/faq.md:108` (The Kubernetes source keeps its last result)

**Trigger:** A `file` or `kubeconfig` source has published certificates. During one scan the directory cannot be listed or a file cannot be read, for example because of an I/O error or a stale handle on a network filesystem, or because a deployment tool changes permissions for a moment.

**Expected:** The failure sets `x509_source_up` to 0 and is counted, while the last known expiration dates stay visible. The Kubernetes source keeps its last result when a LIST or a passphrase GET fails temporarily, and the FAQ documents this for the GET.

**Observed:** The scan replaces the certificates of the file with an error, or deletes the certificates of every file below the directory. The series come back at the next successful scan. With the chart interval of 300 seconds and its variation of 25 percent, they are missing for 225 to 375 seconds.

**Impact:** A firing `CertificateExpiration` alert resolves as if the certificate had been renewed, and fires again only after the next scan plus its hold time of 15 minutes, about 20 minutes later. `SourceDown` needs 5 minutes and often stays silent in this case. One failure at the top of a recursive pattern affects all certificates of the pattern at once.

**Evidence:** With the real binary, a directory that is unreadable during a scan takes `x509_cert_not_after` from 1 series to 0 and `x509_source_up` to 0. Both recover at the next scan, and v4.2.7 removes the series in the same way. A unit test whose reader returns `EIO` once gives the same result for a single file. `promtool` 3.15.1 with the default expressions and a gap of 4 minutes shows `CertificateExpiration` firing at minute 30, absent at minutes 32 and 49, and firing again at minute 51, while `SourceDown` does not fire.

**Reproduction:**

Run as a normal user, because root can read the directory in any case.

```bash
d=$(mktemp -d); mkdir "$d/pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null \
  -out "$d/pki/web.crt" -days 5 -subj /CN=web 2>/dev/null
cat > "$d/config.yaml" <<YAML
server: {listen: "127.0.0.1:19793"}
sources:
- {kind: file, name: files, refreshInterval: 2s, paths: ["$d/pki/*.crt"]}
YAML
CGO_ENABLED=0 go build -o "$d/exporter" ./cmd/x509-certificate-exporter
env -u KUBECONFIG HOME="$d" timeout 12 "$d/exporter" --config "$d/config.yaml" 2>/dev/null &
show() { echo "$1: $(curl -s 127.0.0.1:19793/metrics | grep -c '^x509_cert_not_after{') certificate, $(curl -s 127.0.0.1:19793/metrics | grep '^x509_source_up')"; }
sleep 1; show before
chmod 000 "$d/pki"; sleep 3; show 'directory unreadable'
chmod 700 "$d/pki"; sleep 3; show 'readable again'
wait; rm -r "$d"
```

Result: 1 certificate before, 0 certificates and `x509_source_up` 0 while the directory is unreadable, 1 certificate afterwards.

**Fix:** Keep the last good items when a scan fails for a reason other than `not_found`: copy `Items` and `RevocationItems` of the cached bundle into the error bundle in `publishFailure`, and do not delete cached files below a directory whose listing failed. The error counter and `x509_source_up` continue to report the failure. A prototype of 15 lines in `pkg/source/file/file.go` corrects both cases and passes the existing tests of the package. Apply the same rule to an unreadable kubeconfig. The maintainers decide whether `permission_denied` keeps the items too; the Kubernetes source drops a keystore when access to its passphrase is revoked. State the rule in `docs/metrics.md`.

**Regression test:** Scan a directory with one certificate. Let the reader return `EIO` during a second scan, then make the directory unreadable during another one. Expect one item in the sink after each scan, health `false` during the failures, and no item after the file is really deleted.

**Related:** [BUG-01](#bug-01-a-watched-file-that-is-absent-or-deleted-leaves-its-source-healthy-without-an-error-or-a-log-line), [OBS-01](02-security-deployment-and-ci.md#obs-01-undecodable-certificates-leave-the-metrics-without-a-log-at-info-level-or-a-lasting-alert), [OBS-06](02-security-deployment-and-ci.md#obs-06-one-failed-scan-of-a-host-file-source-can-raise-the-critical-sourcedown-alert).

### BUG-30: An `excludePaths` entry without a leading slash or `**/` excludes nothing, and no message says so

**P3** · Reproduced · Already in v4.2.7 · Fix: local change

**References:**

- `cmd/x509-certificate-exporter/main.go:482` (Each entry is compiled without a check against the include paths)
- `pkg/fileglob/fileglob.go:788` (The pattern is compared with the complete path)
- `docs/metrics.md:103` (The only description of the option does not say how entries are anchored)

**Trigger:** A `file` source has absolute `paths` and an `excludePaths` entry that names only a file, a directory or a wildcard for a name, such as `ca-*.crt`, `ca-bundle.crt` or `old/**`.

**Expected:** The entry excludes the files or directories with that name, as in common ignore files, or the exporter reports an entry that can never match. The name filters for Secrets, ConfigMaps and namespaces accept the same short form.

**Observed:** The exporter starts without a message and publishes all files. `ca-*.crt`, `ca-bundle.crt`, `old`, `old/**` and `./old` have no effect, while `**/ca-*.crt`, `**/old` and the absolute path work.

**Impact:** Certificates that the operator wanted to ignore, for example old copies or public CA bundles, stay in the metrics and raise expiry alerts. The configuration looks correct and neither the log nor the documentation explains the result.

**Evidence:** Eleven forms of an exclusion were run with the real binary over the same three files. The six relative forms that do not start with `**/` excluded nothing, and no log line contains the word `exclude`. v4.2.7 gives the same result for `ca-*.crt`. `Pattern.Match` splits the complete absolute path into segments, so a pattern of one segment can never match it.

**Reproduction:**

```bash
d=$(mktemp -d); mkdir "$d/pki"
for n in web ca-old; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null \
    -out "$d/pki/$n.crt" -days 5 -subj "/CN=$n" 2>/dev/null
done
CGO_ENABLED=0 go build -o "$d/exporter" ./cmd/x509-certificate-exporter
for exclude in 'ca-*.crt' '**/ca-*.crt'; do
  printf 'server: {listen: "127.0.0.1:19793"}\nsources: [{kind: file, name: f, paths: ["%s/pki/*.crt"], excludePaths: ["%s"]}]\n' \
    "$d" "$exclude" > "$d/config.yaml"
  env -u KUBECONFIG HOME="$d" timeout 2 "$d/exporter" --config "$d/config.yaml" 2> "$d/log" &
  sleep 1
  echo "$exclude: $(curl -s 127.0.0.1:19793/metrics | grep '^x509_cert_not_after' | grep -oE 'filename="[^"]*"' | xargs)"
  wait; grep -c -i exclude "$d/log"
done
rm -r "$d"
```

Result: `ca-*.crt` leaves both files in the metrics and `**/ca-*.crt` removes `ca-old.crt`. The count of log lines about exclusions is 0 in both cases.

**Fix:** When all `paths` of a source are absolute, log a warning at startup for each `excludePaths` entry that starts neither with `/` nor with `**/`, and name the working form in the message. A startup error would stop configurations that run today, so keep it for a major version. Document the anchoring next to line 103 of `docs/metrics.md` with one example for a file name and one for a directory.

**Regression test:** Build a file source with an absolute include and the exclusions `ca-*.crt`, `**/ca-*.crt` and an absolute path. Expect one warning that names the first entry and none for the others. Expect no warning when the include path is relative.

**Related:** [BUG-27](#bug-27-blocks-and-passphrase-settings-that-a-source-kind-does-not-use-are-ignored-without-a-warning).

## Changes since v4.2.7 that can require action

Both versions were compared for 71 behaviors: 39 are improvements, 16 are neutral, 15 are incompatible on purpose and one is a regression. The table lists the last two groups. Everything else that an operator can notice is listed below the table. Other parts of the audit found further new defects, which the [README](README.md#new-since-v427) lists.

| Area | v4.2.7 | v4.3.0-rc.1 | Documented |
| --- | --- | --- | --- |
| Comma-separated values of the path flags | `-f a.pem,b.pem` watched two files | The value is one literal path. With bare file names the old form exports nothing and reports no error | `docs/migration-v3-to-v4.md:330` |
| Implicit search for a configuration file | A location that could not be read was skipped | Only a missing file is skipped. Other errors stop the start, even with watch flags. See [BUG-06](#bug-06-an-unreadable-home-directory-stops-an-exporter-that-only-uses-command-line-flags) | `docs/faq.md:306` |
| `server.systemdSocket: true` | Accepted and ignored | Used. The start fails if systemd passes no listener | `docs/migration-v3-to-v4.md:338` |
| Unknown keys in the YAML configuration | Ignored | The start fails with the key and the line | `docs/migration-v3-to-v4.md:336` |
| Several YAML documents in one file | Ignored after the first one | The start fails, also after a trailing `---` | `docs/migration-v3-to-v4.md:336`, without the trailing separator |
| Two sources with the same name | One replaced the other | The start fails | `docs/metrics.md:161` |
| Blank namespace filters and key patterns | Accepted, and could select everything | The start fails | `docs/faq.md:124` |
| Label `source_name` | Not on certificate series | Added to every certificate, item error and CRL series if two sources have the same kind | `docs/metrics.md:150` |
| Chart value `secretsExporter.cache` | Accepted and unused | Refused by the schema. See [DEP-11](02-security-deployment-and-ci.md#dep-11-upgrades-from-427-with-reused-values-fail-on-the-removed-secretsexportercache-block) | `docs/migration-v3-to-v4.md:163`. It says that a release with default values needs no edit, which is wrong with `--reuse-values` |
| DaemonSet without a path, or with a relative path | Rendered and monitored nothing | Helm fails with the value path | `chart/README.md:349` |
| DaemonSet options with a wrong type | `skipSymlinks: "true"` was accepted | Helm fails with the value path | `chart/README.md:336` |
| Blank filters and an empty `secretTypes` list | Rendered | Helm fails, for an empty list only if `configMapKeys` is empty too. Use `secretsExporter.enabled=false` to read neither Secrets nor ConfigMaps | `chart/README.md:314`, without the empty list |
| `scrapeTimeout` longer than `scrapeInterval` | Rendered | Helm fails, for example with only `scrapeInterval: 15s` set, because the default timeout is `30s` | Only the value comment, `chart/values.yaml:824` |
| PodMonitor together with `rbacProxy` | Rendered without credentials, and the proxy refused the scrape | Helm requires `authorization.credentials` | `chart/README.md:547` |
| Files that a kubeconfig references through `extraVolumeMounts` | Read | Only the mounts of `watchKubeconfFiles` count. The source reports the error | `chart/README.md:402` |
| SBOM attestations of the images | Attached to the image index | Attached to the manifest of each platform. A policy that requires them on the index refuses the new images | `docs/hardening.md:31` |

Changes that produce no error but that an operator can notice:

- `x509_source_up` starts at 0 and now follows the last scan or the watches. An input that could already not be read raises `SourceDown` after the upgrade.
- `KeystorePassphraseFailures` fires at the first observed increase, and `CRLMissingNextUpdate` is a new alert.
- The timer of the periodic full LIST is one hour instead of 30 minutes by default. The end of each WATCH still causes a full LIST after 30 to 60 minutes, see [PERF-05](04-architecture-and-maintainability.md#perf-05-each-watch-expiry-causes-a-full-list-so-a-refreshinterval-above-one-hour-or-0s-has-almost-no-effect).
- With a literal keystore passphrase, the chart stores the configuration in a Secret. The chart of v4.2.7 wrote the passphrase to a ConfigMap, so a passphrase that was used with it should be replaced. See [SEC-10](02-security-deployment-and-ci.md#sec-10-the-configuration-checksum-in-the-pod-template-allows-offline-guessing-of-a-weak-literal-passphrase).
- A `--config` path that does not exist stops the start. It was ignored when watch flags were also given.
- The dashboard has renamed panels, so links to single panels change.
