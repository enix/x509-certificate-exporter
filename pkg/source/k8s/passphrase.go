package k8s

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Retain a fingerprint only for keystore keys using a Secret reference.
// ResourceVersion alone cannot distinguish metadata edits from new bytes.
type storeDigests map[string][sha256.Size]byte

type trackedObject struct {
	keys   map[string]string // data key -> format
	refs   []types.NamespacedName
	stores storeDigests
}

type referenceVersion struct {
	version string
	missing bool
}

// A read is local to one reconciliation. Multiple matching keys can use
// the same lookup, including its error, without retaining any Secret data.
type referenceRead struct {
	name   types.NamespacedName
	secret *corev1.Secret
	err    error
	retry  bool
}

type referenceReads map[types.NamespacedName]referenceRead

func (reads referenceReads) resolve(ctx context.Context, s *Source, ref *PassphraseSecretRef, owner *corev1.Secret, changed *referenceRead) referenceRead {
	name := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	if name.Namespace == "" {
		name.Namespace = owner.Namespace
	}
	read, ok := reads[name]
	if !ok {
		switch {
		case name.Namespace == owner.Namespace && name.Name == owner.Name:
			// A self-reference must use the same snapshot as the keystore.
			read = referenceRead{name: name, secret: owner}
		case changed != nil && changed.name == name:
			read = *changed
		default:
			read = s.readReference(ctx, name)
		}
		reads[name] = read
	}
	return read
}

func (s *Source) readReference(ctx context.Context, name types.NamespacedName) referenceRead {
	getCtx, cancel := context.WithTimeout(ctx, ListRequestTimeout)
	defer cancel()
	sec, err := s.opts.Client.CoreV1().Secrets(name.Namespace).Get(getCtx, name.Name, metav1.GetOptions{})
	read := referenceRead{name: name, secret: sec, err: err}
	if read.failed() && ctx.Err() == nil {
		s.recordTransportErr("secrets", cert.ReasonGetFailed)
	}
	return read
}

func (r referenceRead) version() referenceVersion {
	if r.err != nil {
		return referenceVersion{missing: apierrors.IsNotFound(r.err)}
	}
	return referenceVersion{version: r.secret.ResourceVersion}
}

func (r referenceRead) passphrase(key string) (string, error) {
	if r.err != nil {
		return "", fmt.Errorf("get secret %s: %w", r.name, r.err)
	}
	v, ok := r.secret.Data[key]
	if !ok {
		return "", fmt.Errorf("key %q not found in secret %s", key, r.name)
	}
	return strings.TrimRight(string(v), "\r\n"), nil
}

func (r referenceRead) failed() bool {
	return r.err != nil && !apierrors.IsNotFound(r.err)
}

// Retry network errors, server failures and temporary client errors.
// In particular, do not keep serving a key after access is revoked.
func retryable(err error) bool {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return err != nil
	}
	code := status.Status().Code
	return code < 400 || code >= 500 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests
}

// The Secret worker queues only reference names and holds at most one
// in-flight GET. Yield to WATCH events between keystores, even when many
// of them share one passphrase. A new WATCH starts with an empty queue
// because the full LIST has already re-read all matching keystores.
type referenceQueue struct {
	source  *Source
	pending map[types.NamespacedName]bool // true on the one delayed retry
	read    referenceRead
	owners  map[objectID]struct{}
}

func newReferenceQueue(s *Source) *referenceQueue {
	return &referenceQueue{source: s, pending: make(map[types.NamespacedName]bool)}
}

func (q *referenceQueue) hasWork() bool {
	return len(q.pending) > 0 || len(q.owners) > 0
}

// A newer WATCH event supersedes any queued retry for this reference.
func (q *referenceQueue) onEvent(ctx context.Context, sink cert.Sink, sec *corev1.Secret, deleted bool) {
	s := q.source
	s.onSecret(ctx, sink, sec, deleted)
	name := types.NamespacedName{Namespace: sec.Namespace, Name: sec.Name}
	delete(s.retryRefs, name)
	// The event just reconciled this owner from scratch. Never overwrite
	// it later using an older in-flight reference.
	if len(q.owners) > 0 {
		delete(q.owners, objectID{kind: cert.KindKubeSecret, location: name.String()})
		if len(q.owners) == 0 || q.read.name == name {
			q.read, q.owners = referenceRead{}, nil
		}
	}
	// Even a name excluded from the inventory can be a reference. A
	// DELETED event can mean it lost a selector label, so re-check by GET.
	s.mu.Lock()
	if len(s.dependents[name]) > 0 {
		q.pending[name] = false
	}
	s.mu.Unlock()
}

func (q *referenceQueue) step(ctx context.Context, sink cert.Sink) {
	for id := range q.owners {
		delete(q.owners, id)
		q.source.refreshKeystore(ctx, sink, id, q.read)
		if len(q.owners) == 0 {
			q.read, q.owners = referenceRead{}, nil
		}
		return
	}
	for name, retry := range q.pending {
		delete(q.pending, name)
		q.start(ctx, name, retry)
		return
	}
}

func (q *referenceQueue) start(ctx context.Context, name types.NamespacedName, retry bool) {
	s := q.source
	// This GET also covers failures queued for the same name while
	// finishing the previous batch of dependent keystores.
	delete(s.retryRefs, name)
	// Queued references may have lost their last dependent.
	s.mu.Lock()
	active := len(s.dependents[name]) > 0
	s.mu.Unlock()
	if !active {
		return
	}
	read := s.readReference(ctx, name)
	read.retry = retry
	if ctx.Err() != nil {
		return
	}
	if read.failed() && retryable(read.err) {
		s.log.Warn("cannot refresh passphrase reference", "reference", name.String(), "err", read.err)
		if !retry {
			s.retryRefs[name] = struct{}{}
		}
		return
	}
	version := read.version()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, previous := range s.dependents[name] {
		if previous == version && (version.missing || version.version != "") {
			continue
		}
		if q.owners == nil {
			q.read = read
			q.owners = make(map[objectID]struct{})
		}
		q.owners[id] = struct{}{}
	}
}

// Use a name-scoped LIST so that the original server selectors and
// list/watch permissions still apply to the keystore. GET is needed
// only on the referenced Secret.
func (s *Source) refreshKeystore(ctx context.Context, sink cert.Sink, id objectID, read referenceRead) {
	ns, name, _ := strings.Cut(id.location, "/")
	if !s.namespaceAllowed(ns) {
		return
	}
	selector := fields.OneTermEqualSelector("metadata.name", name).String()
	if existing := s.opts.SecretSelector.FieldSelector; existing != "" {
		selector = existing + "," + selector
	}
	listCtx, cancel := context.WithTimeout(ctx, ListRequestTimeout)
	list, err := s.opts.Client.CoreV1().Secrets(ns).List(listCtx, metav1.ListOptions{
		LabelSelector: s.opts.SecretSelector.LabelSelector,
		FieldSelector: selector,
	})
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.log.Warn("cannot refresh dependent keystore", "location", id.location, "err", err)
		s.recordTransportErr("secrets", cert.ReasonListFailed)
		if !read.retry && retryable(err) {
			s.retryRefs[read.name] = struct{}{}
		}
		return
	}
	for i := range list.Items {
		sec := &list.Items[i]
		if sec.Namespace == ns && sec.Name == name {
			s.processSecret(ctx, sink, sec, &read)
			return
		}
	}
	// Deleted or no longer selected. A failed LIST must never evict it.
	s.reconcile(sink, id, nil)
}
