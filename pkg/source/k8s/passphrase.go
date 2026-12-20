package k8s

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"

	"github.com/enix/x509-certificate-exporter/v4/pkg/cert"
)

// Keep only object names and versions across events. Each keystore records
// the version it actually used, even if a rotation happens mid-LIST.
type trackedObject struct {
	keys map[string]string // data key -> format
	refs []types.NamespacedName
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
}

type referenceReads map[types.NamespacedName]referenceRead

func (reads referenceReads) resolve(ctx context.Context, s *Source, ref *PassphraseSecretRef, namespace string, changed *referenceRead) (string, error) {
	name := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	if name.Namespace == "" {
		name.Namespace = namespace
	}
	read, ok := reads[name]
	if !ok {
		if changed != nil && changed.name == name {
			read = *changed
		} else {
			read = s.readReference(ctx, name)
		}
		reads[name] = read
	}
	return read.passphrase(ref.Key)
}

func (s *Source) readReference(ctx context.Context, name types.NamespacedName) referenceRead {
	ctx, cancel := context.WithTimeout(ctx, ListRequestTimeout)
	defer cancel()
	sec, err := s.opts.Client.CoreV1().Secrets(name.Namespace).Get(ctx, name.Name, metav1.GetOptions{})
	return referenceRead{name: name, secret: sec, err: err}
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

// Only WATCH events trigger dependent reads. Processing a LIST entry or
// re-reading a keystore must not propagate notifications through cycles.
func (s *Source) onSecretEvent(ctx context.Context, sink cert.Sink, sec *corev1.Secret, deleted bool) {
	s.onSecret(ctx, sink, sec, deleted)
	// A referenced Secret may be outside the local name or namespace
	// filters. A DELETED event can also mean it lost a selector label.
	name := types.NamespacedName{Namespace: sec.Namespace, Name: sec.Name}
	s.mu.Lock()
	hasDependents := len(s.dependents[name]) > 0
	s.mu.Unlock()
	if hasDependents {
		s.refreshReference(ctx, sink, name)
	}
}

func (s *Source) refreshReference(ctx context.Context, sink cert.Sink, name types.NamespacedName) {
	read := s.readReference(ctx, name)
	if read.err != nil && !apierrors.IsNotFound(read.err) {
		if ctx.Err() == nil {
			s.log.Warn("cannot refresh passphrase reference", "reference", name.String(), "err", read.err)
		}
		return
	}
	version := read.version()
	s.mu.Lock()
	var owners []objectID
	for id, previous := range s.dependents[name] {
		if previous != version || (!version.missing && version.version == "") {
			owners = append(owners, id)
		}
	}
	s.mu.Unlock()
	for _, id := range owners {
		if ctx.Err() != nil {
			return
		}
		s.refreshKeystore(ctx, sink, id, read)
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
