package kubeinformer

import (
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
)

// ClusterObject unwraps an event for a cluster-scoped resource. After a
// missed deletion client-go can supply only the key. In that case the
// delete handler gets a name-only object, never an update with empty data.
func ClusterObject[T any, P interface {
	*T
	metav1.Object
}](obj any, deleted bool) *T {
	if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok && deleted {
		if tomb.Obj == nil && tomb.Key != "" && !strings.Contains(tomb.Key, "/") {
			named := P(new(T))
			named.SetName(tomb.Key)
			return named
		}
		obj = tomb.Obj
	}
	typed, _ := obj.(*T)
	return typed
}
