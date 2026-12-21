package kubeinformer

import (
	"testing"
	"testing/synctest"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

func TestWatchListStopDuringDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream := watch.NewRaceFreeFake()
		var active bool
		w := trackWatch(stream, true, func(up bool) { active = up }, func() { t.Error("unexpected stream error") })
		stream.Action(watch.Bookmark, &admissionv1.MutatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{metav1.InitialEventsAnnotationKey: "true"}},
		})
		if event := <-w.ResultChan(); event.Type != watch.Bookmark || !active {
			t.Fatalf("got %s with active=%t, want active watch after bookmark", event.Type, active)
		}

		// An informer can stop consuming while the next event is in flight.
		stream.Add(&admissionv1.MutatingWebhookConfiguration{})
		synctest.Wait()
		w.Stop()
		w.Stop() // Reflector can call Stop twice on a failed streaming list.
		if _, open := <-w.ResultChan(); open || active || !stream.IsStopped() {
			t.Fatalf("after Stop: open=%t, active=%t, stream stopped=%t", open, active, stream.IsStopped())
		}
	})
}
