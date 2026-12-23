package uniquename

import "testing"

func TestDisambiguateReservedNames(t *testing.T) {
	const digest = "216b224024751ca512cb99f7dc82e51bb83b7dbe09857d14d0ec8dd4be44477d"
	reserved := map[string]int{}
	for n := 8; n <= len(digest); n++ {
		want := "dir_h" + digest[:n]
		if got := Disambiguate("dir", "/opt/ca-trust", reserved); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		reserved[want] = 1
	}
	reserved["dir_h"+digest+"_1"] = 1
	if got := Disambiguate("dir", "/opt/ca-trust", reserved); got != "dir_h"+digest+"_2" {
		t.Fatalf("expected the next available numeric suffix, got %q", got)
	}
}
