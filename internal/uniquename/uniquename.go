// Package uniquename resolves collisions between sanitized names.
package uniquename

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// Disambiguate appends a hash of the original key to base. Callers reserve
// all natural names first, then assign generated names in sorted key order.
func Disambiguate(base, key string, reserved map[string]int) string {
	sum := sha256.Sum256([]byte(key))
	digest := hex.EncodeToString(sum[:])
	for n := 8; n <= len(digest); n++ {
		name := base + "_h" + digest[:n]
		if reserved[name] == 0 {
			return name
		}
	}
	for i := 1; ; i++ {
		name := base + "_h" + digest + "_" + strconv.Itoa(i)
		if reserved[name] == 0 {
			return name
		}
	}
}
