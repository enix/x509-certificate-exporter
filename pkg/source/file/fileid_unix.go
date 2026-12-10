//go:build unix

package file

import (
	"io/fs"
	"syscall"
)

// fileIDOf returns the device and inode numbers behind fi, or the zero
// fileID when fi carries no syscall.Stat_t (a fake filesystem in tests).
func fileIDOf(fi fs.FileInfo) fileID {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}
	}
	// Conversions kept for cross-platform: on Darwin/BSD st.Dev is int32.
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)} //nolint:unconvert
}
