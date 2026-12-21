//go:build unix

package file

import (
	"io/fs"
	"syscall"
)

// Use the walker's stat information without another filesystem call.
func fileIDOf(fi fs.FileInfo) fileID {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}
	}
	// Conversions kept for cross-platform: on Darwin/BSD st.Dev is int32.
	return fileID{
		dev: uint64(st.Dev), ino: uint64(st.Ino), //nolint:unconvert
		uid: st.Uid, gid: st.Gid, ctime: changeTime(st),
	}
}
