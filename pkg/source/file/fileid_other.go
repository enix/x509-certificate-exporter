//go:build !unix

package file

import "io/fs"

// fileIDOf has no portable source of file identity here: the cache then
// compares mtime, size and mode only.
func fileIDOf(fs.FileInfo) fileID { return fileID{} }
