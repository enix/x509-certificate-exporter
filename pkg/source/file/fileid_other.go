//go:build !unix

package file

import "io/fs"

// fileIDOf has no portable source of file identity here: the cache then
// compares mtime and size only.
func fileIDOf(fs.FileInfo) fileID { return fileID{} }
