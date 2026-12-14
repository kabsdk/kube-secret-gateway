//go:build !unix

package fetch

import "io/fs"

// fileOwner cannot report ownership on this platform.
func fileOwner(fs.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
