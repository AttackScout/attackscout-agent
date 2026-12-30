//go:build !unix

package vulns

import "io/fs"

// owner is not known: Windows gives each account its own cache directory, with
// its own rights.
func owner(fs.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
