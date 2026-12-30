//go:build !unix

package vulns

import "io/fs"

// owner is not known: Windows gives each account its own cache directory, with
// its own rights.
func owner(fs.FileInfo) (int, bool) { return 0, false }
