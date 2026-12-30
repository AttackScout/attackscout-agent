//go:build unix

package vulns

import (
	"io/fs"
	"syscall"
)

// owner returns the account a file belongs to.
func owner(st fs.FileInfo) (int, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(s.Uid), true
}
