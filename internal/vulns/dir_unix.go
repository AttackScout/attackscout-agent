//go:build unix

package vulns

import (
	"io/fs"
	"syscall"
)

// owner returns the account and the group a file belongs to.
func owner(st fs.FileInfo) (uid, gid int, ok bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(s.Uid), int(s.Gid), true
}
