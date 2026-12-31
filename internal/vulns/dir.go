package vulns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// name of the directory of the database, in the cache of the user or of the
// system.
const dirName = "attackscout-agent"

// ErrNoDir: nothing says where the database is.
var ErrNoDir = errors.New("no cache directory (HOME is not set): name the database directory with --db")

// ErrAccount: the answers of the tool would be in the hands of somebody else.
var ErrAccount = errors.New("another account can change this database")

// DefaultDir is where the OSV archives are kept: the cache directory of the
// user or, for root, the one of the system when HOME is not set or belongs to
// somebody else. It is never the temporary directory, where any account can
// put a database.
func DefaultDir() (string, error) { return defaultDir(os.UserCacheDir, os.Geteuid()) }

func defaultDir(cache func() (string, error), uid int) (string, error) {
	d, err := cache()
	if uid == 0 && (err != nil || !rootOwned(d)) {
		return filepath.Join(systemCache, dirName), nil
	}
	if err != nil {
		return "", ErrNoDir
	}
	return filepath.Join(d, dirName), nil
}

// rootOwned looks at the directory or, when it does not exist yet, at the
// first of its parents that does.
func rootOwned(dir string) bool {
	for {
		st, err := os.Stat(dir)
		if err == nil {
			o, _, ok := owner(st)
			return !ok || o == 0
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// CheckDir refuses a database that another account can change: it would make
// the tool say that nothing is wrong. named: the user gave the directory
// (--db). Then only root is protected, a user may read the database of another
// one on purpose. A directory that does not exist is accepted.
func CheckDir(dir string, named bool) error { return checkDir(dir, named, os.Geteuid()) }

func checkDir(dir string, named bool, uid int) error {
	if uid < 0 || named && uid != 0 {
		return nil
	}
	real, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		var st fs.FileInfo
		if err == nil {
			st, err = d.Info()
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil // replaced by a "db update" in progress
		}
		if err != nil {
			return err
		}
		m := st.Mode()
		o, group, ok := owner(st)
		open := (m&0o002 != 0 || m&0o020 != 0 && ok && group != 0) && m&fs.ModeSticky == 0 && uid == 0
		if ok && o != 0 && o != uid || open || !m.IsDir() && !m.IsRegular() {
			return fmt.Errorf("%w: %s. Delete it, or give it to the account that runs attackscout-agent", ErrAccount, p)
		}
		return nil
	})
}
