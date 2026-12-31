//go:build unix

package vulns

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckDir(t *testing.T) {
	me := os.Geteuid()
	db := t.TempDir()
	f := filepath.Join(db, "all.zip")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(want bool, named bool, uid int, what string) {
		t.Helper()
		if err := checkDir(db, named, uid); (err == nil) != want || err != nil && !errors.Is(err, ErrAccount) {
			t.Errorf("%s: %v", what, err)
		}
	}
	check(true, false, me, "its owner")
	check(me == 0, false, me+1, "another account")
	check(true, true, me+1, "another account, named by the user")
	check(me == 0, true, 0, "root")
	if err := os.Chmod(f, 0o660); err != nil { //nolint:gosec // the case tested
		t.Fatal(err)
	}
	check(os.Getegid() == 0 && me == 0, true, 0, "root, a group that can write")
	check(true, false, me, "its owner, a group that can write")
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("all.zip", filepath.Join(db, "link")); err != nil {
		t.Fatal(err)
	}
	check(false, false, me, "a link inside")
	if err := checkDir(filepath.Join(db, "no"), false, me); err != nil {
		t.Error("nothing downloaded yet:", err)
	}
	if !rootOwned("/") || me != 0 && rootOwned(filepath.Join(db, "not", "yet")) {
		t.Error("rootOwned")
	}
	if me != 0 {
		// root, with the HOME of a user (sudo keeps it on some systems)
		if d, err := defaultDir(func() (string, error) { return db, nil }, 0); err != nil || d != filepath.Join(systemCache, dirName) {
			t.Error(d, err)
		}
	}
}
