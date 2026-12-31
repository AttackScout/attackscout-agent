package disk

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// A site of IIS is often a junction to the last release. Every check passed on
// one, without reading anything.
func TestJunctions(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	release := filepath.Join(dir, "releases", "42")
	for _, d := range []string{release, elsewhere} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, ".env"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	junction := func(link, target string) {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	current, again := filepath.Join(dir, "current"), filepath.Join(dir, "again")
	junction(current, release)
	junction(again, current)
	junction(filepath.Join(release, "shared"), elsewhere)
	for _, root := range []string{current, again} {
		log := &Log{}
		var names []string
		if err := (Walker{Root: root, MaxDepth: 5, Log: log}).Do(func(e Entry) bool { names = append(names, e.Rel); return true }); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(names, []string{".env", "shared"}) {
			t.Errorf("%s: %v", root, names)
		}
		if l := log.List(); len(l) != 1 || l[0].Code != Outside || l[0].Path != filepath.Join(root, "shared") {
			t.Errorf("%s: a junction to another place is not reported: %+v", root, l)
		}
	}
}
