package disk

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// A site of IIS is often a junction to the last release. Every check passed on
// one, without reading anything.
func TestJunctions(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	release := filepath.Join(dir, "releases", "42")
	for _, d := range []string{filepath.Join(release, "public"), elsewhere} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, ".env"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := func(p ...string) string { return filepath.Join(append([]string{dir}, p...)...) }
	junction(t, at("current"), release)
	junction(t, at("again"), at("current"))
	junction(t, at("end"), filepath.Join(release, "public"))
	junction(t, at("chain"), at("again", "public")) // a target that goes through two others
	junction(t, at("start"), dir)
	junction(t, filepath.Join(release, "public", "shared"), elsewhere)
	junction(t, filepath.Join(release, "public", "back"), at("current"))
	want, err := Real(filepath.Join(release, "public"))
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, root string) {
		t.Helper()
		if real, err := Real(root); err != nil || real != want {
			t.Errorf("%s: %s, %v", root, real, err)
		}
		log := &Log{}
		var names []string
		if err := (Walker{Root: root, MaxDepth: 5, Within: []string{at("current")}, Log: log}).Do(func(e Entry) bool { names = append(names, e.Rel); return true }); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(names, []string{".env", "back", "shared"}) {
			t.Errorf("%s: %v", root, names)
		}
		if l := log.List(); len(l) != 1 || l[0].Code != Outside || l[0].Path != filepath.Join(root, "shared") {
			t.Errorf("%s: a junction to another place is not reported: %+v", root, l)
		}
	}
	for _, root := range []string{
		at("end"), at("chain"), // at the end
		at("current", "public"), at("again", "public"), // in the middle
		at("start", "releases", "42", "public"),                     // at the start
		at("start", "start", "again", "public"), at("start", "end"), // several
	} {
		check(t, root)
	}
	// relative, and from a directory that is a junction itself
	t.Chdir(at("again"))
	check(t, "public")
	check(t, `..\current\public`)
	t.Chdir(at("again", "public"))
	check(t, ".")

	// what cannot be followed is an error, never an empty directory
	junction(t, at("lost"), at("gone"))
	junction(t, at("loop"), at("pool"))
	junction(t, at("pool"), at("loop"))
	for _, root := range []string{at("lost"), at("lost", "public"), at("loop"), at("loop", "public"), at("current", "none")} {
		if CheckRoot(root) == nil {
			t.Errorf("%s: accepted", root)
		}
	}
}

func TestFollow(t *testing.T) {
	for _, c := range [][3]string{
		{`C:\site`, `D:\releases\42`, `D:\releases\42`},
		{`C:\site`, `\releases\42`, `C:\releases\42`},
		{`C:\site`, `..\releases\42`, `C:\releases\42`},
		{`\\server\share\site`, `\releases`, `\\server\share\releases`},
	} {
		if got := follow(c[0], c[1]); got != c[2] {
			t.Errorf("%s from %s: %s, want %s", c[1], c[0], got, c[2])
		}
	}
}
