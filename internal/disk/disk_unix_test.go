//go:build unix

package disk

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func TestPipe(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(p); !errors.Is(err, errNotRegular) {
		t.Error(err)
	}
	// the file is replaced by a pipe after the first look
	if _, _, err := regular(os.OpenFile(p, os.O_RDONLY|nonblock, 0)); !errors.Is(err, errNotRegular) {
		t.Error(err)
	}
	f, err := OpenFS(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Open("pipe"); !errors.Is(err, errNotRegular) {
		t.Error(err)
	}
}

func TestLinks(t *testing.T) {
	out, dir := t.TempDir(), t.TempDir()
	write(t, filepath.Join(out, "secret"), "x")
	write(t, filepath.Join(dir, "real", "f"), "x")
	link(t, filepath.Join(out, "secret"), filepath.Join(dir, "file"))
	link(t, "real", filepath.Join(dir, "in"))
	link(t, out, filepath.Join(dir, "out"))
	link(t, "gone", filepath.Join(dir, "broken"))
	f, err := OpenFS(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Open("file"); err == nil || Why("", err).Code != Outside {
		t.Error("link outside followed", err)
	}
	if g, err := f.Open("in/f"); err != nil {
		t.Error("link inside", err)
	} else {
		_ = g.Close()
	}
	l := &Log{}
	seen := map[string]Entry{}
	walk := Walker{Root: dir, MaxDepth: 9, Log: l}
	if err := walk.Do(func(e Entry) bool { seen[e.Rel] = e; return true }); err != nil {
		t.Fatal(err)
	}
	if l.Len() != 1 || l.List()[0].Path != filepath.Join(dir, "out") || l.List()[0].Code != Outside {
		t.Errorf("%+v", l.List())
	}
	if !seen["in"].Dir || !seen["in"].Link || seen["file"].Dir || seen["in/f"].Rel != "" {
		t.Errorf("%+v", seen)
	}
	if st, err := seen["file"].Info(); err != nil || st.Size() != 1 {
		t.Error(err)
	}
	walk.Log, walk.Within = &Log{}, []string{out}
	if err := walk.Do(func(Entry) bool { return true }); err != nil || walk.Log.Len() != 0 {
		t.Errorf("read by the same scan: %+v", walk.Log.List())
	}
	walk.Log, walk.Within, walk.Report = &Log{}, nil, func(Entry) bool { return false }
	if err := walk.Do(func(Entry) bool { return true }); err != nil || walk.Log.Len() != 0 {
		t.Errorf("not worth reporting: %+v", walk.Log.List())
	}
}
