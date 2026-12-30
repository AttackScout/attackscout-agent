package disk

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func codes(l *Log) string {
	var out []string
	for _, u := range l.List() {
		out = append(out, u.Code)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func TestLog(t *testing.T) {
	var none *Log
	none.Add(Unread{Path: "x"})
	none.Err("x", errors.New("y"))
	if none.Len() != 0 {
		t.Error("a nil log keeps nothing")
	}
	l := &Log{}
	l.Err("a", nil)
	l.Err("a", fs.ErrNotExist)
	if l.Len() != 0 {
		t.Error("an absent file is not an error")
	}
	l.Add(Unread{Path: "a", Code: Damaged, Detail: "x"}, Unread{Path: "a", Code: Damaged, Detail: "x"})
	if l.Len() != 1 {
		t.Error("the same place is said once")
	}
}

func TestWhy(t *testing.T) {
	for want, err := range map[string]error{
		Absent: fs.ErrNotExist, Denied: &fs.PathError{Err: fs.ErrPermission}, NotRegular: errNotRegular, NotDir: errNotDir,
		TooLarge: errTooLarge, Timeout: context.DeadlineExceeded, Outside: errors.New("openat x: path escapes from parent"),
		Failed: &fs.PathError{Op: "read", Path: "p", Err: errors.New("input/output error")},
	} {
		u := Why("p", err)
		if u.Code != want {
			t.Errorf("%v: %s, want %s", err, u.Code, want)
		}
		for _, lang := range []string{"en", "fr"} {
			if m := u.Message().Render(lang); !strings.HasPrefix(m, "p") || strings.Contains(m, "unread.") || strings.Contains(m, "%!") {
				t.Errorf("%s: %s", want, m)
			}
		}
	}
	if u := Why("p", &fs.PathError{Op: "read", Path: "p", Err: errors.New("input/output error")}); u.Detail != "input/output error" {
		t.Error(u.Detail)
	}
}

// Every code has a message in both languages.
func TestMessages(t *testing.T) {
	for _, c := range []string{Absent, Denied, Failed, Damaged, TooLarge, NotRegular, NotDir, Outside, Depth, Count, Timeout, Command, Skipped, DirectOnly, NoLockfile, Unsupported} {
		for _, lang := range []string{"en", "fr"} {
			if m := (Unread{Path: "p", Code: c, Detail: "why"}).Message().Render(lang); strings.Contains(m, "unread.") || strings.Contains(m, "%!") {
				t.Errorf("%s: %s", c, m)
			}
		}
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{"/srv/é à.php": "/srv/é à.php", "a\x1b[2Kb\nc": `a\x1b[2Kb\nc`, "bad\xff": `bad\xff`} {
		if got := Printable(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	write(t, p, "12345")
	if b, err := ReadFile(p, 5); err != nil || string(b) != "12345" {
		t.Error(string(b), err)
	}
	if _, err := ReadFile(p, 4); !errors.Is(err, errTooLarge) {
		t.Error(err)
	}
	if _, err := ReadSmall(dir); !errors.Is(err, errNotRegular) {
		t.Error(err)
	}
	if _, err := ReadSmall(filepath.Join(p, "x")); !IsAbsent(err) {
		t.Error(err)
	}
	if CheckDir(dir) != nil || !errors.Is(CheckDir(p), errNotDir) || !IsAbsent(CheckDir(filepath.Join(dir, "no"))) {
		t.Error("CheckDir")
	}
}

func TestFS(t *testing.T) {
	top := t.TempDir()
	write(t, filepath.Join(top, "secret"), "x")
	write(t, filepath.Join(top, "site", "sub", "a"), "abc")
	if _, err := OpenFS(filepath.Join(top, "no"), 0); err == nil {
		t.Error("missing directory")
	}
	f, err := OpenFS(filepath.Join(top, "site"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if g, err := f.Open("../secret"); err == nil || g != nil || Why("x", err).Code != Outside {
		t.Error("a file outside of the directory was opened", err)
	}
	if _, err := f.Open("/etc/passwd"); err == nil {
		t.Error("absolute path accepted")
	}
	if _, err := f.ReadDir("/etc"); err == nil {
		t.Error("absolute path accepted")
	}
	if _, err := f.Open("sub/a"); !errors.Is(err, errTooLarge) {
		t.Error(err)
	}
	if _, err := f.Open("sub"); !errors.Is(err, errNotRegular) {
		t.Error(err)
	}
	if es, err := f.ReadDir("sub"); err != nil || len(es) != 1 {
		t.Error(es, err)
	}
	if _, err := f.ReadDir("sub/a"); !errors.Is(err, errNotDir) {
		t.Error(err)
	}
	if _, err := f.ReadDir("no"); !IsAbsent(err) {
		t.Error(err)
	}
	if st, err := f.Stat("sub/../sub/a"); err != nil || st.Size() != 3 {
		t.Error(err)
	}
}

func TestWalker(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"a/b/c/f", "a/skip/f", "g"} {
		write(t, filepath.Join(dir, filepath.FromSlash(p)), "x")
	}
	walk := func(w Walker) (string, *Log) {
		w.Root, w.Log = dir, &Log{}
		var got []string
		if err := w.Do(func(e Entry) bool {
			got = append(got, e.Rel)
			return e.Name != "skip"
		}); err != nil {
			t.Fatal(err)
		}
		return strings.Join(got, " "), w.Log
	}
	if got, l := walk(Walker{MaxDepth: 9}); got != "a a/b a/b/c a/b/c/f a/skip g" || l.Len() != 0 {
		t.Error(got, l.List())
	}
	if got, l := walk(Walker{MaxDepth: 1}); got != "a a/b a/skip g" || codes(l) != Depth || !strings.HasSuffix(l.List()[0].Path, "b") {
		t.Error(got, l.List())
	}
	if _, l := walk(Walker{MaxDepth: 1, Shallow: true}); l.Len() != 0 {
		t.Error("a chosen depth is not a limit", l.List())
	}
	if got, l := walk(Walker{MaxDepth: 9, MaxFiles: 2}); got != "a a/b" || codes(l) != Count {
		t.Error(got, l.List())
	}
	l := &Log{}
	if err := (Walker{Root: filepath.Join(dir, "no"), Log: l}).Do(nil); err == nil || codes(l) != Absent {
		t.Error(err, l.List())
	}
}

func TestCutAndTail(t *testing.T) {
	if Cut([]byte("a\n")) != nil || Cut([]byte("a")) == nil || Cut(nil) == nil {
		t.Error("Cut")
	}
	p := filepath.Join(t.TempDir(), "f")
	write(t, p, strings.Repeat("x", 70<<10)+"end")
	f, st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := Tail(f, st.Size()); err != nil || len(b) != 64<<10 || !strings.HasSuffix(string(b), "end") {
		t.Error(len(b), err)
	}
	_ = f.Close()
	if _, err := Tail(f, st.Size()); err == nil {
		t.Error("closed file")
	}
}
