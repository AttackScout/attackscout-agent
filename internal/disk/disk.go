// Package disk reads the files of a site or of a system without trusting them,
// and keeps the list of what could not be read. A file that is not a regular
// one (named pipe, device) is never opened: reading a pipe waits for ever.
//
// Nothing found in a place that was not read is not a result: every check
// takes a Log and says what is missing.
package disk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/attackscout/attackscout-agent/internal/i18n"
)

// Codes of an Unread.
const (
	Absent      = "absent"       // a path given by the user, or named by a file, does not exist
	Denied      = "denied"       // no permission
	Failed      = "error"        // see Detail
	Damaged     = "damaged"      // cut short or malformed, see Detail
	TooLarge    = "too_large"    //
	NotRegular  = "not_regular"  // named pipe, device, socket
	NotDir      = "not_dir"      //
	Outside     = "outside"      // link to a place outside of the directory
	Depth       = "depth"        // too many levels
	Count       = "count"        // too many files
	Timeout     = "timeout"      //
	Command     = "command"      // a command that should print its version did not
	Skipped     = "skipped"      // an entry of the file, see Detail
	Hidden      = "hidden"       // names a package by an address or a path, which is not shown
	DirectOnly  = "direct_only"  // the file does not list the indirect dependencies
	NoLockfile  = "no_lockfile"  // installed packages, without the file that lists them
	Manifest    = "manifest"     // names the packages wanted, without a lockfile
	Unsupported = "unsupported"  // format that this tool does not read
	OtherSite   = "other_site"   // another web root of the server
	Account     = "other_user"   // belongs to another account
	Writable    = "all_writable" // every account can change it
)

// Unread is a place that was not read, or not completely.
type Unread struct {
	Path   string
	Code   string
	Detail string
	// Ecosystem: only the packages of this language are concerned. Empty when
	// anything may be missing.
	Ecosystem string
}

// Reason says why, without the path.
func (u Unread) Reason() i18n.Msg {
	switch u.Code {
	case Failed, Damaged, Command, Skipped:
		return i18n.M("unread."+u.Code, Printable(u.Detail))
	}
	return i18n.M("unread." + u.Code)
}

// Message is "path: reason".
func (u Unread) Message() i18n.Msg { return i18n.M("unread.line", Printable(u.Path), u.Reason()) }

// Printable escapes the control characters, see i18n.Printable.
func Printable(s string) string { return i18n.Printable(s) }

// Log collects what was not read. A nil Log ignores everything.
type Log struct {
	list []Unread
	seen map[Unread]bool
}

// Add records a place once.
func (l *Log) Add(us ...Unread) {
	if l == nil {
		return
	}
	for _, u := range us {
		if l.seen[u] {
			continue
		}
		if l.seen == nil {
			l.seen = map[Unread]bool{}
		}
		l.seen[u] = true
		l.list = append(l.list, u)
	}
}

// Err records the error met on a path. A file that does not exist is not an
// error: there is nothing to read.
func (l *Log) Err(path string, err error) {
	if err != nil && !IsAbsent(err) {
		l.Add(Why(path, err))
	}
}

// List returns the places, in the order they were met.
func (l *Log) List() []Unread {
	if l == nil {
		return nil
	}
	return l.list
}

// Len is the number of places.
func (l *Log) Len() int { return len(l.List()) }

// IsAbsent tells whether there is nothing at a path.
func IsAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

var (
	errNotRegular = errors.New("not a regular file")
	errNotDir     = errors.New("not a directory")
	errTooLarge   = errors.New("file too large")
	errLinks      = errors.New("too many links")
)

// Why turns an error into an Unread.
func Why(path string, err error) Unread {
	u := Unread{Path: path}
	switch {
	case IsAbsent(err):
		u.Code = Absent
	case errors.Is(err, fs.ErrPermission):
		u.Code = Denied
	case errors.Is(err, errNotRegular):
		u.Code = NotRegular
	case errors.Is(err, errNotDir):
		u.Code = NotDir
	case errors.Is(err, errTooLarge):
		u.Code = TooLarge
	case errors.Is(err, context.DeadlineExceeded):
		u.Code = Timeout
	case strings.Contains(err.Error(), "path escapes from parent"): // os.Root does not export it
		u.Code = Outside
	default:
		u.Code, u.Detail = Failed, err.Error()
		var pe *fs.PathError
		if errors.As(err, &pe) {
			u.Detail = pe.Err.Error()
		}
	}
	return u
}

// CheckDir tells why a directory cannot be listed; nil when it can.
func CheckDir(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errNotDir
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Readdirnames(1); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// Open opens a regular file. Links are followed.
func Open(path string) (*os.File, fs.FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	return regular(os.OpenFile(path, os.O_RDONLY|nonblock, 0))
}

// regular checks the file that was opened: it may have been replaced since the
// first look. With nonblock, opening a pipe does not wait.
func regular(f *os.File, err error) (*os.File, fs.FileInfo, error) {
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

// SmallSize is the limit of ReadSmall.
const SmallSize = 1 << 20

// ReadSmall reads a regular file of at most 1 MB.
func ReadSmall(path string) ([]byte, error) { return ReadFile(path, SmallSize) }

// ReadFile reads a regular file of at most limit bytes.
func ReadFile(path string, limit int64) ([]byte, error) {
	f, st, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st.Size() > limit {
		return nil, errTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, err
}

// FS gives the files of one directory: the links that leave it and what is not
// a regular file are refused. It implements the file system of osv-scalibr.
type FS struct {
	root  *os.Root
	limit int64
}

// OpenFS opens a directory. Files larger than limit are refused (0: no limit).
func OpenFS(dir string, limit int64) (*FS, error) {
	if err := CheckDir(dir); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &FS{root: r, limit: limit}, nil
}

// Close releases the directory.
func (f *FS) Close() error { return f.root.Close() }

func (f *FS) name(op, name string) (string, error) {
	name = path.Clean(filepath.ToSlash(name))
	if path.IsAbs(name) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return filepath.FromSlash(name), nil
}

// Stat implements fs.StatFS.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	n, err := f.name("stat", name)
	if err != nil {
		return nil, err
	}
	return f.root.Stat(n)
}

// Open implements fs.FS.
func (f *FS) Open(name string) (fs.File, error) {
	g, _, err := f.OpenFile(name)
	if err != nil {
		return nil, err // not a nil *os.File in the interface
	}
	return g, nil
}

// OpenFile opens a regular file.
func (f *FS) OpenFile(name string) (*os.File, fs.FileInfo, error) {
	st, err := f.Stat(name)
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: errNotRegular}
	}
	if f.limit > 0 && st.Size() > f.limit {
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: errTooLarge}
	}
	n, err := f.name("open", name)
	if err != nil {
		return nil, nil, err
	}
	return regular(f.root.OpenFile(n, os.O_RDONLY|nonblock, 0))
}

// ReadDir implements fs.ReadDirFS.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	n, err := f.name("open", name)
	if err != nil {
		return nil, err
	}
	d, err := f.root.Open(n)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	st, err := d.Stat()
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errNotDir}
	}
	return d.ReadDir(-1)
}

// Entry is a file or a directory met by a Walker.
type Entry struct {
	Path  string // under the root as it was given
	Rel   string // from the root, with slashes
	Name  string
	Depth int  // 0 directly in the root
	Dir   bool // a directory, or a link to one
	Link  bool
	real  string
}

// Info describes the file, or the target of the link.
func (e Entry) Info() (fs.FileInfo, error) { return os.Stat(e.real) }

// Walker goes through a directory.
type Walker struct {
	Root string
	// MaxDepth is the number of levels entered. Shallow: it is a choice of the
	// check, not a limit to report.
	MaxDepth int
	Shallow  bool
	// MaxFiles stops the walk (0: no limit).
	MaxFiles int
	// Within are the other directories read by the same scan: a link to one of
	// them hides nothing.
	Within []string
	// Report tells which links to a directory elsewhere are worth reporting (nil: all).
	Report func(e Entry) bool
	Log    *Log
}

// Real resolves the links of a path. The junctions of Windows, which need no
// right and are the usual links of a site there, are resolved too: Go leaves them as they
// are, and a walk that starts on one finds nothing.
func Real(p string) (string, error) {
	for range 40 {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", err
		}
		st, err := os.Lstat(real)
		if err != nil || st.IsDir() || st.Mode().IsRegular() {
			return real, err
		}
		if st, err = os.Stat(real); err != nil || !st.IsDir() {
			return real, nil
		}
		target, err := os.Readlink(real)
		if err != nil {
			return "", err // a directory that cannot be entered: never "nothing there"
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(real), target)
		}
		p = target
	}
	return "", errLinks
}

// Do calls fn for each entry. fn tells whether to enter a directory; links to
// directories are never entered. The error is the one of the root itself.
func (w Walker) Do(fn func(e Entry) bool) error {
	// a root that is a link (/var/www/site -> releases/42) must be entered
	real, err := Real(w.Root)
	if err == nil {
		err = CheckDir(real)
	}
	if err != nil {
		w.Log.Add(Why(w.Root, err))
		return err
	}
	within := []string{real}
	for _, d := range w.Within {
		if r, err := Real(d); err == nil {
			within = append(within, r)
		}
	}
	count := 0
	return filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(real, p)
		e := Entry{Path: filepath.Join(w.Root, rel), Rel: filepath.ToSlash(rel), real: p}
		if err != nil {
			w.Log.Err(e.Path, err)
			return nil
		}
		if p == real {
			return nil
		}
		if count++; w.MaxFiles > 0 && count > w.MaxFiles {
			w.Log.Add(Unread{Path: w.Root, Code: Count})
			return fs.SkipAll
		}
		e.Name, e.Dir, e.Depth = d.Name(), d.IsDir(), strings.Count(e.Rel, "/")
		if !e.Dir && !d.Type().IsRegular() {
			// a link, a Windows junction or a special file
			st, err := os.Stat(p)
			if err != nil {
				w.Log.Err(e.Path, err)
			}
			e.Link, e.Dir = true, err == nil && st.IsDir()
			if fn(e) && e.Dir && (w.Report == nil || w.Report(e)) && !inside(p, within) {
				w.Log.Add(Unread{Path: e.Path, Code: Outside})
			}
			return nil
		}
		enter := fn(e)
		if !e.Dir || enter && e.Depth < w.MaxDepth {
			return nil
		}
		if enter && !w.Shallow {
			w.Log.Add(Unread{Path: e.Path, Code: Depth})
		}
		return fs.SkipDir
	})
}

// Inside tells whether a link leads to a place under root.
func Inside(link, root string) bool {
	real, err := Real(root)
	return err == nil && inside(link, []string{real})
}

// inside tells whether a link leads to a place that is read anyway.
func inside(link string, dirs []string) bool {
	target, err := Real(link)
	if err != nil {
		return false
	}
	for _, d := range dirs {
		if rel, err := filepath.Rel(d, target); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// errCut is the error of a file that ends in the middle of a line.
var errCut = errors.New("the file ends in the middle of a line")

// Cut tells whether a file written by a program, one line after the other, ends
// before its last line does.
func Cut(data []byte) error {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return errCut
	}
	return nil
}

// Tail returns the last bytes of a file.
func Tail(f *os.File, size int64) ([]byte, error) {
	const most = 64 << 10
	from := max(size-most, 0)
	data := make([]byte, size-from)
	n, err := f.ReadAt(data, from)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("tail: %w", err)
	}
	return data[:n], nil
}
