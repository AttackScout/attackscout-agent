package report

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/scan"
)

// Baseline is the set of findings of a reference report (--baseline).
type Baseline struct {
	file  string
	saved Saved
}

// findingKey identifies a finding across two scans: its identifier, its
// path, the component name and the CVE. The component version is left out,
// so that an upgrade that keeps the same CVE does not show it as new.
func findingKey(id, path, component, vuln string) string {
	return strings.Join([]string{id, slashed(path), component, vuln}, "\x00")
}

// slashed: a reference written on Windows serves a CI job on Linux.
func slashed(p string) string { return strings.ReplaceAll(p, `\`, "/") }

// Key returns the baseline key of a finding.
func Key(f scan.Finding) string { return keyAt(f, f.Path) }

func keyAt(f scan.Finding, path string) string {
	comp, vuln := "", ""
	if f.Component != nil {
		comp = f.Component.Name
	}
	if f.Vuln != nil {
		vuln = f.Vuln.CVE()
	}
	return findingKey(f.ID, path, comp, vuln)
}

// LoadBaseline reads a JSON report written by "scan --format json".
func LoadBaseline(path string) (*Baseline, error) {
	saved, err := LoadReport(path)
	if err != nil {
		return nil, fmt.Errorf("baseline %w", err)
	}
	return &Baseline{file: path, saved: saved}, nil
}

// Filter keeps the findings absent from the baseline and returns how many
// were hidden. root is the web root of this scan. When it is the directory of the
// reference under another name (. and /builds/site), the paths are compared from it.
func (b *Baseline) Filter(fs []scan.Finding, root string) ([]scan.Finding, int) {
	at := func(p, _ string) string { return p }
	if sameRoot(b.saved.Root, b.file, root) {
		at = fromRoot
	}
	known := map[string]bool{}
	for _, f := range b.saved.Findings {
		f.Path = at(f.Path, b.saved.Root)
		known[f.Key()] = true
	}
	out := fs[:0:0]
	n := 0
	for _, f := range fs {
		if known[keyAt(f, at(f.Path, root))] {
			n++
			continue
		}
		out = append(out, f)
	}
	return out, n
}

// reAbsolute: absolute on Linux or on Windows, whatever the system of this scan.
var reAbsolute = regexp.MustCompile(`^(/|[A-Za-z]:/)`)

// sameRoot tells whether the root of the reference (old, written in file) is the
// one of this scan. It must be sure: the .env of public/, once accepted, says nothing
// about the one that appears next to it.
func sameRoot(old, file, now string) bool {
	if old == "" || now == "" {
		return false
	}
	same := func(d string) bool {
		a, err := os.Stat(d)
		if err != nil {
			return false
		}
		b, err := os.Stat(now)
		return err == nil && os.SameFile(a, b)
	}
	if same(old) {
		return true
	}
	if !reAbsolute.MatchString(slashed(old)) {
		// the reference is kept where it was written, at the root of the repository
		return same(filepath.Join(filepath.Dir(file), filepath.FromSlash(slashed(old))))
	}
	if _, err := os.Stat(old); err == nil {
		return false // another directory of this machine
	}
	// from another machine: the name of the directory must be the same
	abs, err := filepath.Abs(now)
	return err == nil && path.Base(slashed(old)) == filepath.Base(abs)
}

// fromRoot gives a path from the root, marked: it is never the one of a file
// elsewhere. A path that is not under the root stays as it is.
func fromRoot(p, root string) string {
	if p == "" {
		return p
	}
	full, r := path.Clean(slashed(p)), path.Clean(slashed(root))
	if r == "." {
		if reAbsolute.MatchString(full) || full == ".." || strings.HasPrefix(full, "../") {
			return p
		}
		return "<root>/" + full
	}
	if rel, ok := strings.CutPrefix(full, strings.TrimSuffix(r, "/")+"/"); ok {
		return "<root>/" + rel
	}
	return p
}
