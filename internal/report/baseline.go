package report

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/i18n"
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
func Key(f scan.Finding) string {
	comp, vuln := "", ""
	if f.Component != nil {
		comp = f.Component.Name
	}
	if f.Vuln != nil {
		vuln = f.Vuln.CVE()
	}
	return findingKey(f.ID, f.Path, comp, vuln)
}

// LoadBaseline reads a JSON report written by "scan --format json".
func LoadBaseline(path string) (*Baseline, error) {
	saved, err := LoadReport(path)
	if err != nil {
		return nil, fmt.Errorf("baseline %w", err)
	}
	return &Baseline{file: path, saved: saved}, nil
}

// Filter keeps the findings absent from the baseline and returns the ones that
// are hidden: the report names them all. root is the web root of this scan. When it is not sure that the
// reference speaks of the same directory, nothing is hidden, and the message says why.
func (b *Baseline) Filter(fs []scan.Finding, root string) (kept, hidden []scan.Finding, unused i18n.Msg) {
	if m := b.unused(root); !m.IsZero() {
		return fs, nil, m
	}
	known := map[string]bool{}
	for _, f := range b.saved.Findings {
		known[f.Key()] = true
	}
	for _, f := range fs {
		if known[Key(f)] {
			hidden = append(hidden, f)
			continue
		}
		kept = append(kept, f)
	}
	return kept, hidden, i18n.Msg{}
}

// unused says why the reference cannot be used for a scan of root. A .env that is
// hidden by mistake is worse than one that is shown again: the name of a directory
// proves nothing. Two cases only: the same full path, to the letter, on the server where
// the reference was written; or the same relative path (.), from the directory where the
// reference stands.
func (b *Baseline) unused(root string) i18n.Msg {
	old := b.saved.Root
	if old == "" || root == "" {
		return i18n.M("report.baseline.noroot")
	}
	if old == root && filepath.IsAbs(root) {
		return i18n.Msg{}
	}
	relative := func(p string) bool { return filepath.IsLocal(filepath.FromSlash(slashed(p))) }
	if !relative(old) || !relative(root) || path.Clean(slashed(old)) != path.Clean(slashed(root)) {
		return i18n.M("report.baseline.root", i18n.Printable(old), i18n.Printable(root))
	}
	here, err := os.Stat(".")
	if err == nil {
		if there, terr := os.Stat(filepath.Dir(b.file)); terr == nil && os.SameFile(here, there) {
			return i18n.Msg{}
		}
	}
	return i18n.M("report.baseline.elsewhere", i18n.Printable(b.file))
}

// hiddenLines names each finding that the reference hides: its severity and its
// file. The exposed files come first, before the CVEs.
func hiddenLines(r scan.Report, lang string) []string {
	var files, others []string
	for _, f := range r.BaselineHidden {
		where := f.Path
		if f.Component != nil {
			if where == "" {
				where = f.Component.Source
			}
			where = strings.TrimSpace(f.Component.Name + " " + where)
		}
		if f.Vuln != nil {
			where = f.Vuln.CVE() + " " + where
		}
		line := fmt.Sprintf("[%s] %s: %s", i18n.M("sev."+f.Severity.String()).Render(lang), f.ID, i18n.Printable(where))
		if f.Component == nil {
			files = append(files, line)
		} else {
			others = append(others, line)
		}
	}
	return append(files, others...)
}
