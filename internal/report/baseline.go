package report

import (
	"fmt"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/scan"
)

// Baseline is the set of findings of a reference report (--baseline).
type Baseline map[string]bool

// findingKey identifies a finding across two scans: its identifier, its
// path, the component name and the CVE. The component version is left out,
// so that an upgrade that keeps the same CVE does not show it as new.
func findingKey(id, path, component, vuln string) string {
	path = strings.ReplaceAll(path, `\`, "/") // a reference written on Windows serves a CI job on Linux
	return strings.Join([]string{id, path, component, vuln}, "\x00")
}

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
func LoadBaseline(path string) (Baseline, error) {
	saved, err := LoadReport(path)
	if err != nil {
		return nil, fmt.Errorf("baseline %w", err)
	}
	b := Baseline{}
	for _, f := range saved.Findings {
		b[f.Key()] = true
	}
	return b, nil
}

// Filter keeps the findings absent from the baseline and returns how many
// were hidden.
func (b Baseline) Filter(fs []scan.Finding) ([]scan.Finding, int) {
	out := fs[:0:0]
	n := 0
	for _, f := range fs {
		if b[Key(f)] {
			n++
			continue
		}
		out = append(out, f)
	}
	return out, n
}
