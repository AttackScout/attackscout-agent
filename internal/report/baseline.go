package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
)

// Baseline is the set of findings of a reference report (--baseline).
type Baseline map[string]bool

// findingKey identifies a finding across two scans: its identifier, its
// path, the component name and the CVE. The component version is left out,
// so that an upgrade that keeps the same CVE does not show it as new.
func findingKey(id, path, component, vuln string) string {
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
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r struct {
		Tool     string `json:"tool"`
		Findings []struct {
			ID        string               `json:"id"`
			Path      string               `json:"path"`
			Component *inventory.Component `json:"component"`
			Vuln      *struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
			} `json:"vulnerability"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	if r.Tool != "attackscout-agent" {
		return nil, fmt.Errorf("baseline %s: not a JSON report of attackscout-agent (scan --format json)", path)
	}
	b := Baseline{}
	for _, f := range r.Findings {
		comp, vuln := "", ""
		if f.Component != nil {
			comp = f.Component.Name
		}
		if f.Vuln != nil {
			vuln = f.Vuln.ID
			if !strings.HasPrefix(vuln, "CVE-") {
				for _, a := range f.Vuln.Aliases {
					if strings.HasPrefix(a, "CVE-") {
						vuln = a
						break
					}
				}
			}
		}
		b[findingKey(f.ID, f.Path, comp, vuln)] = true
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
