package report

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// SavedFinding is a finding read back from a JSON report.
type SavedFinding struct {
	ID        string        `json:"id"`
	Severity  string        `json:"severity"`
	Message   string        `json:"message"`
	Fix       string        `json:"fix,omitempty"`
	Path      string        `json:"path,omitempty"`
	Component string        `json:"component,omitempty"`
	Version   string        `json:"component_version,omitempty"`
	CVE       string        `json:"cve,omitempty"`
	Fixed     string        `json:"fixed,omitempty"`
	KEV       bool          `json:"kev,omitempty"`
	Check     string        `json:"check,omitempty"`
	Rank      scan.Severity `json:"-"`
}

// Key identifies the finding across two reports, like Key for --baseline.
func (f SavedFinding) Key() string { return findingKey(f.ID, f.Path, f.Component, f.CVE) }

// Saved is what a JSON report holds: its findings, and what it could not say.
type Saved struct {
	Findings []SavedFinding
	// partial are the checks that were not done or not completely.
	partial map[string]bool
	// incomplete: the CVEs were not looked up, or something could not be read.
	incomplete bool
	// unchecked are the components whose CVEs were not looked up.
	unchecked map[string]bool
}

// Incomplete tells whether "no finding" would say too much.
func (s Saved) Incomplete() bool { return s.incomplete }

// hides tells whether the absence of a finding of another report means nothing.
func (s Saved) hides(f SavedFinding) bool {
	return s.partial[f.Check] || f.CVE != "" && s.unchecked[f.Component]
}

// LoadReport reads the findings of a JSON report written by
// "scan --format json".
func LoadReport(path string) (Saved, error) {
	var none Saved
	data, err := os.ReadFile(path)
	if err != nil {
		return none, err
	}
	var r struct {
		Tool   string `json:"tool"`
		Checks []struct {
			ID      string      `json:"id"`
			Status  scan.Status `json:"status"`
			Missing int         `json:"not_read"`
		} `json:"checks"`
		Components []struct {
			Name string `json:"name"`
			CVE  string `json:"cve_status"`
		} `json:"components"`
		Findings []struct {
			ID        string `json:"id"`
			Check     string `json:"check"`
			Severity  string `json:"severity"`
			Message   string `json:"message"`
			Fix       string `json:"fix"`
			Path      string `json:"path"`
			Component *struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
			Vuln *struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
				Fixed   string   `json:"fixed"`
				KEV     bool     `json:"known_exploited"`
			} `json:"vulnerability"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return none, fmt.Errorf("%s: %w", path, err)
	}
	if r.Tool != "attackscout-agent" {
		return none, fmt.Errorf("%s: not a JSON report of attackscout-agent (scan --format json)", path)
	}
	out := Saved{Findings: make([]SavedFinding, 0, len(r.Findings)), partial: map[string]bool{}, unchecked: map[string]bool{}}
	for _, c := range r.Checks {
		// "not done" is the usual state of a check with nothing to look at (no
		// certificate): it hides something only when it was done in the other report
		if c.Missing > 0 || c.Status == scan.Partial || c.Status == scan.NotChecked {
			out.partial[c.ID] = true
		}
		if c.Missing > 0 || c.Status == scan.Partial || c.ID == "vulnerabilities" && c.Status == scan.NotChecked {
			out.incomplete = true
		}
	}
	for _, c := range r.Components {
		if c.CVE == vulns.StateNotChecked {
			out.unchecked[c.Name] = true
		}
	}
	for _, f := range r.Findings {
		s := SavedFinding{ID: f.ID, Severity: f.Severity, Message: f.Message, Fix: f.Fix, Path: f.Path, Check: f.Check}
		s.Rank, err = scan.ParseSeverity(f.Severity)
		if err != nil || s.Rank < 0 {
			s.Rank = scan.Info
		}
		if f.Component != nil {
			s.Component, s.Version = f.Component.Name, f.Component.Version
		}
		if f.Vuln != nil {
			s.CVE, s.Fixed, s.KEV = f.Vuln.ID, f.Vuln.Fixed, f.Vuln.KEV
			if !strings.HasPrefix(s.CVE, "CVE-") {
				for _, a := range f.Vuln.Aliases {
					if strings.HasPrefix(a, "CVE-") {
						s.CVE = a
						break
					}
				}
			}
		}
		out.Findings = append(out.Findings, s)
	}
	return out, nil
}

// Diff compares two reports of the same server.
type Diff struct {
	New   []SavedFinding `json:"new"`
	Fixed []SavedFinding `json:"fixed"`
	// Unverified: absent from the new report, whose check was not done or not
	// completely. Nothing says that they are fixed.
	Unverified []SavedFinding `json:"unverified"`
	Unchanged  []SavedFinding `json:"unchanged"`
}

// Compare returns the findings that appeared, disappeared and stayed between
// the old and the new report, the most severe first.
func Compare(old, cur Saved) Diff {
	in := func(fs []SavedFinding) map[string]bool {
		m := make(map[string]bool, len(fs))
		for _, f := range fs {
			m[f.Key()] = true
		}
		return m
	}
	was, now := in(old.Findings), in(cur.Findings)
	d := Diff{New: []SavedFinding{}, Fixed: []SavedFinding{}, Unverified: []SavedFinding{}, Unchanged: []SavedFinding{}}
	for _, f := range cur.Findings {
		if was[f.Key()] {
			d.Unchanged = append(d.Unchanged, f)
		} else {
			d.New = append(d.New, f)
		}
	}
	for _, f := range old.Findings {
		switch {
		case now[f.Key()]:
		case cur.hides(f):
			d.Unverified = append(d.Unverified, f)
		default:
			d.Fixed = append(d.Fixed, f)
		}
	}
	for _, l := range [][]SavedFinding{d.New, d.Fixed, d.Unverified, d.Unchanged} {
		sort.SliceStable(l, func(i, j int) bool { return l[i].Rank > l[j].Rank })
	}
	return d
}
