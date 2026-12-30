package report

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/scan"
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
	Rank      scan.Severity `json:"-"`
}

// Key identifies the finding across two reports, like Key for --baseline.
func (f SavedFinding) Key() string { return findingKey(f.ID, f.Path, f.Component, f.CVE) }

// LoadReport reads the findings of a JSON report written by
// "scan --format json".
func LoadReport(path string) ([]SavedFinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r struct {
		Tool     string `json:"tool"`
		Findings []struct {
			ID        string `json:"id"`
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
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.Tool != "attackscout-agent" {
		return nil, fmt.Errorf("%s: not a JSON report of attackscout-agent (scan --format json)", path)
	}
	out := make([]SavedFinding, 0, len(r.Findings))
	for _, f := range r.Findings {
		s := SavedFinding{ID: f.ID, Severity: f.Severity, Message: f.Message, Fix: f.Fix, Path: f.Path}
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
		out = append(out, s)
	}
	return out, nil
}

// Diff compares two reports of the same server.
type Diff struct {
	New       []SavedFinding `json:"new"`
	Fixed     []SavedFinding `json:"fixed"`
	Unchanged []SavedFinding `json:"unchanged"`
}

// Compare returns the findings that appeared, disappeared and stayed between
// the old and the new report, the most severe first.
func Compare(old, cur []SavedFinding) Diff {
	in := func(fs []SavedFinding) map[string]bool {
		m := make(map[string]bool, len(fs))
		for _, f := range fs {
			m[f.Key()] = true
		}
		return m
	}
	was, now := in(old), in(cur)
	d := Diff{New: []SavedFinding{}, Fixed: []SavedFinding{}, Unchanged: []SavedFinding{}}
	for _, f := range cur {
		if was[f.Key()] {
			d.Unchanged = append(d.Unchanged, f)
		} else {
			d.New = append(d.New, f)
		}
	}
	for _, f := range old {
		if !now[f.Key()] {
			d.Fixed = append(d.Fixed, f)
		}
	}
	for _, l := range [][]SavedFinding{d.New, d.Fixed, d.Unchanged} {
		sort.SliceStable(l, func(i, j int) bool { return l[i].Rank > l[j].Rank })
	}
	return d
}
