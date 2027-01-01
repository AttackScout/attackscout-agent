package vulns

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// osvRecord is the part of an OSV record that this tool needs. Unknown fields
// are ignored: the format gains fields without notice ("source" in the
// severities of Ubuntu, for example), and a strict reader would silently lose
// the whole record.
type osvRecord struct {
	ID        string        `json:"id"`
	Modified  string        `json:"modified"`
	Published string        `json:"published"`
	Withdrawn string        `json:"withdrawn"`
	Aliases   []string      `json:"aliases"`
	Upstream  []string      `json:"upstream"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Severity  []osvSeverity `json:"severity"`
	Affected  []osvAffected `json:"affected"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced"`
			Fixed        string `json:"fixed"`
			LastAffected string `json:"last_affected"`
			Limit        string `json:"limit"`
		} `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
	Specific struct {
		Urgency laxString `json:"urgency"`
	} `json:"ecosystem_specific"`
}

// laxString reads a string and ignores any other type.
type laxString string

func (s *laxString) UnmarshalJSON(b []byte) error {
	var v string
	if json.Unmarshal(b, &v) == nil {
		*s = laxString(v)
	}
	return nil
}

// row is one affected interval of a package: introduced <= version < fixed,
// or version <= last. An introduced version starting with "=" is an exact match.
// note is the urgency given by Debian, or sourceName.
type row struct {
	pkg, id, introduced, fixed, last, note string
}

// sourceName marks the rows of Rocky Linux that name a source package.
const sourceName = "source"

// cleaner keeps the fields of the index on one line.
var cleaner = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")

// rows returns the affected intervals of one entry.
func (a osvAffected) rows(id string) []row {
	var out []row
	base := row{pkg: cleaner.Replace(a.Package.Name), id: cleaner.Replace(id), note: cleaner.Replace(string(a.Specific.Urgency))}
	ranged := false
	for _, rg := range a.Ranges {
		if rg.Type != "ECOSYSTEM" && rg.Type != "SEMVER" {
			continue
		}
		open := false
		cur := base
		for _, e := range rg.Events {
			switch {
			case e.Introduced != "":
				if open {
					out = append(out, cur)
				}
				cur, open, ranged = base, true, true
				cur.introduced = cleaner.Replace(e.Introduced)
			case !open:
			case e.Fixed != "" || e.Limit != "":
				cur.fixed, open = cleaner.Replace(e.Fixed+e.Limit), false
				out = append(out, cur)
			case e.LastAffected != "":
				cur.last, open = cleaner.Replace(e.LastAffected), false
				out = append(out, cur)
			}
		}
		if open {
			out = append(out, cur)
		}
	}
	if !ranged {
		for _, v := range a.Versions {
			r := base
			r.introduced = "=" + cleaner.Replace(v)
			out = append(out, r)
		}
	}
	return out
}

var errNoID = errors.New("record without identifier")

// parseRecord reads an OSV record. bulky lists arrays that may be dropped
// before parsing ("versions", "binaries"): they are 95% of the 10 GB of the
// Ubuntu archive, and repeat what the ranges say. When a package has no range,
// the full record is read.
func parseRecord(data []byte, bulky ...string) (osvRecord, error) {
	if len(bulky) > 0 {
		var r osvRecord
		if err := json.Unmarshal(emptyArrays(data, bulky...), &r); err == nil && r.ID != "" && allRanged(r) {
			return r, nil
		}
	}
	var r osvRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("unreadable record: %w", err)
	}
	if r.ID == "" {
		return r, errNoID
	}
	return r, nil
}

func allRanged(r osvRecord) bool {
	for _, a := range r.Affected {
		if a.Package.Name != "" && len(a.rows("x")) == 0 {
			return false
		}
	}
	return true
}

// emptyArrays returns a copy of a compact JSON document where the arrays of
// the given keys are empty. The key and its opening quote cannot appear inside
// a JSON string, where quotes are escaped. An array that holds another one
// would be cut too early: the result is then not valid JSON, and the caller
// reads the original.
func emptyArrays(data []byte, keys ...string) []byte {
	for _, k := range keys {
		start := []byte(`"` + k + `":[`)
		out := make([]byte, 0, len(data)/4)
		for {
			i := bytes.Index(data, start)
			if i < 0 {
				break
			}
			i += len(start)
			j := bytes.IndexByte(data[i:], ']')
			if j < 0 {
				break
			}
			out = append(out, data[:i]...)
			data = data[i+j:]
		}
		data = append(out, data...)
	}
	return data
}

var reCVE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// ownCVE returns the CVE of a record that describes one CVE
// (UBUNTU-CVE-2025-32463), "" for an advisory (USN, DSA, RLSA).
func ownCVE(id string) string { return reCVE.FindString(id) }

// distroMeta is what the index keeps of the record of a distribution.
type distroMeta struct {
	CVEs     []string `json:"c,omitempty"`
	Summary  string   `json:"s,omitempty"`
	Vector   string   `json:"v,omitempty"`
	Priority string   `json:"p,omitempty"` // given by the distribution
}

// judgedPackages is what the index keeps of the record of a CVE to tell which
// packages the distribution has judged, in any release.
type judgedPackages struct {
	Packages []string `json:"k,omitempty"`
}

func (r osvRecord) judgedPackages() judgedPackages {
	var out judgedPackages
	if ownCVE(r.ID) == "" {
		return out
	}
	seen := map[string]bool{}
	for _, a := range r.Affected {
		if n := a.Package.Name; !seen[n] {
			seen[n] = true
			out.Packages = append(out.Packages, n)
		}
	}
	return out
}

// family gives one name to the hundred kernels of Ubuntu, and to the versions
// of a package that lives under several names (php8.1 and php8.3,
// postgresql-14 and postgresql-16).
func family(pkg string) string {
	if strings.HasPrefix(pkg, "linux-") {
		return "linux"
	}
	return strings.TrimRight(pkg, "0123456789.-")
}

// families returns the families of the packages of a record.
func (j judgedPackages) families() []string {
	var out []string
	for _, n := range j.Packages {
		if f := family(n); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// familyOf is the family of an installed package. Debian has one source for the
// kernel, linux, or linux-6.1 for the one of a newer release: linux-minidisc
// has nothing to do with it.
func familyOf(eco, pkg string) string {
	if rest, ok := strings.CutPrefix(pkg, "linux-"); ok && eco == "Debian" && (rest == "" || rest[0] < '0' || rest[0] > '9') {
		return pkg
	}
	return family(pkg)
}

func (r osvRecord) distroMeta() distroMeta {
	m := distroMeta{Summary: r.Summary}
	if c := ownCVE(r.ID); c != "" {
		m.CVEs = []string{c}
	} else {
		seen := map[string]bool{}
		for _, a := range append(append([]string{}, r.Upstream...), r.Aliases...) {
			if c := ownCVE(a); c != "" && !seen[c] {
				seen[c] = true
				m.CVEs = append(m.CVEs, c)
			}
		}
	}
	if m.Summary == "" {
		m.Summary = shorten(r.Details, 140)
	}
	for _, s := range r.Severity {
		switch s.Type {
		case "CVSS_V3":
			if _, ok := CVSS3(s.Score); ok && m.Vector == "" {
				m.Vector = s.Score
			}
		case "Ubuntu":
			m.Priority = strings.ToLower(s.Score)
		}
	}
	// "Important: openssl security update"
	if m.Priority == "" {
		if p, _, ok := strings.Cut(r.Summary, ": "); ok {
			switch p = strings.ToLower(p); p {
			case "critical", "important", "moderate", "low":
				m.Priority = p
			}
		}
	}
	return m
}

// shorten keeps the beginning of a text, cut at a space.
func shorten(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	cut := strings.LastIndexByte(s[:n], ' ')
	if cut < n/2 {
		cut = n
	}
	return strings.ToValidUTF8(s[:cut], "") + "..."
}
