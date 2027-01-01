package scan

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/attackscout/attackscout-agent/internal/eol"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// soonDays: an end of life closer than this is reported as a warning.
const soonDays = 90

// CheckEOL looks up the end of life of runtimes, CMS and frameworks. It
// returns the findings, how many components were looked up, and how many
// versions the table does not have.
func CheckEOL(comps []inventory.Component, t *eol.Table, now time.Time) (out []Finding, n, unknown int) {
	for i := range comps {
		c := comps[i]
		if c.Product == "" || c.Version == "" {
			continue
		}
		n++
		st := t.Lookup(c.Product, c.Version, now)
		cp := &comps[i]
		base := Finding{Path: c.Source, Component: cp, Certainty: c.Certainty()}
		f := base
		switch {
		case !st.Known:
			unknown++
			f.ID, f.Severity, f.Title = c.Product+"-version", Info, i18n.M("eol.unknown", c.Name, c.Version)
			out = append(out, f)
			continue
		case st.EOL && st.EOLDate != nil:
			f.ID, f.Severity = c.Product+"-eol", High
			f.Title = i18n.M("eol.ended.date", c.Name, c.Version, st.Cycle, st.EOLDate.Format("2006-01-02"))
			f.Fix = i18n.M("eol.fix", c.Name, st.Link)
			out = append(out, f)
			continue
		case st.EOL:
			f.ID, f.Severity = c.Product+"-eol", High
			f.Title = i18n.M("eol.ended", c.Name, c.Version, st.Cycle)
			f.Fix = i18n.M("eol.fix", c.Name, st.Link)
			out = append(out, f)
			continue
		}
		added := false
		if st.EOLDate != nil && st.DaysLeft < soonDays {
			f.ID, f.Severity = c.Product+"-eol-soon", Medium
			f.Title = i18n.M("eol.soon", c.Name, c.Version, st.EOLDate.Format("2006-01-02"), st.DaysLeft)
			f.Fix = i18n.M("eol.soon.fix", c.Name, st.Link)
			out = append(out, f)
			added = true
		}
		if st.Behind && c.Exact {
			g := base
			g.ID, g.Severity = c.Product+"-patch-behind", Low
			g.Title = i18n.M("eol.behind", c.Name, c.Version, st.Latest, st.Cycle, t.Updated)
			g.Fix = i18n.M("eol.behind.fix", c.Name, st.Cycle)
			out = append(out, g)
			added = true
		}
		if !added {
			f.ID, f.Severity, f.Title = c.Product+"-version", Info, i18n.M("eol.supported", c.Name, c.Version, st.Cycle)
			out = append(out, f)
		}
	}
	return out, n, unknown
}

// systems are the distributions of the end-of-life table, by their ID in
// etc/os-release.
var systems = map[string]string{"debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine", "rhel": "rhel", "almalinux": "almalinux", "rocky": "rocky"}

// CheckSystemEOL looks up the end of the security fixes of the distribution
// under sysroot. A release still followed gives no finding. It returns the
// same counts as CheckEOL.
func CheckSystemEOL(sysroot string, t *eol.Table, now time.Time) (out []Finding, n, unknown int) {
	rel := inventory.ReadOSRelease(sysroot)
	product := systems[rel.ID]
	if _, release := rel.Ecosystem(); product == "" || rel.Version == "" || release == "edge" {
		return nil, 0, 0 // the versions in preparation have no date
	}
	st := t.Lookup(product, rel.Version, now)
	f := Finding{Path: filepath.Join(sysroot, "etc", "os-release"), Certainty: "high"}
	switch {
	case !st.Known:
		f.ID, f.Severity, f.Title = "system-version", Info, i18n.M("eol.system.unknown", rel.Name)
		return []Finding{f}, 1, 1
	case st.EOL && product == "ubuntu" && st.Extended != nil && now.Before(*st.Extended) && inventory.UbuntuPro(sysroot):
		return nil, 1, 0 // the fixes of the subscription go on
	case st.EOL:
		f.ID, f.Severity, f.Title = "system-eol", High, i18n.M("eol.system.ended", rel.Name)
		if st.EOLDate != nil {
			f.Title = i18n.M("eol.system.ended.date", rel.Name, st.EOLDate.Format("2006-01-02"))
		}
		f.Fix = i18n.M("eol.system.fix", st.Label, st.Link)
		if st.Extended != nil && now.Before(*st.Extended) {
			f.Fix = i18n.M("eol.system.fix.extended", st.Label, st.Extended.Format("2006-01-02"), st.Link)
		}
	case st.EOLDate != nil && st.DaysLeft < soonDays:
		f.ID, f.Severity = "system-eol-soon", Medium
		f.Title = i18n.M("eol.system.soon", rel.Name, st.EOLDate.Format("2006-01-02"), st.DaysLeft)
		f.Fix = i18n.M("eol.system.soon.fix", st.Label, st.Link)
	default:
		return nil, 1, 0
	}
	return []Finding{f}, 1, 0
}

func toSeverity(s string) Severity {
	switch s {
	case "critical":
		return Critical
	case "high":
		return High
	case "low":
		return Low
	}
	return Medium
}

// CVEResult is the outcome of the CVE lookup.
type CVEResult struct {
	Findings  []Finding
	Items     []Item
	Status    Status
	Note      i18n.Msg
	Unchecked []string // ecosystems
	Mode      string
	Gaps      []vulns.Gap
}

// CheckVulns looks up CVEs for every component with an OSV ecosystem.
func CheckVulns(ctx context.Context, comps []inventory.Component, m vulns.Matcher) CVEResult {
	out := CVEResult{Items: make([]Item, len(comps)), Mode: "none"}
	for i, c := range comps {
		out.Items[i] = Item{Component: c, CVE: vulns.StateNotChecked}
	}
	if len(comps) == 0 {
		out.Status, out.Note = NotApplicable, i18n.M("note.cve.no-components")
		return out
	}
	var r vulns.Result
	if m != nil {
		r = m.Match(ctx, comps)
		out.Mode = r.Mode
	}
	out.Gaps = r.Gaps
	missing := map[string]bool{}
	noEco, known, incomplete := 0, 0, false
	for i, c := range comps {
		st := r.StateOf(i, c.Ecosystem)
		if c.Ecosystem == "" {
			st = vulns.StateNotChecked
			if c.Kind != inventory.KindSystemPackage {
				noEco++
			}
		} else if st == vulns.StateNotChecked && !r.Checked[c.Ecosystem] {
			missing[c.Ecosystem] = true
		}
		out.Items[i].CVE = st
		out.Items[i].Headers = c.KernelHeaders()
		if st != vulns.StateNotChecked {
			out.Items[i].Vulns = r.Vulns[i]
			if !out.Items[i].Headers {
				known += len(r.Vulns[i])
			}
		}
	}
	for _, g := range r.Gaps {
		incomplete = incomplete || g.State() != vulns.StateChecked
	}
	out.Findings = findings(out.Items, r.OldKernels)
	for i := range r.OldKernels {
		out.Items[i].OldKernel = true
	}
	for e := range missing {
		out.Unchecked = append(out.Unchecked, e)
	}
	sort.Strings(out.Unchecked)
	partial := i18n.M("note.cve.partial", strings.Join(out.Unchecked, ", "))
	switch {
	case known > 0 && len(out.Unchecked) > 0:
		out.Status, out.Note = Fail, partial
	case known > 0:
		out.Status = Fail
	case m == nil:
		out.Status, out.Note = NotChecked, i18n.M("note.cve.run-db-update")
	case len(out.Unchecked) > 0:
		out.Status, out.Note = NotChecked, partial
	case noEco == len(comps):
		out.Status, out.Note = NotChecked, i18n.M("note.cve.no-ecosystem", noEco)
	case incomplete:
		out.Status = NotChecked
	default:
		out.Status = Pass
	}
	if out.Note.IsZero() && noEco > 0 {
		out.Note = i18n.M("note.cve.no-ecosystem", noEco)
	}
	if out.Note.IsZero() && out.Mode == "offline" && len(r.DBDates) > 0 {
		out.Note = i18n.M("note.cve.offline", oldest(r.DBDates))
	}
	if out.Note.IsZero() && out.Mode == "online" {
		out.Note = i18n.M("note.cve.online")
	}
	return out
}

// findings makes one finding per CVE and component. For the packages of a
// distribution it is one per CVE and source package (libssl3 and openssl are
// updated together), and only when there is an update to install: the CVEs that
// the distribution has not fixed are summed up by Unfixed.
func findings(items []Item, oldKernels map[int]bool) []Finding {
	var fs []Finding
	seen := map[string]bool{}
	for i := range items {
		c := &items[i].Component
		system := c.Kind == inventory.KindSystemPackage
		if system && (oldKernels[i] || items[i].Headers) {
			continue
		}
		for _, v := range items[i].Vulns {
			if system {
				k := c.Ecosystem + "\x00" + c.SourceName() + "\x00" + v.CVE()
				if v.Fixed == "" || seen[k] {
					continue
				}
				seen[k] = true
			}
			fs = append(fs, cveFinding(c, v))
		}
	}
	return fs
}

func cveFinding(c *inventory.Component, v vulns.Vuln) Finding {
	f := Finding{ID: "vulnerable-component", Severity: toSeverity(v.Severity), Path: c.Source,
		Component: c, Vuln: &v, Certainty: c.Certainty()}
	score := "?"
	if v.Vector != "" {
		score = strconv.FormatFloat(v.Score, 'f', 1, 64)
	}
	f.Title = i18n.M("cve.title", c.Name, c.Version, v.CVE(), score, v.Summary)
	f.Fix = Fix(*c, v)
	return f
}

// Unfixed sums up the CVEs of the system packages that no update fixes.
type Unfixed struct {
	CVEs     int `json:"cves"`
	Packages int `json:"packages"` // source packages
	// Pro and ProPackages: the ones fixed for Ubuntu Pro subscribers only.
	Pro         int `json:"ubuntu_pro_cves,omitempty"`
	ProPackages int `json:"ubuntu_pro_packages,omitempty"`
	// Severity counts the CVEs without any fix by severity.
	Severity map[string]int `json:"by_severity"`
	// OldKernels are the packages of the kernels replaced by a newer one.
	OldKernels int `json:"old_kernel_packages,omitempty"`
	// Headers are the CVEs of the kernel that concern no other installed package
	// than its headers.
	Headers *Headers `json:"kernel_headers,omitempty"`
}

// Headers sums up the CVEs of the kernel attached to its headers.
type Headers struct {
	CVEs     int      `json:"cves"`
	Packages []string `json:"packages"`
	// Fixed is the version that fixes some of them; empty when there is none.
	Fixed string `json:"fixed,omitempty"`
}

// countHeaders returns nil when the packages of the headers have no CVE of
// their own: the ones of an installed kernel are counted with it.
func countHeaders(items []Item) *Headers {
	elsewhere := map[string]bool{}
	for _, it := range items {
		if it.Kind == inventory.KindSystemPackage && !it.Headers && !it.OldKernel && kernelSource(it.Component) {
			for _, v := range it.Vulns {
				elsewhere[v.CVE()] = true
			}
		}
	}
	h := &Headers{}
	seen := map[string]bool{}
	var fixes []string
	eco := ""
	for _, it := range items {
		if !it.Headers || it.OldKernel {
			continue
		}
		own := false
		for _, v := range it.Vulns {
			if elsewhere[v.CVE()] {
				continue
			}
			own, eco, fixes = true, it.Ecosystem, append(fixes, v.Fixed)
			if !seen[v.CVE()] {
				seen[v.CVE()] = true
				h.CVEs++
			}
		}
		if own {
			h.Packages = append(h.Packages, it.Name)
		}
	}
	if h.CVEs == 0 {
		return nil
	}
	h.Fixed = vulns.LatestFix(eco, fixes)
	return h
}

// kernelSource tells whether a package is built from the kernel.
func kernelSource(c inventory.Component) bool {
	s := c.SourceName()
	return s == "linux" || s == "kernel" || strings.HasPrefix(s, "linux-") || strings.HasPrefix(s, "kernel-") || inventory.IsKernelImage(c.Name)
}

// CountUnfixed sums up the items.
func CountUnfixed(items []Item) *Unfixed {
	u := &Unfixed{Severity: map[string]int{}}
	seen, pkgs := map[string]bool{}, map[string]bool{}
	system := false
	for _, it := range items {
		if it.Kind != inventory.KindSystemPackage {
			continue
		}
		system = system || it.Ecosystem != ""
		if it.OldKernel {
			u.OldKernels++
			continue
		}
		if it.Headers {
			continue
		}
		for _, v := range it.Vulns {
			kind := "none"
			if v.FixedPro != "" {
				kind = "pro"
			}
			k := it.SourceName() + "\x00" + v.CVE()
			if v.Fixed != "" || seen[k] {
				continue
			}
			seen[k] = true
			if kind == "pro" {
				u.Pro++
			} else {
				u.CVEs++
				u.Severity[v.Severity]++
			}
			if p := kind + "\x00" + it.SourceName(); !pkgs[p] {
				pkgs[p] = true
				if kind == "pro" {
					u.ProPackages++
				} else {
					u.Packages++
				}
			}
		}
	}
	if !system {
		return nil
	}
	u.Headers = countHeaders(items)
	return u
}

// kernelGap says when the packages do not tell which kernel runs: it is the
// one of the host in a container, and a server keeps the old one until it
// restarts.
func kernelGap(items []Item, running string) (vulns.Gap, bool) {
	var g vulns.Gap
	system, runs, old := false, false, false
	var images []string
	for _, it := range items {
		if it.Kind != inventory.KindSystemPackage || it.Ecosystem == "" {
			continue
		}
		if !system {
			system, g = true, vulns.Gap{Ecosystem: it.Ecosystem, Distro: it.Distro, Kernel: running}
		}
		if inventory.IsKernelImage(it.Name) {
			images = append(images, it.Name+" "+it.Version)
			if it.Runs(running) {
				runs, old = true, it.OldKernel
			}
		}
	}
	switch {
	case !system:
		return g, false
	case len(images) == 0:
		g.Code = vulns.GapNoKernel
	case running == "" || runs && !old:
		return g, false
	case runs:
		g.Code = vulns.GapRestart
	default:
		g.Code = vulns.GapKernel
	}
	return g, true
}

// noFix is the advice for a CVE without a fixed version: nobody replaces a
// kernel.
func noFix(c inventory.Component) i18n.Msg {
	source := c.SourceName()
	if c.Kind == inventory.KindSystemPackage && (inventory.IsKernel(c.Name) || inventory.IsKernelImage(c.Name) || source == "linux" || source == "kernel") {
		return i18n.M("cve.nofix.kernel", c.Name)
	}
	return i18n.M("cve.nofix", c.Name)
}

// Fix is the advice of a vulnerable component.
func Fix(c inventory.Component, v vulns.Vuln) i18n.Msg {
	switch {
	case v.Fixed != "":
		return i18n.M("cve.fix", c.Name, v.Fixed)
	case v.FixedPro != "":
		return i18n.M("cve.fix.pro", c.Name, v.FixedPro)
	}
	return noFix(c)
}

// ExploitedUnfixed adds a finding for each CVE exploited in the wild that
// has no update to install: too serious for a line in a summary.
func ExploitedUnfixed(items []Item, kev vulns.KEV) []Finding {
	var fs []Finding
	seen := map[string]bool{}
	for i := range items {
		it := &items[i]
		if it.Kind != inventory.KindSystemPackage || it.OldKernel || it.Headers {
			continue
		}
		for _, v := range it.Vulns {
			k := it.SourceName() + "\x00" + v.CVE()
			if _, ok := kev.Lookup(v); ok && v.Fixed == "" && !seen[k] {
				seen[k] = true
				fs = append(fs, cveFinding(&it.Component, v))
			}
		}
	}
	return fs
}

func oldest(m map[string]time.Time) string {
	var t time.Time
	for _, d := range m {
		if t.IsZero() || d.Before(t) {
			t = d
		}
	}
	if t.IsZero() {
		return "?"
	}
	return t.UTC().Format("2006-01-02")
}

// ApplyKEV marks the vulnerabilities listed by CISA as exploited in the
// wild: the finding becomes critical, whatever its CVSS score.
func ApplyKEV(fs []Finding, items []Item, kev vulns.KEV) int {
	if kev == nil {
		return 0
	}
	mark := func(v *vulns.Vuln) bool {
		e, ok := kev.Lookup(*v)
		if ok {
			v.KEV, v.KEVDateAdded, v.Ransomware = true, e.DateAdded, strings.EqualFold(e.Ransomware, "Known")
		}
		return ok
	}
	n := 0
	for i := range fs {
		if fs[i].Vuln == nil || !mark(fs[i].Vuln) {
			continue
		}
		n++
		fs[i].Severity = Critical
		fs[i].Title = i18n.M("cve.kev", fs[i].Title, fs[i].Vuln.KEVDateAdded)
	}
	for i := range items {
		for j := range items[i].Vulns {
			mark(&items[i].Vulns[j])
		}
	}
	return n
}

// wantedCVEs lists the CVE identifiers of the vulnerabilities found.
func wantedCVEs(items []Item) map[string]bool {
	out := map[string]bool{}
	for _, it := range items {
		for _, v := range it.Vulns {
			out[v.CVE()] = true
		}
	}
	return out
}

// ApplyEPSS copies the EPSS score of each vulnerability.
func ApplyEPSS(fs []Finding, items []Item, e vulns.EPSS) {
	set := func(v *vulns.Vuln) {
		if s, ok := e.Scores[v.CVE()]; ok {
			v.EPSS, v.EPSSPercentile = s.Score, s.Percentile
		}
	}
	for i := range fs {
		if fs[i].Vuln != nil {
			set(fs[i].Vuln)
		}
	}
	for i := range items {
		for j := range items[i].Vulns {
			set(&items[i].Vulns[j])
		}
	}
}

// FilterEPSS drops the CVE findings whose EPSS score is below min, except
// those exploited in the wild (CISA KEV) and those without a score. It
// returns how many were dropped.
func FilterEPSS(fs []Finding, min float64) ([]Finding, int) {
	out := fs[:0:0]
	n := 0
	for _, f := range fs {
		if f.Vuln != nil && !f.Vuln.KEV && f.Vuln.EPSS > 0 && f.Vuln.EPSS < min {
			n++
			continue
		}
		out = append(out, f)
	}
	return out, n
}
