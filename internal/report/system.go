package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// GapMessage says what could not be checked.
func GapMessage(g vulns.Gap) i18n.Msg {
	name := g.Distro
	if name == "" {
		name = g.Ecosystem
	}
	key := "gap." + g.Code
	names := strings.Join(g.Names, ", ")
	if g.Packages > len(g.Names) {
		names += "..."
	}
	switch g.Code {
	case vulns.GapUnread, vulns.GapPartialList:
		lines := unreadLines(g.Missing, maxListed)
		if name == "" {
			return i18n.M(key, g.Packages, lines)
		}
		return i18n.M(key, name, g.Packages, lines)
	case vulns.GapDatabase, vulns.GapLookup, vulns.GapRefused:
		return i18n.M(key, name, g.Packages, g.Detail)
	case vulns.GapForeign, vulns.GapVersion, vulns.GapModules, vulns.GapOrigin:
		return i18n.M(key, name, g.Packages, names)
	case vulns.GapOutdated:
		return i18n.M(key, name, g.Date, g.Days)
	case vulns.GapEnded:
		return i18n.M(key, name, g.Date)
	case vulns.GapRecords:
		return i18n.M(key, name, g.Unreadable, g.Records)
	case vulns.GapNoKernel:
		if g.Kernel != "" {
			return i18n.M(key+".running", name, g.Kernel)
		}
		return i18n.M(key, name)
	case vulns.GapKernel, vulns.GapRestart:
		return i18n.M(key, name, g.Kernel)
	case vulns.GapFixedOnly, vulns.GapInventory, vulns.GapIncomplete:
		return i18n.M(key, name)
	}
	return i18n.M(key, name, g.Packages)
}

// checkNote is the note of a check, with the gaps of the CVE lookup.
func checkNote(r scan.Report, c scan.Check, lang string) string {
	var parts []string
	if !c.Note.IsZero() {
		parts = append(parts, c.Note.Render(lang))
	}
	if c.ID == "vulnerabilities" {
		for _, g := range r.Gaps {
			parts = append(parts, GapMessage(g).Render(lang))
		}
	}
	return strings.Join(parts, ". ")
}

// maxListed is the number of names or CVEs written in one line.
const maxListed = 8

func list(names []string, lang string) string {
	if len(names) <= maxListed {
		return strings.Join(names, ", ")
	}
	return i18n.M("report.sys.more", strings.Join(names[:maxListed], ", "), len(names)-maxListed).Render(lang)
}

// update is the update of one source package of the distribution: one entry
// of the report, whatever the number of CVEs it fixes.
type update struct {
	pkg, eco string
	names    []string // installed binary packages
	versions []string // the same, with their version
	target   string   // version that fixes everything
	findings []scan.Finding
}

func (u update) severity() scan.Severity { return u.findings[0].Severity }

func (u update) cves() (all, exploited []string, epss float64) {
	for _, f := range u.findings {
		all = append(all, f.Vuln.CVE())
		if f.Vuln.KEV {
			exploited = append(exploited, f.Vuln.CVE())
		}
		epss = max(epss, f.Vuln.EPSS)
	}
	return all, exploited, epss
}

func (u update) title() i18n.Msg {
	return i18n.M("report.sys.title", u.pkg, len(u.findings), u.target)
}

// entry is a line of the findings: a finding, or the update of a package.
type entry struct {
	finding *scan.Finding
	update  *update
}

// entries groups the CVEs of each system package to update, and keeps the
// order of the findings: the most severe first.
func entries(r scan.Report) []entry {
	var out []entry
	groups := map[string]*update{}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Vuln == nil || f.Vuln.Fixed == "" || f.Component == nil || f.Component.Kind != inventory.KindSystemPackage {
			out = append(out, entry{finding: f})
			continue
		}
		k := f.Component.Ecosystem + "\x00" + f.Component.SourceName()
		u := groups[k]
		if u == nil {
			u = &update{pkg: f.Component.SourceName(), eco: f.Component.Ecosystem}
			groups[k] = u
			out = append(out, entry{update: u})
		}
		u.findings = append(u.findings, *f)
	}
	for k, u := range groups {
		fixes := make([]string, 0, len(u.findings))
		for _, f := range u.findings {
			fixes = append(fixes, f.Vuln.Fixed)
		}
		u.target = vulns.LatestFix(u.eco, fixes)
		byVersion := map[string][]string{}
		for _, it := range r.Items {
			if it.Kind == inventory.KindSystemPackage && it.Ecosystem+"\x00"+it.SourceName() == k && toUpdate(it) {
				byVersion[it.Version] = append(byVersion[it.Version], it.Name)
			}
		}
		for v, names := range byVersion {
			u.names = append(u.names, names...)
			u.versions = append(u.versions, strings.Join(names, ", ")+" "+v)
		}
		sort.Strings(u.names)
		sort.Strings(u.versions)
	}
	return out
}

// toUpdate tells whether an update fixes a CVE of the package.
func toUpdate(it scan.Item) bool {
	if it.OldKernel {
		return false
	}
	for _, v := range it.Vulns {
		if v.Fixed != "" {
			return true
		}
	}
	return false
}

// systemLine sums up the packages of the system: they are hundreds.
func systemLine(r scan.Report) (i18n.Msg, bool) {
	name := ""
	total, updates, nofix, clean, unchecked := 0, 0, 0, 0, 0
	for _, it := range r.Items {
		if it.Kind != inventory.KindSystemPackage {
			continue
		}
		total++
		if name = it.Distro; name == "" {
			name = it.Ecosystem
		}
		switch {
		case it.CVE == vulns.StateNotChecked:
			unchecked++
		case toUpdate(it):
			updates++
		case len(it.Vulns) > 0:
			nofix++
		default:
			clean++
		}
	}
	return i18n.M("report.sys.line", name, total, updates, nofix, clean, unchecked), total > 0
}

// unfixedLines sums up the CVEs that no update fixes.
func unfixedLines(r scan.Report) []i18n.Msg {
	u := r.Unfixed
	if u == nil {
		return nil
	}
	var out []i18n.Msg
	if u.CVEs > 0 {
		out = append(out, i18n.M("report.sys.nofix", u.CVEs, u.Packages, u.Severity["critical"], u.Severity["high"]))
	}
	if u.Pro > 0 {
		out = append(out, i18n.M("report.sys.pro", u.Pro, u.ProPackages))
	}
	if h := u.Headers; h != nil {
		names := strings.Join(h.Packages[:min(len(h.Packages), maxListed)], ", ")
		if len(h.Packages) > maxListed {
			names += "..."
		}
		out = append(out, i18n.M("report.sys.headers", h.CVEs, names))
		if h.Fixed != "" {
			out = append(out, i18n.M("report.sys.headers.fix", names, h.Fixed))
		}
	}
	if u.OldKernels > 0 {
		out = append(out, i18n.M("report.sys.kernel", u.OldKernels))
	}
	return out
}

// writeUpdate writes an update in the text report.
func writeUpdate(b *strings.Builder, u update, lang string) {
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	kv := func(k, v string) { fmt.Fprintf(b, "      %s\n", t("report.kv", k, v)) }
	fmt.Fprintf(b, "  [%s] vulnerable-component: %s\n", t("sev."+u.severity().String()), u.title().Render(lang))
	kv(t("report.sys.installed"), list(u.versions, lang))
	all, exploited, epss := u.cves()
	if len(exploited) > 0 {
		kv(t("report.sys.exploited"), list(exploited, lang))
	}
	kv(t("report.sys.cves"), list(all, lang))
	if epss > 0 {
		kv(t("report.sys.epss"), fmt.Sprintf("%.1f%%", epss*100))
	}
	kv(t("report.fix"), t("cve.fix", list(u.names, lang), u.target))
	kv(t("report.advisory"), u.findings[0].Vuln.URL)
}
