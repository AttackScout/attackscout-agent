package vulns

import (
	"slices"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"github.com/attackscout/attackscout-agent/internal/inventory"
)

// distros are the distributions whose packages this tool compares itself: the
// library compares the version of the binary package, ignores the releases of
// Ubuntu LTS and Rocky Linux, and mixes the module streams.
var distros = map[string]bool{"Ubuntu": true, "Debian": true, "Alpine": true, "Red Hat": true, "Rocky Linux": true, "AlmaLinux": true}

// fixedOnly are the distributions whose data lists a CVE once it is fixed:
// a CVE still without a fix is unknown to this tool.
var fixedOnly = map[string]bool{"Alpine": true, "Red Hat": true, "Rocky Linux": true, "AlmaLinux": true}

// incomplete are the distributions of which OSV misses some advisories, as
// the comparison with "dnf updateinfo" shows.
var incomplete = map[string]bool{"Rocky Linux": true}

// proPrefix marks the fixes that need an Ubuntu Pro subscription.
const proPrefix = "pro-"

// redHatRepos are the repositories of a standard Red Hat Enterprise Linux.
var redHatRepos = map[string]bool{"": true, "baseos": true, "appstream": true, "crb": true, "highavailability": true,
	"resilientstorage": true, "nfv": true, "realtime": true, "supplementary": true,
	"server": true, "client": true, "workstation": true, "computenode": true}

// releaseOf names the release of an OSV ecosystem suffix as
// inventory.OSRelease does: "24.04:LTS" is 24.04, "Pro:24.04:LTS" is pro-24.04,
// "enterprise_linux:9::baseos" is 9. It is empty for the variants that are not
// followed (FIPS, real time, NVIDIA, extended support, layered products).
func releaseOf(eco, suffix string) string {
	switch eco {
	case "Ubuntu":
		v, pro := strings.CutPrefix(suffix, "Pro:")
		v = strings.TrimSuffix(v, ":LTS")
		if strings.Contains(v, ":") || v == "" {
			return ""
		}
		if pro {
			return proPrefix + v
		}
		return v
	case "Red Hat":
		v, ok := strings.CutPrefix(suffix, "enterprise_linux:")
		if !ok {
			return ""
		}
		v, repo, _ := strings.Cut(v, "::")
		if !redHatRepos[repo] {
			return ""
		}
		major, _, _ := strings.Cut(v, ".")
		return major
	}
	return suffix
}

// distroPart is the set of components of one distribution and release.
type distroPart struct {
	eco, release string
	comps        []inventory.Component
	idx          []int // the components to look up
}

// names lists the package names to look for.
func (p distroPart) names() map[string]bool {
	out := map[string]bool{}
	for _, i := range p.idx {
		out[p.comps[i].Package] = true
		out[p.comps[i].SourceName()] = true
	}
	return out
}

// distroData is the data of the installed packages, from the index or from
// the osv.dev API.
type distroData struct {
	main, pro map[string][]row // by package
	// meta returns the description of the wanted records.
	meta func(ids map[string]bool) (map[string]distroMeta, error)
	// judged returns, for the wanted records that exist, the packages that they
	// name in any release.
	judged func(ids map[string]bool) (map[string][]string, error)
}

// ownRecord are the distributions with a record for each CVE that they have
// judged, and its prefix. When it names the package, the record decides: an
// advisory names the CVEs of every release that it covers, some of which do
// not affect this one.
var ownRecord = map[string]string{"Ubuntu": "UBUNTU-", "Debian": "DEBIAN-"}

// judged returns the CVEs named by the matching advisories that have their own
// record, with the packages it names. It is empty for a release followed by
// advisories only (Debian LTS).
func (p distroPart) judged(d distroData, meta map[string]distroMeta) (map[string][]string, error) {
	prefix, ok := ownRecord[p.eco]
	if !ok {
		return nil, nil
	}
	followed := false
	for _, rows := range d.main {
		followed = followed || slices.ContainsFunc(rows, func(x row) bool { return ownCVE(x.id) != "" })
	}
	if !followed {
		return nil, nil
	}
	ids := map[string]bool{}
	for id, m := range meta {
		if ownCVE(id) == "" {
			for _, cve := range m.CVEs {
				ids[prefix+cve] = true
			}
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	found, err := d.judged(ids)
	out := map[string][]string{}
	for id, pkgs := range found {
		out[ownCVE(id)] = pkgs
	}
	return out, err
}

// match compares the installed versions with the data and fills r.
func (p distroPart) match(d distroData, r *Result) error {
	type hit struct {
		main, pro, all []row
	}
	hits := map[int]hit{}
	ids := map[string]bool{}
	for _, i := range p.idx {
		c := p.comps[i]
		v, err := semantic.Parse(c.TrackedVersion, p.eco)
		if err != nil {
			r.gap(Gap{Code: GapVersion, Ecosystem: p.eco, Distro: c.Distro, Names: []string{c.Name}}, i)
			continue
		}
		main, pro := rowsFor(p.eco, c, d.main), rowsFor(p.eco, c, d.pro)
		// the record of a CVE says more than the advisories that mention it
		own := map[string]bool{}
		for _, x := range main {
			if cve := ownCVE(x.id); cve != "" {
				own[cve] = true
			}
		}
		h := hit{main: affecting(v, c, main), pro: affecting(v, c, pro), all: append(slices.Clone(main), pro...)}
		// a CVE that the main archive follows is judged there; the Pro entry only
		// adds its fix
		kept := h.pro[:0]
		for _, x := range h.pro {
			if cve := ownCVE(x.id); cve != "" && own[cve] && !contains(h.main, x.id) {
				continue
			}
			kept = append(kept, x)
		}
		h.pro = kept
		if modular(c.TrackedVersion) {
			r.gap(Gap{Code: GapModules, Ecosystem: p.eco, Distro: c.Distro, Names: []string{c.Name}}, i)
		}
		for _, x := range append(append([]row{}, h.main...), h.pro...) {
			ids[x.id] = true
		}
		hits[i] = h
	}
	meta, err := d.meta(ids)
	if err != nil {
		return err
	}
	for id := range ids {
		if _, ok := meta[id]; !ok {
			return errDamaged // a vulnerability that matches, and its record is gone
		}
	}
	judged, err := p.judged(d, meta)
	if err != nil {
		return err
	}
	// the binary packages of one source share their list
	done := map[string][]Vuln{}
	for i, h := range hits {
		c := p.comps[i]
		k := strings.Join([]string{c.Package, c.TrackedVersion, c.SourceName(), c.SourceVersion}, "\x00")
		if vs, ok := done[k]; ok {
			r.Vulns[i] = vs
			continue
		}
		if vs := p.vulns(p.comps[i], h.main, h.pro, h.all, meta, judged); len(vs) > 0 {
			r.Vulns[i], done[k] = vs, vs
		}
	}
	return nil
}

// rowsFor returns the rows of a component, by its own name and, when the data
// names the source packages, by the name of its source.
func rowsFor(eco string, c inventory.Component, data map[string][]row) []row {
	if eco != "Rocky Linux" {
		return data[c.Package]
	}
	var out []row
	for _, x := range data[c.Package] {
		if x.note != sourceName {
			out = append(out, x)
		}
	}
	for _, x := range data[c.SourceName()] {
		if x.note == sourceName {
			out = append(out, x)
		}
	}
	for i := range out {
		out[i].fixed = fullEpoch(c.TrackedVersion, out[i].fixed)
	}
	return out
}

// fullEpoch repairs the epochs of the Rocky Linux records, cut to their last
// digit: bind has the epoch 32, the records say 2.
func fullEpoch(installed, fixed string) string {
	have, _, _ := strings.Cut(installed, ":")
	cut, rest, ok := strings.Cut(fixed, ":")
	if ok && len(have) > 1 && len(cut) == 1 && strings.HasSuffix(have, cut) {
		return have + ":" + rest
	}
	return fixed
}

func contains(rows []row, id string) bool {
	for _, x := range rows {
		if x.id == id {
			return true
		}
	}
	return false
}

// affecting keeps the intervals that hold the installed version.
func affecting(v semantic.Version, c inventory.Component, rows []row) []row {
	var out []row
	binary := v
	for _, x := range rows {
		v := binary
		if x.note == sourceName && c.SourceVersion != "" {
			if s, err := semantic.Parse(c.SourceVersion, c.Ecosystem); err == nil {
				v = s
			}
		}
		if exact, ok := strings.CutPrefix(x.introduced, "="); ok {
			if exact == c.TrackedVersion {
				out = append(out, x)
			}
			continue
		}
		if !sameStream(c, x.fixed) {
			continue
		}
		if x.introduced != "0" && x.introduced != "" {
			if n, err := v.CompareStr(x.introduced); err != nil || n < 0 {
				continue
			}
		}
		if x.fixed != "" {
			if n, err := v.CompareStr(x.fixed); err != nil || n >= 0 {
				continue
			}
		}
		if x.last != "" {
			if n, err := v.CompareStr(x.last); err != nil || n > 0 {
				continue
			}
		}
		out = append(out, x)
	}
	return out
}

// modular tells whether an rpm version comes from a module stream
// (nodejs:18, php:8.2).
func modular(version string) bool { return strings.Contains(version, ".module") }

// sameStream compares a modular package only with the fixes of its own
// stream. The rpm database read here does not name the stream: the first two
// numbers of the version stand for it (one for Node.js). A package outside the
// modules is not compared with the modular builds, and the reverse.
func sameStream(c inventory.Component, fixed string) bool {
	if fixed == "" || modular(c.TrackedVersion) != modular(fixed) {
		return fixed == ""
	}
	if !modular(fixed) {
		return true
	}
	n := 2
	if strings.HasPrefix(c.Package, "nodejs") {
		n = 1
	}
	return branch(c.TrackedVersion, n) == branch(fixed, n)
}

// branch returns the first n numbers of the upstream version.
func branch(v string, n int) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	v, _, _ = strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	return strings.Join(parts[:min(n, len(parts))], ".")
}

// vulns turns the matching intervals of a component into one entry per CVE.
func (p distroPart) vulns(c inventory.Component, main, pro, all []row, meta map[string]distroMeta, judged map[string][]string) []Vuln {
	own := map[string]bool{}
	for _, x := range all {
		if cve := ownCVE(x.id); cve != "" {
			own[cve] = true
		}
	}
	byCVE := map[string]*Vuln{}
	add := func(x row, isPro bool) {
		m, ok := meta[x.id]
		if !ok {
			return
		}
		cves := m.CVEs
		if len(cves) == 0 {
			// an advisory without a CVE: a security notice of Debian or Ubuntu counts,
			// a bug fix or an enhancement of the rpm distributions does not
			if fixedOnly[p.eco] {
				return
			}
			cves = []string{""}
		}
		for _, cve := range cves {
			if (own[cve] || slices.Contains(judged[cve], family(c.Package))) && ownCVE(x.id) == "" {
				continue // the record of the CVE decides
			}
			key := cve
			if key == "" {
				key = x.id
			}
			fixed, fixedPro := x.fixed, ""
			if isPro && !c.Pro {
				fixed, fixedPro = "", x.fixed
			}
			old := byCVE[key]
			if old == nil {
				v := Vuln{ID: x.id, Summary: m.Summary, URL: AdvisoryURL(x.id), Vector: m.Vector, VendorSeverity: m.Priority}
				if x.note != "" && x.note != "not yet assigned" && x.note != sourceName {
					v.VendorSeverity = x.note
				}
				if cve != "" {
					v.Aliases = []string{cve}
				}
				v.Score, _ = CVSS3(m.Vector)
				v.Severity = distroSeverity(v)
				byCVE[key] = &v
				old = &v
			}
			old.Fixed = smaller(p.eco, old.Fixed, fixed)
			old.FixedPro = smaller(p.eco, old.FixedPro, fixedPro)
		}
	}
	for _, x := range main {
		add(x, false)
	}
	for _, x := range pro {
		add(x, true)
	}
	out := make([]Vuln, 0, len(byCVE))
	for _, v := range byCVE {
		if v.Fixed != "" {
			v.FixedPro = ""
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].CVE() < out[b].CVE() })
	return out
}

// distroSeverity uses the CVSS score, then the opinion of the distribution. A
// CVE that Debian or Ubuntu judges without effect on its package is low,
// whatever its score.
func distroSeverity(v Vuln) string {
	if v.VendorSeverity == "unimportant" || v.VendorSeverity == "negligible" {
		return "low"
	}
	if v.Vector != "" {
		return ScoreSeverity(v.Score)
	}
	switch v.VendorSeverity {
	case "critical":
		return "critical"
	case "high", "important":
		return "high"
	case "low":
		return "low"
	}
	return "medium"
}

// smaller returns the smallest of two fixed versions, "" meaning none.
func smaller(eco, a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	if v, err := semantic.Parse(a, eco); err == nil {
		if n, err := v.CompareStr(b); err == nil && n > 0 {
			return b
		}
	}
	return a
}

// LatestFix returns the highest of the fixed versions: the one to install to
// get every fix.
func LatestFix(eco string, versions []string) string {
	best := ""
	for _, v := range versions {
		if best == "" || v != "" && smaller(eco, best, v) == best {
			best = v
		}
	}
	return best
}

// olderKernels returns the packages of the kernels that a newer installed one
// replaces: they stay on the disk until they are removed.
func olderKernels(eco string, comps []inventory.Component, idx []int) map[int]bool {
	// the newest version, by package name for rpm, for the whole system for dpkg
	group := func(c inventory.Component) string {
		if strings.HasPrefix(c.Name, "kernel") {
			return c.Name
		}
		return "linux"
	}
	newest := map[string]string{}
	for _, i := range idx {
		if c := comps[i]; inventory.IsKernel(c.Name) {
			newest[group(c)] = LatestFix(eco, []string{newest[group(c)], c.TrackedVersion})
		}
	}
	old := map[int]bool{}
	for _, i := range idx {
		if c := comps[i]; inventory.IsKernel(c.Name) && c.TrackedVersion != newest[group(c)] {
			old[i] = true
		}
	}
	return old
}
