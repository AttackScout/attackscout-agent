package vulns

import (
	"slices"
	"time"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/inventory"
)

// Gap is something the lookup could not check. The report always says it: a
// package without data is never a package without CVE.
type Gap struct {
	Code      string `json:"reason"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Distro    string `json:"system,omitempty"`
	// Packages is the number of components concerned, Names the first ones.
	Packages int      `json:"packages"`
	Names    []string `json:"names,omitempty"`
	// Date and Days are the date of the data and its age.
	Date       string `json:"data_date,omitempty"`
	Days       int    `json:"data_age_days,omitempty"`
	Records    int    `json:"records,omitempty"`
	Unreadable int    `json:"unreadable_records,omitempty"`
	Detail     string `json:"detail,omitempty"`
	// Kernel is the version of the kernel that runs, when it is known.
	Kernel string `json:"running_kernel,omitempty"`
	// Missing are the places behind GapUnread and GapPartialList.
	Missing []disk.Unread `json:"-"`
}

// MissingGaps says which files or directories were not read, or do not list
// every package: one gap for the ones that may hold anything, and one for each
// language.
func MissingGaps(us []disk.Unread) []Gap {
	var out []Gap
	for _, u := range us {
		code := GapUnread
		if u.Ecosystem != "" {
			code = GapPartialList
		}
		i := slices.IndexFunc(out, func(g Gap) bool { return g.Code == code && g.Ecosystem == u.Ecosystem })
		if i < 0 {
			i = len(out)
			out = append(out, Gap{Code: code, Ecosystem: u.Ecosystem})
		}
		g := &out[i]
		g.Packages++
		g.Missing = append(g.Missing, u)
		if len(g.Names) < maxNames {
			g.Names = append(g.Names, u.Path)
		}
	}
	return out
}

// Reasons of a Gap.
const (
	GapNoDatabase = "no_database"        // never downloaded
	GapDatabase   = "database_error"     // the archive cannot be read
	GapLookup     = "lookup_failed"      // osv.dev did not answer (--online)
	GapDistro     = "unsupported_system" // distribution not covered
	GapInventory  = "packages_unread"    // the installed packages could not be listed
	GapRelease    = "unknown_release"    // no data for this release
	GapForeign    = "third_party"        // package not built by the distribution
	GapOrigin     = "unknown_origin"     // package maybe not built by Debian
	GapVersion    = "version_unreadable" // version that cannot be compared
	GapOutdated   = "outdated"           // old download
	GapEnded      = "release_ended"      // the data of this release stopped
	GapRecords    = "unreadable_records" // part of the archive cannot be read
	GapModules    = "module_stream"      // stream of a modular rpm not known
	GapFixedOnly  = "fixed_only"         // the distribution lists fixed CVEs only
	GapIncomplete = "incomplete_data"    // advisories of the distribution are missing in OSV
	GapNoKernel   = "no_kernel_package"  // the kernel is not a package of this system
	GapKernel     = "other_kernel"       // the kernel that runs is not an installed package
	GapRestart    = "kernel_restart"     // the kernel that runs is older than the newest one installed

	GapRefused     = "database_refused" // another account can write in the database
	GapUnread      = "unread_files"     // files or directories of the site that could not be read
	GapPartialList = "incomplete_list"  // files that do not list every package of a language
)

// States of a component.
const (
	StateChecked    = "checked"
	StatePartial    = "partial" // looked up, with incomplete data
	StateNotChecked = "not_checked"
)

// State tells what the code means for the components concerned.
func (g Gap) State() string {
	switch g.Code {
	case GapNoKernel, GapKernel:
		return StateChecked // it concerns none of the packages
	case GapFixedOnly, GapOutdated, GapEnded, GapRecords, GapModules, GapOrigin, GapIncomplete, GapRestart, GapUnread, GapPartialList:
		return StatePartial
	}
	return StateNotChecked
}

// maxNames is the number of package names kept in a Gap.
const maxNames = 10

// gap records what could not be checked for the components idx. Two gaps of
// the same kind are merged.
func (r *Result) gap(g Gap, idx ...int) {
	for _, i := range idx {
		if r.State[i] != StateNotChecked && g.State() != StateChecked {
			r.State[i] = g.State()
		}
	}
	for k := range r.Gaps {
		old := &r.Gaps[k]
		if old.Code == g.Code && old.Ecosystem == g.Ecosystem {
			old.Packages += len(idx)
			for _, n := range g.Names {
				if len(old.Names) < maxNames && !slices.Contains(old.Names, n) {
					old.Names = append(old.Names, n)
				}
			}
			return
		}
	}
	g.Packages = len(idx)
	if len(g.Names) > maxNames {
		g.Names = g.Names[:maxNames]
	}
	r.Gaps = append(r.Gaps, g)
}

// Blocks tells whether the gap leaves "affected" without an answer, whatever
// the CVE. The others concern some packages or some CVEs: Judge looks at them.
func (g Gap) Blocks() bool {
	switch g.Code {
	case GapForeign, GapOrigin, GapVersion, GapModules, GapFixedOnly, GapIncomplete, GapNoKernel, GapKernel, GapRestart, GapPartialList:
		return false
	}
	return true
}

// StateOf returns the state of component i.
func (r Result) StateOf(i int, eco string) string {
	if s, ok := r.State[i]; ok {
		return s
	}
	if r.Checked[eco] {
		return StateChecked
	}
	return StateNotChecked
}

const (
	// staleDays: a database older than this misses recent CVEs.
	staleDays = 7
	// endedDays: a release without a new CVE for this long, while the others
	// have some, is no longer followed.
	endedDays = 60
)

// freshness records the gaps due to the age and the quality of an index.
func (x index) freshness(eco, distro string, date, now time.Time, r *Result, idx []int) {
	if days := int(now.Sub(date).Hours() / 24); days > staleDays {
		r.gap(Gap{Code: GapOutdated, Ecosystem: eco, Distro: distro, Date: date.UTC().Format("2006-01-02"), Days: days}, idx...)
	} else if newest, err := time.Parse("2006-01-02", x.meta.Newest); err == nil {
		// a fresh download of an archive that is no longer updated
		if days := int(now.Sub(newest).Hours() / 24); days > endedDays {
			r.gap(Gap{Code: GapOutdated, Ecosystem: eco, Distro: distro, Date: x.meta.Newest, Days: days}, idx...)
		}
	}
	if x.meta.Unreadable > 0 {
		r.gap(Gap{Code: GapRecords, Ecosystem: eco, Distro: distro, Records: x.meta.Records, Unreadable: x.meta.Unreadable}, idx...)
	}
}

// covered splits the components of a distribution by release, and records
// the ones that cannot be looked up: third-party packages, releases without
// data. has tells whether the data mentions a package in a release.
func parts(eco string, comps []inventory.Component, idx []int, r *Result) []distroPart {
	byRelease := map[string]*distroPart{}
	var order []string
	for _, i := range idx {
		c := comps[i]
		if c.Foreign {
			r.gap(Gap{Code: GapForeign, Ecosystem: eco, Distro: c.Distro, Names: []string{c.Name}}, i)
			continue
		}
		p := byRelease[c.Release]
		if p == nil {
			p = &distroPart{eco: eco, release: c.Release, comps: comps}
			byRelease[c.Release] = p
			order = append(order, c.Release)
		}
		p.idx = append(p.idx, i)
	}
	slices.Sort(order)
	out := make([]distroPart, 0, len(order))
	for _, rel := range order {
		out = append(out, *byRelease[rel])
	}
	return out
}

// origins records the packages that the maintainer does not tie to Debian and
// that the data does not mention: most are Debian packages without any CVE, but
// they may also come from another repository.
func (p distroPart) origins(main map[string][]row, r *Result) {
	for _, i := range p.idx {
		if c := p.comps[i]; c.Unsure && len(main[c.Package]) == 0 {
			r.gap(Gap{Code: GapOrigin, Ecosystem: p.eco, Distro: c.Distro, Names: []string{c.Name}}, i)
		}
	}
}

// limits records what the data of a distribution never says.
func (p distroPart) limits(r *Result) {
	g := Gap{Ecosystem: p.eco, Distro: p.comps[p.idx[0]].Distro}
	if fixedOnly[p.eco] {
		g.Code = GapFixedOnly
		r.gap(g, p.idx...)
	}
	if incomplete[p.eco] {
		g.Code = GapIncomplete
		r.gap(g, p.idx...)
	}
}
