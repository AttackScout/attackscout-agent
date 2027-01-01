package vulns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/osv-scalibr/semantic"

	"github.com/attackscout/attackscout-agent/internal/inventory"
)

// Finding no match is not an answer: the distribution may not have published
// the CVE yet, or the version of the software may be unknown. "Not affected"
// is said only when a source says it, or when the installed version is out of
// the range that this source gives. Judge looks for that source.

// Source is what allows the answer "not affected".
type Source struct {
	Ecosystem string `json:"ecosystem"`
	Distro    string `json:"system,omitempty"`
	// Records are the records of the CVE, Packages the ones that they name for
	// this release, and Installed the ones that are installed, with their version.
	Records   []string `json:"records"`
	Packages  []string `json:"packages,omitempty"`
	Installed []string `json:"installed,omitempty"`
}

// Reason is why the answer cannot be "not affected".
type Reason struct {
	Code      string `json:"reason"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Distro    string `json:"system,omitempty"`
	Release   string `json:"release,omitempty"`
	// Packages are the installed ones that could not be compared.
	Packages []string `json:"packages,omitempty"`
	// Kernel is the kernel that runs, when it is known.
	Kernel string `json:"running_kernel,omitempty"`
	Detail string `json:"detail,omitempty"`
	// NoKernel: no kernel package is installed.
	NoKernel bool `json:"no_kernel_package,omitempty"`
}

// Codes of a Reason.
const (
	ReasonNoRecord      = "no_record"        // the number is not in the data
	ReasonNotPublished  = "not_published"    // the distribution lists fixed CVEs only, and not this one
	ReasonNotAsked      = "advisories_only"  // osv.dev cannot be asked which advisory names a CVE
	ReasonNotComparable = "not_comparable"   // an installed package that the record names
	ReasonOtherName     = "other_name"       // the record names a package with a close name only
	ReasonHostKernel    = GapNoKernel        // the kernel is not a package of this system
	ReasonOtherKernel   = GapKernel          // the one that runs is not an installed package
	ReasonUnknownKernel = "unknown_kernel"   // nothing says which kernel runs
	ReasonFailed        = "lookup_failed"    // the data could not be read, see Detail
	ReasonPartialList   = GapPartialList     // files that do not list every package of the language
	ReasonNoProject     = "no_project"       // a library, and no directory was read
	ReasonNoSite        = "no_site"          // a CMS, and no web root was read
	ReasonNoLanguages   = "no_language_data" // nothing says whether it is about a library
)

// Judgement is the answer of Judge for a CVE that no component matches.
type Judgement struct {
	Sources []Source
	Reasons []Reason
	// Blind are the languages without data, or with old data: nothing says whether the CVE
	// concerns them.
	Blind []string
}

// known is what the data of a distribution says of a CVE for one release.
type known struct {
	ids []string
	own bool // the distribution has a record for this CVE, not only advisories
	// rows are the intervals of this release, by package.
	rows map[string][]row
	// families are the packages that the record of the CVE names in any release.
	families []string
	// names are the same packages, as the record names them.
	names  map[string]bool
	kernel bool
}

// named is a record of a language ecosystem.
type named struct {
	eco, id  string
	aliases  []string
	packages []string
}

// lookup finds the records of a CVE.
type lookup interface {
	distro(ctx context.Context, ids []string, eco, release string) (known, error)
	// library also returns the languages without data
	library(ctx context.Context, id string) ([]named, []string, error)
}

// errNotAsked: the source cannot be asked about a CVE.
var errNotAsked = errors.New("osv.dev does not list the advisories that name a CVE")

// Judge implements the interface of the same name.
func (o Offline) Judge(ctx context.Context, id string, comps []inventory.Component, running string) (Judgement, error) {
	if o.Err != nil {
		return Judgement{}, o.Err
	}
	return judge(ctx, o, id, comps, running)
}

// Judge implements the interface of the same name. It sends the identifier of the CVE to osv.dev.
func (o Online) Judge(ctx context.Context, id string, comps []inventory.Component, running string) (Judgement, error) {
	return judge(ctx, o, id, comps, running)
}

func judge(ctx context.Context, l lookup, id string, comps []inventory.Component, running string) (Judgement, error) {
	var out Judgement
	libs, blind, err := l.library(ctx, id)
	if err != nil {
		return out, err
	}
	out.Blind = blind
	ids := []string{id}
	if !strings.HasPrefix(id, "CVE-") {
		// the distributions know the CVE, not the GHSA identifier
		for _, n := range libs {
			for _, a := range append([]string{n.id}, n.aliases...) {
				if strings.HasPrefix(a, "CVE-") && !slices.Contains(ids, a) {
					ids = append(ids, a)
				}
			}
		}
	}
	groups := map[[2]string][]int{}
	var order [][2]string
	for i, c := range comps {
		if c.Kind != inventory.KindSystemPackage || !distros[c.Ecosystem] {
			continue
		}
		k := [2]string{c.Ecosystem, c.Release}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	for _, k := range order {
		p := distroPart{eco: k[0], release: k[1], comps: comps, idx: groups[k]}
		f, err := l.distro(ctx, ids, p.eco, p.release)
		if err != nil && !errors.Is(err, errNotAsked) {
			return out, err
		}
		s, r := p.judge(f, running, errors.Is(err, errNotAsked))
		out.Reasons = append(out.Reasons, r...)
		if s != nil {
			out.Sources = append(out.Sources, *s)
		}
	}
	s, r := judgeLibraries(comps, libs)
	out.Sources = append(out.Sources, s...)
	out.Reasons = append(out.Reasons, r...)
	if len(order) == 0 && len(out.Sources) == 0 && len(out.Reasons) == 0 {
		out.Reasons = append(out.Reasons, Reason{Code: ReasonNoRecord, Ecosystem: "OSV"})
	}
	return out, nil
}

// judge tells what a distribution allows to answer.
func (p distroPart) judge(f known, running string, notAsked bool) (*Source, []Reason) {
	distro := p.comps[p.idx[0]].Distro
	base := Reason{Ecosystem: p.eco, Distro: distro, Release: p.release}
	images, runs := 0, false
	for _, i := range p.idx {
		if c := p.comps[i]; inventory.IsKernelImage(c.Name) {
			images++
			runs = runs || c.Runs(running)
		}
	}
	if len(f.ids) == 0 {
		base.Code = ReasonNoRecord
		if fixedOnly[p.eco] {
			base.Code = ReasonNotPublished
		}
		if notAsked {
			base.Code = ReasonNotAsked
		}
		if base.NoKernel = images == 0; base.NoKernel {
			base.Kernel = running
		}
		return nil, []Reason{base}
	}
	s := &Source{Ecosystem: p.eco, Distro: distro, Records: f.ids}
	for name := range f.rows {
		s.Packages = append(s.Packages, name)
	}
	sort.Strings(s.Packages)
	families := map[string]bool{}
	for _, n := range append(slices.Clone(f.families), s.Packages...) {
		families[family(n)] = true
	}
	var bad, close []string
	installed := map[string]bool{} // families of the installed packages
	for _, i := range p.idx {
		c := p.comps[i]
		if c.KernelHeaders() {
			continue // nothing in it runs: see below for the kernel
		}
		named := families[familyOf(p.eco, c.Package)]
		installed[family(c.Package)], installed[family(c.SourceName())] = true, true
		rows := rowsFor(p.eco, c, f.rows)
		name := c.Name + " " + c.Version
		switch {
		case c.Foreign && (named || families[familyOf(p.eco, c.SourceName())]),
			c.Unsure && len(rows) == 0 && named,
			len(rows) > 0 && !placed(c, p.eco, rows):
			bad = append(bad, name)
		case c.Personal && len(rows) == 0 && named && !f.names[c.Package]:
			close = append(close, name)
		case len(rows) > 0:
			s.Installed = append(s.Installed, name)
		}
	}
	bad = append(bad, withoutPackage(p.comps, families, installed)...)
	var reasons []Reason
	if len(bad) > 0 {
		r := base
		r.Code, r.Packages = ReasonNotComparable, bad
		reasons = append(reasons, r)
	}
	if len(close) > 0 {
		r := base
		r.Code, r.Packages = ReasonOtherName, close
		reasons = append(reasons, r)
	}
	if f.kernel && !runs {
		r := base
		r.Kernel = running
		switch {
		case images == 0:
			r.Code, r.NoKernel = ReasonHostKernel, true
		case running == "":
			r.Code = ReasonUnknownKernel
		default:
			r.Code = ReasonOtherKernel
		}
		reasons = append(reasons, r)
	}
	if len(reasons) > 0 {
		return nil, reasons
	}
	return s, nil
}

// placed tells whether the installed version can be compared with one of the
// intervals at least, and is in none.
func placed(c inventory.Component, eco string, rows []row) bool {
	v, err := semantic.Parse(c.TrackedVersion, eco)
	if err != nil || len(affecting(v, c, rows)) > 0 {
		return false
	}
	for _, x := range rows {
		if strings.HasPrefix(x.introduced, "=") {
			return true
		}
		if !sameStream(c, x.fixed) {
			continue
		}
		limit := x.fixed + x.last
		if limit == "" {
			// no limit and no match: the version is older than the flaw
			limit = x.introduced
		}
		if _, err := v.CompareStr(limit); err == nil {
			return true
		}
	}
	return false
}

// packagesOf are the names that the distributions give to the software whose
// version comes from a command or from the files of a site.
var packagesOf = map[string][]string{"php": {"php"}, "nodejs": {"nodejs"}, "dotnet": {"dotnet", "aspnetcore"}, "nginx": {"nginx"}, "apache": {"apache", "httpd"},
	"wordpress": {"wordpress"}, "drupal": {"drupal"}, "joomla": {"joomla"}}

// withoutPackage lists the software found on the server, concerned by the CVE
// and installed without a package: PHP in the official Docker images, nginx
// compiled on the server, WordPress downloaded from wordpress.org. The ones
// with an ecosystem are compared with its records.
func withoutPackage(comps []inventory.Component, families, installed map[string]bool) []string {
	has := func(set map[string]bool, names []string) bool {
		for f := range set {
			for _, n := range names {
				if f == n || strings.HasPrefix(f, n+"-") {
					return true
				}
			}
		}
		return false
	}
	var out []string
	for _, c := range comps {
		names := packagesOf[c.Product]
		if c.Kind != inventory.KindRuntime && c.Kind != inventory.KindWebServer && c.Kind != inventory.KindCMS || c.Ecosystem != "" || !c.Exact || len(names) == 0 {
			continue
		}
		if has(families, names) && (!has(installed, names) || c.Kind == inventory.KindCMS && !sameVersion(comps, names[0], c.Version)) {
			out = append(out, c.Name+" "+c.Version)
		}
	}
	return out
}

// sameVersion tells whether a CMS found in a site is the one of the package:
// a downloaded copy often stands next to it, with another version.
func sameVersion(comps []inventory.Component, name, version string) bool {
	return slices.ContainsFunc(comps, func(c inventory.Component) bool {
		_, v, epoch := strings.Cut(c.Version, ":")
		if !epoch {
			v = c.Version
		}
		rest, same := strings.CutPrefix(v, version)
		if same && rest != "" && (rest[0] == '.' || rest[0] >= '0' && rest[0] <= '9') {
			same = false // 6.1 is not 6.1.6
		}
		return c.Kind == inventory.KindSystemPackage && family(c.SourceName()) == name && same
	})
}

// judgeLibraries tells what the records of the languages say. The ones that
// name a package of the projects are sources, and so are the others: the
// package is not there.
func judgeLibraries(comps []inventory.Component, libs []named) (sources []Source, reasons []Reason) {
	byEco := map[string]*Source{}
	bad := map[string][]string{}
	var order []string
	add := func(list []string, s string) []string {
		if slices.Contains(list, s) {
			return list
		}
		return append(list, s)
	}
	for _, n := range libs {
		s := byEco[n.eco]
		if s == nil {
			s = &Source{Ecosystem: n.eco}
			byEco[n.eco] = s
			order = append(order, n.eco)
		}
		s.Records = append(s.Records, n.id)
		keys := map[string]bool{}
		for _, p := range n.packages {
			keys[libraryKey(p)] = true
			s.Packages = add(s.Packages, p)
		}
		for _, c := range comps {
			if c.Ecosystem != n.eco || !slices.ContainsFunc(libraryKeys(c), func(k string) bool { return keys[k] }) {
				continue
			}
			if name := strings.TrimSpace(c.Name + " " + c.Version); numbered(c) {
				s.Installed = add(s.Installed, name)
			} else {
				bad[n.eco] = add(bad[n.eco], name)
			}
		}
	}
	sort.Strings(order)
	for _, eco := range order {
		if b := bad[eco]; len(b) > 0 {
			reasons = append(reasons, Reason{Code: ReasonNotComparable, Ecosystem: eco, Packages: b})
			continue
		}
		sources = append(sources, *byEco[eco])
	}
	return sources, reasons
}

// numbered tells whether the version of a library can be compared: the
// branches of Composer ("dev-main", "2.x-dev") cannot.
func numbered(c inventory.Component) bool {
	if c.Version == "" || strings.HasPrefix(c.Version, "dev-") || strings.HasSuffix(c.Version, "-dev") && c.Ecosystem == inventory.EcoPackagist {
		return false
	}
	_, err := semantic.Parse(c.Version, c.Ecosystem)
	return err == nil
}

// kernelPackage tells whether the data of a distribution names a kernel so.
func kernelPackage(eco, name string) bool {
	switch eco {
	case "Ubuntu", "Debian", "Alpine":
		switch name {
		case "linux-pam", "linux-firmware", "linux-base", "linux-atm", "linux-ftpd", "linux-headers":
			return false
		}
		return name == "linux" || strings.HasPrefix(name, "linux-") && familyOf(eco, name) == "linux"
	}
	return name == "kernel" || strings.HasPrefix(name, "kernel-")
}

// kernelText starts the description of every CVE that kernel.org publishes.
const kernelText = "In the Linux kernel"

// add completes k with a record and its rows in the release. Debian and Ubuntu
// keep a record of each CVE that they have judged: a release that it does not
// list is not affected. An advisory, or a record of Alpine, says nothing of
// the releases that it does not list.
func (k *known) add(eco, id string, m distroMeta, j judgedPackages, main, pro []row) {
	own := ownRecord[eco] != "" && ownCVE(id) != ""
	if !own && len(main)+len(pro) == 0 || k.own && !own {
		return
	}
	if own && !k.own {
		// the record of the CVE decides, not the advisories that name it
		*k = known{own: true, rows: map[string][]row{}}
	}
	k.ids = append(k.ids, id)
	k.kernel = k.kernel || strings.HasPrefix(m.Summary, kernelText)
	for _, n := range j.Packages {
		if k.names == nil {
			k.names = map[string]bool{}
		}
		k.names[n] = true
		if f := family(n); !slices.Contains(k.families, f) {
			k.families = append(k.families, f)
		}
		// the packages of the other releases tell what the flaw is about
		k.kernel = k.kernel || len(main)+len(pro) == 0 && kernelPackage(eco, n)
	}
	followed := map[string]bool{}
	for _, x := range main {
		followed[x.pkg] = true
	}
	for _, x := range pro {
		// the entry of Ubuntu Pro only adds a fix to a package of the main archive
		if !followed[x.pkg] {
			main = append(main, x)
		}
	}
	for _, x := range main {
		k.rows[x.pkg] = append(k.rows[x.pkg], x)
		k.kernel = k.kernel || kernelPackage(eco, x.pkg)
	}
}

// distro implements lookup.
func (o Offline) distro(_ context.Context, ids []string, eco, release string) (known, error) {
	k := known{rows: map[string][]row{}}
	x, clean, err := openIndex(o.Dir, eco)
	if err != nil {
		return k, err
	}
	defer clean()
	type record struct {
		distroMeta
		judgedPackages
		Withdrawn bool `json:"w"`
	}
	found := map[string]record{}
	err = x.search(ids, func(id string, data []byte) error {
		var r record
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		if !r.Withdrawn && (slices.Contains(ids, id) || slices.ContainsFunc(r.CVEs, func(c string) bool { return slices.Contains(ids, c) })) {
			found[id] = r
		}
		return nil
	})
	if err != nil || len(found) == 0 {
		return k, err
	}
	inFound := func(id string) bool { _, ok := found[id]; return ok }
	main, err := x.rowsOf(release, inFound)
	if err != nil {
		return k, err
	}
	pro, err := x.rowsOf(proPrefix+release, inFound)
	if err != nil {
		return k, err
	}
	order := make([]string, 0, len(found))
	for id := range found {
		order = append(order, id)
	}
	sort.Strings(order)
	for _, id := range order {
		k.add(eco, id, found[id].distroMeta, found[id].judgedPackages, main[id], pro[id])
	}
	return k, nil
}

// library implements lookup: it reads the databases of every language that was
// downloaded, whatever the projects use.
func (o Offline) library(_ context.Context, id string) (out []named, blind []string, err error) {
	for _, eco := range inventory.Ecosystems {
		x, ok := loadIndex(o.Dir, eco)
		if !ok {
			if _, err := os.Stat(ArchivePath(o.Dir, eco)); err != nil {
				blind = append(blind, eco)
				continue
			}
			var clean func()
			var err error
			if x, clean, err = openIndex(o.Dir, eco); err != nil {
				blind = append(blind, eco) // its packages are already "not checked"
				continue
			}
			defer clean()
		}
		if o.age(x, eco) > staleDays {
			blind = append(blind, eco) // read anyway: an old record still says what it says
		}
		err := x.search([]string{id}, func(_ string, data []byte) error {
			r, err := parseRecord(data)
			if err == nil && (r.ID == id || slices.Contains(r.Aliases, id)) {
				out = append(out, r.named(eco))
			}
			return err
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return out, blind, nil
}

// age is the number of days since the data of an ecosystem was downloaded.
func (o Offline) age(x index, eco string) int {
	date, now := x.meta.Updated, o.Now
	if date.IsZero() {
		if st, err := os.Stat(ArchivePath(o.Dir, eco)); err == nil {
			date = st.ModTime()
		}
	}
	if now.IsZero() {
		now = time.Now()
	}
	return int(now.Sub(date).Hours() / 24)
}

// named keeps the packages of one language.
func (r osvRecord) named(eco string) named {
	n := named{eco: eco, id: r.ID, aliases: r.Aliases}
	for _, a := range r.Affected {
		if base, _, _ := strings.Cut(a.Package.Ecosystem, ":"); base == eco && !slices.Contains(n.packages, a.Package.Name) {
			n.packages = append(n.packages, a.Package.Name)
		}
	}
	return n
}

// search calls fn with the records that mention one of the identifiers.
func (x index) search(ids []string, fn func(id string, data []byte) error) error {
	quoted := make([][]byte, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, []byte(`"`+id+`"`))
	}
	return x.lines(recordsPart, func([]byte) bool { return true }, func(first, rest []byte) error {
		if slices.Contains(ids, string(first)) || slices.ContainsFunc(quoted, func(q []byte) bool { return bytes.Contains(rest, q) }) {
			return fn(string(first), rest)
		}
		return nil
	})
}

// distro implements lookup. The API gives a record by its identifier; the one
// of an advisory cannot be guessed from the CVE.
func (o Online) distro(ctx context.Context, ids []string, eco, release string) (known, error) {
	k := known{rows: map[string][]row{}}
	prefix := map[string]string{"Alpine": "ALPINE-", "Ubuntu": ownRecord["Ubuntu"], "Debian": ownRecord["Debian"]}[eco]
	wanted := map[string]bool{}
	for _, id := range ids {
		if strings.HasPrefix(id, "CVE-") && prefix != "" {
			id = prefix + id
		}
		if !strings.HasPrefix(id, "CVE-") && !strings.HasPrefix(id, "GHSA-") {
			wanted[id] = true
		}
	}
	records, err := o.client().records(ctx, wanted, true)
	if err != nil {
		return k, err
	}
	for _, r := range records {
		if r.Withdrawn != "" {
			continue
		}
		rows := distroRows(eco, r)
		k.add(eco, r.ID, r.distroMeta(), r.judgedPackages(), rows[release], rows[proPrefix+release])
	}
	if len(k.ids) == 0 && prefix == "" {
		return k, errNotAsked
	}
	return k, nil
}

// library implements lookup: the record of a CVE names the ones of the
// languages (GHSA, PYSEC, GO).
func (o Online) library(ctx context.Context, id string) ([]named, []string, error) {
	c := o.client()
	first, err := c.records(ctx, map[string]bool{id: true}, true)
	if err != nil {
		return nil, nil, err
	}
	more := map[string]bool{}
	for _, r := range first {
		for _, a := range r.Aliases {
			if a != id && !strings.HasPrefix(a, "CVE-") {
				more[a] = true
			}
		}
	}
	others, err := c.records(ctx, more, true)
	if err != nil {
		return nil, nil, err
	}
	var out []named
	for _, r := range append(first, others...) {
		if r.Withdrawn != "" {
			continue
		}
		for _, eco := range inventory.Ecosystems {
			if n := r.named(eco); len(n.packages) > 0 {
				out = append(out, n)
			}
		}
	}
	return out, nil, nil
}
