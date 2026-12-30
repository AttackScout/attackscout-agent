// Package vulns matches the inventory against the OSV database with the
// osv-scalibr library (Apache-2.0).
//
// This is the only package of attackscout-agent that can open a network
// connection, and only on two explicit paths: Update ("db update") and
// Online ("--online"). The default path, Offline, only reads local files.
package vulns

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal"
	"github.com/google/osv-scalibr/extractor"
	jsmeta "github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	scalibrinv "github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/semantic"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	osvdevclient "osv.dev/bindings/go/osvdev"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/ua"
)

// Default remote locations, used only by Update and Online.
const (
	DefaultArchiveHost = "https://osv-vulnerabilities.storage.googleapis.com"
	DefaultAPI         = osvdevclient.DefaultBaseURL
)

// UserAgent names the tool and its version in every request of Update,
// UpdateFeeds and Online; the command line sets it at start (ua.String).
var UserAgent = ua.String("")

// Vuln is one vulnerability affecting a component.
type Vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Score    float64  `json:"cvss_score,omitempty"`
	Vector   string   `json:"cvss_vector,omitempty"`
	Severity string   `json:"severity"` // low, medium, high, critical
	Fixed    string   `json:"fixed,omitempty"`
	// FixedPro is the fixed version when it needs an Ubuntu Pro subscription.
	FixedPro string `json:"fixed_ubuntu_pro,omitempty"`
	// VendorSeverity is the opinion of the distribution on its own package
	// ("negligible", "unimportant", "important"...), when it gives one.
	VendorSeverity string `json:"vendor_severity,omitempty"`
	URL            string `json:"url"`
	// KEV: listed by CISA as exploited in the wild.
	KEV          bool   `json:"known_exploited"`
	KEVDateAdded string `json:"kev_date_added,omitempty"`
	Ransomware   bool   `json:"known_ransomware_use,omitempty"`
	// EPSS: probability of exploitation in the next 30 days (FIRST), and
	// its percentile; absent when the EPSS file is not downloaded.
	EPSS           float64 `json:"epss,omitempty"`
	EPSSPercentile float64 `json:"epss_percentile,omitempty"`
}

// AdvisoryURL is the public page of a vulnerability on osv.dev.
func AdvisoryURL(id string) string { return fmt.Sprintf("https://osv.dev/vulnerability/%s", id) }

// CVE returns the first CVE identifier, or the OSV identifier.
func (v Vuln) CVE() string {
	if strings.HasPrefix(v.ID, "CVE-") {
		return v.ID
	}
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return v.ID
}

// Result holds the matches by component index and the ecosystems checked.
type Result struct {
	Vulns   map[int][]Vuln
	Checked map[string]bool   // ecosystem → checked
	Reasons map[string]string // ecosystem → why it was not checked
	DBDates map[string]time.Time
	Mode    string // "offline" or "online"
	// State holds the components that were not fully checked (see StateOf) and
	// Gaps says why.
	State map[int]string
	Gaps  []Gap
	// OldKernels are the packages of a kernel replaced by a newer installed one.
	OldKernels map[int]bool
}

func newResult(mode string) Result {
	return Result{Vulns: map[int][]Vuln{}, Checked: map[string]bool{}, Reasons: map[string]string{}, DBDates: map[string]time.Time{}, Mode: mode,
		State: map[int]string{}, OldKernels: map[int]bool{}}
}

// failed records that an ecosystem could not be looked up at all.
func (r *Result) failed(code, eco string, comps []inventory.Component, idx []int, err error) {
	r.Reasons[eco] = err.Error()
	g := Gap{Code: code, Ecosystem: eco, Distro: comps[idx[0]].Distro}
	if code != GapNoDatabase {
		g.Detail = err.Error()
	}
	for _, i := range idx {
		delete(r.Vulns, i)
	}
	r.gap(g, idx...)
}

// unsupported records the system packages of a distribution without data, and
// the packages of the projects without a version.
func (r *Result) unsupported(comps []inventory.Component) {
	for i, c := range comps {
		if versionless(c) {
			r.gap(Gap{Code: GapVersion, Ecosystem: c.Ecosystem, Names: []string{c.Name}}, i)
		}
		if c.Kind == inventory.KindSystemPackage && c.Ecosystem == "" {
			r.gap(Gap{Code: GapDistro, Distro: c.Distro}, i)
		}
	}
}

// versionless: the package is there, and no file says in which version.
func versionless(c inventory.Component) bool {
	return c.Ecosystem != "" && c.Package != "" && c.Version == ""
}

func (r *Result) old(kernels map[int]bool) {
	for i := range kernels {
		r.OldKernels[i] = true
	}
}

// Matcher finds vulnerabilities for components.
type Matcher interface {
	Match(ctx context.Context, comps []inventory.Component) Result
}

// Judge looks for what allows the answer "not affected" by a CVE that no
// component matches. running is the version of the kernel that runs.
type Judge interface {
	Judge(ctx context.Context, id string, comps []inventory.Component, running string) (Judgement, error)
}

// ArchivePath is where the library keeps the archive of an ecosystem.
func ArchivePath(dir, eco string) string {
	return filepath.Join(dir, "osv-scalibr", eco, "all.zip")
}

// NewHTTPClient returns the client of the two network paths.
func NewHTTPClient() *http.Client { return &http.Client{Timeout: 10 * time.Minute} }

// Offline matches against archives downloaded earlier by Update. It never
// downloads anything.
type Offline struct {
	Dir string
	// Err is why the database must not be read (see CheckDir): every ecosystem
	// is then "not checked".
	Err error
	Now time.Time // to tell the age of the database; zero means now
}

var errNoDatabase = errors.New("no local database")

// Match implements Matcher.
func (o Offline) Match(ctx context.Context, comps []inventory.Component) Result {
	r := newResult("offline")
	r.unsupported(comps)
	groups := byEcosystem(comps)
	ecos := make([]string, 0, len(groups))
	for eco := range groups {
		ecos = append(ecos, eco)
	}
	sort.Strings(ecos)
	for _, eco := range ecos {
		if o.Err != nil {
			r.failed(GapRefused, eco, comps, groups[eco], o.Err)
			continue
		}
		if _, err := os.Stat(ArchivePath(o.Dir, eco)); err != nil {
			r.failed(GapNoDatabase, eco, comps, groups[eco], errNoDatabase)
			continue
		}
		if err := o.match(ctx, eco, comps, groups[eco], &r); err != nil {
			r.failed(GapDatabase, eco, comps, groups[eco], err)
			continue
		}
		r.Checked[eco] = true
	}
	return r
}

func (o Offline) match(ctx context.Context, eco string, comps []inventory.Component, idx []int, r *Result) error {
	st, err := os.Stat(ArchivePath(o.Dir, eco))
	if err != nil {
		return err
	}
	x, clean, err := openIndex(o.Dir, eco)
	if err != nil {
		return err
	}
	defer clean()
	date, now := st.ModTime(), o.Now
	if !x.meta.Updated.IsZero() {
		date = x.meta.Updated
	}
	if now.IsZero() {
		now = time.Now()
	}
	r.DBDates[eco] = date
	if !distros[eco] {
		if err := matchLibrary(ctx, x, comps, idx, r); err != nil {
			return err
		}
		x.freshness(eco, eco, date, now, r, idx)
		return nil
	}
	r.old(olderKernels(eco, comps, idx))
	for _, p := range parts(eco, comps, idx, r) {
		distro := comps[p.idx[0]].Distro
		if x.meta.Releases[p.release].Rows == 0 {
			r.gap(Gap{Code: GapRelease, Ecosystem: eco, Distro: distro}, p.idx...)
			continue
		}
		names := p.names()
		d := distroData{meta: x.distroMeta, judged: x.judged}
		if d.main, err = x.rows(p.release, names); err != nil {
			return err
		}
		if d.pro, err = x.rows(proPrefix+p.release, names); err != nil {
			return err
		}
		p.origins(d.main, r)
		if err := p.match(d, r); err != nil {
			return err
		}
		x.freshness(eco, distro, date, now, r, p.idx)
		if last, days := x.ended(p.release); days > endedDays {
			r.gap(Gap{Code: GapEnded, Ecosystem: eco, Distro: distro, Date: last, Days: days}, p.idx...)
		}
		p.limits(r)
	}
	return nil
}

// distroMeta reads the wanted records of a distribution.
func (x index) distroMeta(ids map[string]bool) (map[string]distroMeta, error) {
	out := map[string]distroMeta{}
	err := x.records(ids, func(id string, data []byte) error {
		var m distroMeta
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		out[id] = m
		return nil
	})
	return out, err
}

// judged returns the packages named by the wanted records.
func (x index) judged(ids map[string]bool) (map[string][]string, error) {
	out := map[string][]string{}
	err := x.records(ids, func(id string, data []byte) error {
		var j judgedPackages
		if err := json.Unmarshal(data, &j); err != nil {
			return err
		}
		out[id] = j.Packages
		return nil
	})
	return out, err
}

// matchLibrary matches the packages of a language with the osv-scalibr
// library, on the records that mention them.
func matchLibrary(ctx context.Context, x index, comps []inventory.Component, idx []int, r *Result) error {
	keys := map[string]bool{}
	for _, i := range idx {
		for _, k := range libraryKeys(comps[i]) {
			keys[k] = true
		}
	}
	rows, err := x.rows(allReleases, keys)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, rs := range rows {
		for _, w := range rs {
			ids[w.id] = true
		}
	}
	records := map[string]*osvpb.Vulnerability{}
	if err := x.records(ids, func(id string, data []byte) error {
		v, err := parseProto(data)
		records[id] = v
		return err
	}); err != nil {
		return err
	}
	if len(records) < len(ids) {
		return errDamaged
	}
	for _, i := range idx {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := comps[i]
		p := c.Pkg()
		if isLocal(p) || versionless(c) {
			continue
		}
		var candidates []*osvpb.Vulnerability
		for _, k := range libraryKeys(c) {
			for _, w := range rows[k] {
				candidates = append(candidates, records[w.id])
			}
		}
		for _, v := range osvlocal.VulnerabilitiesAffectingPackage(candidates, p) {
			r.Vulns[i] = append(r.Vulns[i], Convert(v, c))
		}
		sortByID(r.Vulns[i])
	}
	return nil
}

// libraryKeys lists the names under which the library may look a package up.
func libraryKeys(c inventory.Component) []string {
	p := c.Pkg()
	names := []string{c.Package, p.Name}
	if u := p.PURL(); u != nil && u.Namespace != "" {
		names = append(names, u.Namespace+"/"+u.Name, u.Namespace+":"+u.Name)
	}
	if c.Ecosystem == inventory.EcoGo && p.Name == "go" {
		names = append(names, "stdlib")
	}
	var out []string
	for _, n := range names {
		if k := libraryKey(n); k != "" && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// isLocal tells whether an npm package is a part of the project itself.
func isLocal(p *extractor.Package) bool {
	m, ok := p.Metadata.(interface {
		PackageSource() jsmeta.NPMPackageSource
	})
	return ok && m.PackageSource() == jsmeta.Local
}

func sortByID(vs []Vuln) {
	sort.Slice(vs, func(a, b int) bool { return vs[a].ID < vs[b].ID })
}

func byEcosystem(comps []inventory.Component) map[string][]int {
	out := map[string][]int{}
	for i, c := range comps {
		if c.Ecosystem != "" && c.Package != "" {
			out[c.Ecosystem] = append(out[c.Ecosystem], i)
		}
	}
	return out
}

// runLibrary asks osv.dev through the library for the packages of the
// languages (Online).
func runLibrary(ctx context.Context, e enricher.Enricher, comps []inventory.Component, idx []int, r *Result) error {
	inv := &scalibrinv.Inventory{}
	where := map[*extractor.Package][]int{}
	for _, i := range idx {
		if versionless(comps[i]) {
			continue
		}
		p := comps[i].Pkg()
		if _, ok := where[p]; !ok {
			inv.Packages = append(inv.Packages, p)
		}
		where[p] = append(where[p], i)
	}
	if err := e.Enrich(ctx, nil, inv); err != nil {
		return err
	}
	for _, pv := range inv.PackageVulns {
		for _, i := range where[pv.Package] {
			r.Vulns[i] = append(r.Vulns[i], Convert(pv.Vulnerability, comps[i]))
		}
	}
	for _, i := range idx {
		sortByID(r.Vulns[i])
	}
	return nil
}

// Update downloads the OSV archive of each ecosystem into dir and indexes it.
// It is called by "db update" only. The archive is checked before it replaces
// the previous one. An archive is indexed while the next one is downloaded.
func Update(ctx context.Context, dir, remote string, c *http.Client, ecosystems []string) map[string]error {
	out := map[string]error{}
	now := time.Now().UTC()
	jobs := make(chan string, len(ecosystems))
	indexes := make(chan map[string]error)
	go func() {
		done := map[string]error{}
		for eco := range jobs {
			done[eco] = indexUpdate(dir, eco, now)
		}
		indexes <- done
	}()
	for _, eco := range ecosystems {
		if _, ok := out[eco]; ok {
			continue // asked twice
		}
		changed, err := fetch(ctx, dir, remote, c, eco, now)
		out[eco] = err
		if changed {
			jobs <- eco
		}
	}
	close(jobs)
	maps.Copy(out, <-indexes)
	return out
}

// fetch downloads an archive, unless it is up to date, and tells whether its
// index is to be made.
func fetch(ctx context.Context, dir, remote string, c *http.Client, eco string, now time.Time) (bool, error) {
	path := ArchivePath(dir, eco)
	u := strings.TrimSuffix(remote, "/") + "/" + url.PathEscape(eco) + "/all.zip"
	r := askRemote(ctx, c, u)
	if r.sameFile(path) {
		// nothing new: the data is as recent as today's
		_ = os.Chtimes(path, now, now)
		if x, ok := loadIndex(dir, eco); ok {
			x.meta.Updated = now
			return false, writeMeta(indexDir(dir, eco), x.meta)
		}
		return true, nil
	}
	tmp := path + ".new"
	err := downloadArchive(ctx, c, u, tmp, r)
	if err == nil {
		var z *zip.ReadCloser
		if z, err = zip.OpenReader(tmp); err == nil {
			_ = z.Close()
			err = os.Rename(tmp, path)
		}
	}
	if err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}

func indexUpdate(dir, eco string, now time.Time) error {
	x, err := makeIndex(dir, eco, now)
	if err == nil && x.meta.Unreadable > 0 {
		err = fmt.Errorf("%d records of %d cannot be read (%s): some CVEs may be missing", x.meta.Unreadable, x.meta.Records, x.meta.UnreadableID[0])
	}
	return err
}

// Convert turns an OSV record into a Vuln for component c.
func Convert(v *osvpb.Vulnerability, c inventory.Component) Vuln {
	out := Vuln{ID: v.GetId(), Aliases: v.GetAliases(), Summary: v.GetSummary(), URL: AdvisoryURL(v.GetId())}
	for _, s := range v.GetSeverity() {
		if s.GetType() == osvpb.Severity_CVSS_V3 {
			if score, ok := CVSS3(s.GetScore()); ok {
				out.Score, out.Vector = score, s.GetScore()
			}
		}
	}
	if out.Vector == "" {
		for _, a := range v.GetAffected() {
			for _, s := range a.GetSeverity() {
				if s.GetType() == osvpb.Severity_CVSS_V3 {
					if score, ok := CVSS3(s.GetScore()); ok {
						out.Score, out.Vector = score, s.GetScore()
					}
				}
			}
		}
	}
	switch {
	case out.Vector != "":
		out.Severity = ScoreSeverity(out.Score)
	case strings.HasPrefix(out.ID, "MAL-"):
		out.Severity = "critical"
	default:
		out.Severity = databaseSeverity(v)
	}
	out.Fixed = smallestFix(v, c)
	return out
}

func databaseSeverity(v *osvpb.Vulnerability) string {
	if ds := v.GetDatabaseSpecific(); ds != nil {
		if f, ok := ds.GetFields()["severity"]; ok {
			switch strings.ToLower(f.GetStringValue()) {
			case "critical":
				return "critical"
			case "high":
				return "high"
			case "low":
				return "low"
			}
		}
	}
	return "medium"
}

// smallestFix returns the smallest "fixed" version above the installed one.
func smallestFix(v *osvpb.Vulnerability, c inventory.Component) string {
	installed, err := semantic.Parse(c.Version, c.Ecosystem)
	best := ""
	var bestV semantic.Version
	for _, a := range v.GetAffected() {
		if a.GetPackage().GetName() != c.Package && !strings.EqualFold(a.GetPackage().GetName(), c.Package) {
			continue
		}
		for _, rg := range a.GetRanges() {
			for _, ev := range rg.GetEvents() {
				f := ev.GetFixed()
				if f == "" {
					continue
				}
				fv, ferr := semantic.Parse(f, c.Ecosystem)
				if ferr != nil {
					if best == "" {
						best = f
					}
					continue
				}
				if err == nil {
					if cmp, cerr := installed.CompareStr(f); cerr == nil && cmp >= 0 {
						continue // already at or above this fix
					}
				}
				if bestV == nil {
					best, bestV = f, fv
					continue
				}
				if cmp, cerr := bestV.CompareStr(f); cerr == nil && cmp > 0 {
					best, bestV = f, fv
				}
			}
		}
	}
	return best
}
