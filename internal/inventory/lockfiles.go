package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dotnet/csproj"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dotnet/packagesconfig"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dotnet/packageslockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/pomxml"
	jsmeta "github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/php/composerlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/ruby/gemfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrlog "github.com/google/osv-scalibr/log"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// The extractors used, with the ecosystem of their packages: all of them work
// offline.
var extractorFactories = []struct {
	eco string
	new func(*cpb.PluginConfig) (filesystem.Extractor, error)
}{
	{EcoNPM, packagelockjson.New}, {EcoNPM, yarnlock.New}, {EcoNPM, pnpmlock.New},
	{EcoPackagist, composerlock.New},
	{EcoPyPI, requirements.New}, {EcoPyPI, poetrylock.New},
	{EcoRubyGems, gemfilelock.New},
	{EcoGo, gomod.New},
	{EcoMaven, pomxml.New},
	{EcoNuGet, packageslockjson.New}, {EcoNuGet, csproj.New}, {EcoNuGet, packagesconfig.New},
}

// unsupported are the files that list packages in a format that is not read:
// they are reported, else the packages would look absent.
var unsupported = map[string]string{
	"bun.lock": EcoNPM, "bun.lockb": EcoNPM, "deno.lock": EcoNPM,
	"uv.lock": EcoPyPI, "pdm.lock": EcoPyPI, "Pipfile.lock": EcoPyPI, "pylock.toml": EcoPyPI,
	"gradle.lockfile": EcoMaven, "build.gradle": EcoMaven, "build.gradle.kts": EcoMaven,
	"paket.lock": EcoNuGet,
}

// manifests are the files that name the packages that a project asks for, and
// not the ones that are installed: without a lockfile, they are reported.
var manifests = map[string]struct {
	eco  string
	asks func(data []byte) bool // whether it names a package at all
}{
	"package.json":   {EcoNPM, npmAsks},
	"composer.json":  {EcoPackagist, composerAsks},
	"Gemfile":        {EcoRubyGems, regexp.MustCompile(`(?m)^\s*gem[\s(]`).Match},
	"Pipfile":        {EcoPyPI, regexp.MustCompile(`(?m)^\[packages\]\s*[\w"]`).Match},
	"pyproject.toml": {EcoPyPI, pyprojectAsks},
	"setup.py":       {EcoPyPI, regexp.MustCompile(`install_requires\s*=\s*(\[\s*[^\]\s]|[^\[\s])`).Match},
	"setup.cfg":      {EcoPyPI, regexp.MustCompile(`(?m)^install_requires\s*=\s*\S`).Match},
}

// reWordPress: the core, the plugins and the themes come with their packages.
// The manifests that they still hold are for their developers.
var reWordPress = regexp.MustCompile(`(^|/)wp-(admin|content|includes)/`)

// npmAsks leaves out the development packages: a server does not install them,
// and node_modules is reported when somebody did.
func npmAsks(data []byte) bool {
	var m struct{ Dependencies, OptionalDependencies map[string]any }
	return json.Unmarshal(data, &m) != nil || len(m.Dependencies)+len(m.OptionalDependencies) > 0
}

var (
	rePyDepends = regexp.MustCompile(`(?m)^\s*dependencies\s*=\s*\[\s*[^\]\s]`)
	rePoetry    = regexp.MustCompile(`(?m)^\[tool\.poetry\.dependencies\][^\[]*`)
	reTOMLKey   = regexp.MustCompile(`(?m)^\s*"?([\w.-]+)"?\s*=`)
)

// pyprojectAsks reads the list of the standard and the section of Poetry, where
// Python itself is a line.
func pyprojectAsks(data []byte) bool {
	return rePyDepends.Match(data) || slices.ContainsFunc(reTOMLKey.FindAllSubmatch(rePoetry.Find(data), -1),
		func(m [][]byte) bool { return string(m[1]) != "python" })
}

// composerAsks leaves out PHP itself and its extensions, which have no vendor.
func composerAsks(data []byte) bool {
	var m struct{ Require map[string]any }
	if json.Unmarshal(data, &m) != nil {
		return true
	}
	for name := range m.Require {
		if strings.Contains(name, "/") {
			return true
		}
	}
	return false
}

// reArchive recognizes the Java archives, which hold their own copy of the
// libraries, and not the ones that start Maven and Gradle.
var reArchive = regexp.MustCompile(`(?i)\.(jar|war|ear)$`)
var reWrapper = regexp.MustCompile(`^(gradle|maven)-wrapper\.jar$`)

// writtenByLine are the lockfiles that stay valid when their end is missing.
var writtenByLine = map[string]bool{"yarn.lock": true, "pnpm-lock.yaml": true, "Gemfile.lock": true, "gems.locked": true, "go.sum": true}

// skipDirs: installed copies are not lockfiles; vendor and node_modules are
// read through their lockfiles.
var skipDirs = regexp.MustCompile(`(^|[/\\])(node_modules|vendor|site-packages|dist-packages|\.git|\.terraform)$`)

func init() { scalibrlog.SetLogger(listener{}) }

// heard receives the warnings of osv-scalibr during one extraction: the
// library skips the entries that it does not understand, and only logs them.
var heard atomic.Pointer[warnings]

type warnings struct {
	mu   sync.Mutex
	list []string
}

func (w *warnings) add(s string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.list = append(w.list, s)
}

func (w *warnings) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.list)
}

// listener keeps the warnings and the errors of osv-scalibr, and prints
// nothing: the report is the only output.
type listener struct{}

func (listener) Errorf(f string, a ...any) { heard.Load().add(fmt.Sprintf(f, a...)) }
func (listener) Error(a ...any)            { heard.Load().add(fmt.Sprint(a...)) }
func (listener) Warnf(f string, a ...any)  { heard.Load().add(fmt.Sprintf(f, a...)) }
func (listener) Warn(a ...any)             { heard.Load().add(fmt.Sprint(a...)) }
func (listener) Infof(string, ...any)      {}
func (listener) Info(...any)               {}
func (listener) Debugf(string, ...any)     {}
func (listener) Debug(...any)              {}

const (
	// maxLockDepth limits how deep lockfiles are searched under a directory.
	maxLockDepth = 64
	// maxEntries limits the number of files met.
	maxEntries = 2_000_000
	// maxLockfile is the size of the largest lockfile read.
	maxLockfile = 64 << 20
)

// Time limits, for one file and for a whole directory: whoever writes in a site
// must not be able to stop its analysis. Replaced by the tests.
var (
	fileTime = time.Minute
	treeTime = 5 * time.Minute
)

// lockReader reads the lockfiles of one directory.
type lockReader struct {
	dir   string
	fs    *disk.FS
	log   *disk.Log
	until time.Time
	out   []Component
	// listed are the directories with a lockfile that was read, by ecosystem;
	// installed the directories with installed packages, and asked the manifests.
	// told are the directories with a lockfile that is not read, reported once.
	listed    map[string][]string
	told      map[string][]string
	installed []installed
	asked     []installed
	// members are the parts of the project that a package-lock.json covers,
	// by directory of the lockfile.
	members map[string]map[string]bool
	sites   map[string]bool // where a CMS was looked for
}

type installed struct{ eco, parent, path, code string }

// covers tells whether a lockfile read in the directory d lists what is
// installed in i: Composer writes "vendor" next to its lockfile, and
// package-lock.json names the workspaces that it covers.
func (r *lockReader) covers(d string, i installed) bool {
	if d == i.parent {
		return true
	}
	rel := i.parent
	if d != "." {
		var under bool
		if rel, under = strings.CutPrefix(i.parent, d+"/"); !under {
			return false
		}
	}
	switch i.eco {
	case EcoPackagist:
		return false
	case EcoNPM:
		return r.members[d][rel] || len(r.members[d]) == 0 && r.workspaces(d)
	}
	return true
}

// workspaces tells whether the project in the directory d has several parts
// with a single lockfile. The ones of Yarn and pnpm do not always name them.
func (r *lockReader) workspaces(d string) bool {
	for _, name := range []string{"pnpm-workspace.yaml", "lerna.json", "rush.json"} {
		if _, err := r.fs.Stat(path.Join(d, name)); err == nil {
			return true
		}
	}
	data, _, err := r.data(path.Join(d, "package.json"))
	var m struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	return err == nil && json.Unmarshal(data, &m) == nil && len(m.Workspaces) > 0
}

// Lockfiles reads npm, Yarn (v1 and Berry), pnpm, Composer, pip
// requirements, Poetry, Bundler, Go modules, Maven and NuGet files under dir with the osv-scalibr extractors.
// Only the file walk is done here; parsing is left to the library. The CMS
// installed in a directory below dir are found on the way. What could
// not be read goes to log. within are the other directories of the same scan.
func Lockfiles(dir string, log *disk.Log, within ...string) []Component {
	type source struct {
		eco string
		filesystem.Extractor
	}
	exts := make([]source, 0, len(extractorFactories))
	for _, f := range extractorFactories {
		e, err := f.new(&cpb.PluginConfig{})
		if err != nil {
			log.Err(dir, err)
			continue
		}
		exts = append(exts, source{f.eco, e})
	}
	r := lockReader{dir: dir, log: log, until: time.Now().Add(treeTime), listed: map[string][]string{}, told: map[string][]string{}, members: map[string]map[string]bool{}, sites: map[string]bool{}}
	walk := disk.Walker{Root: dir, MaxDepth: maxLockDepth, MaxFiles: maxEntries, Within: within, Log: log}
	late := false
	var err error
	if r.fs, err = disk.OpenFS(dir, maxLockfile); err != nil {
		log.Add(disk.Why(dir, err))
		return nil
	}
	defer func() { _ = r.fs.Close() }()
	_ = walk.Do(func(e disk.Entry) bool {
		if late || time.Now().After(r.until) {
			if !late {
				log.Add(disk.Unread{Path: dir, Code: disk.Timeout})
			}
			late = true
			return false
		}
		if e.Dir {
			r.packagesDir(e)
			if up := filepath.Dir(e.Path); cmsDirs[e.Name] && e.Depth > 0 && !r.sites[up] {
				// a blog in a directory of the site; Bedrock puts WordPress in web/wp
				r.sites[up] = true
				r.out = append(r.out, located(CMS(up, log), up)...)
			}
			return !skipDirs.MatchString(e.Name)
		}
		if eco := unsupported[e.Name]; eco != "" {
			log.Add(disk.Unread{Path: e.Path, Code: disk.Unsupported, Ecosystem: eco})
			r.told[eco] = append(r.told[eco], path.Dir(e.Rel))
			return false
		}
		if m, ok := manifests[e.Name]; ok {
			if reWordPress.MatchString(e.Rel) {
				return false
			}
			if data, _, err := r.data(e.Rel); err != nil || m.asks(data) {
				r.asked = append(r.asked, installed{m.eco, path.Dir(e.Rel), e.Path, disk.Manifest})
			}
			return false
		}
		r.packagesFile(e)
		if e.Name == "go.sum" {
			if _, err := r.fs.Stat(path.Join(path.Dir(e.Rel), "go.mod")); err != nil {
				r.goSum(e)
			}
			return false
		}
		for _, x := range exts {
			// the size does not matter here: the limit is checked when the file is opened
			if x.FileRequired(simplefileapi.New(e.Rel, sizeless{e.Name})) {
				r.read(x.eco, x.Extractor, e)
			}
		}
		return false
	})
	for _, i := range r.installed {
		if !slices.ContainsFunc(r.listed[i.eco], func(d string) bool { return r.covers(d, i) }) {
			log.Add(disk.Unread{Path: i.path, Code: i.code, Ecosystem: i.eco})
		}
	}
	for _, i := range r.asked {
		// a lockfile above is enough: the examples and the tests of a project
		// have manifests that nobody installs
		if !slices.ContainsFunc(slices.Concat(r.listed[i.eco], r.told[i.eco]), func(d string) bool {
			return d == "." || d == i.parent || strings.HasPrefix(i.parent, d+"/")
		}) {
			log.Add(disk.Unread{Path: i.path, Code: i.code, Ecosystem: i.eco})
		}
	}
	return onePerEnvironment(r.out)
}

// onePerEnvironment: pip installs one version of a package. The exact one of a
// requirements.txt stands for the names without a version of the other files
// of its directory.
func onePerEnvironment(cs []Component) []Component {
	key := func(c Component) string {
		return filepath.Dir(c.Source) + "\x00" + rePySeparators.ReplaceAllString(strings.ToLower(c.Package), "-")
	}
	pinned := map[string]bool{}
	for _, c := range cs {
		if c.Ecosystem == EcoPyPI && c.Exact {
			pinned[key(c)] = true
		}
	}
	return slices.DeleteFunc(cs, func(c Component) bool { return c.Ecosystem == EcoPyPI && c.Version == "" && pinned[key(c)] })
}

var rePySeparators = regexp.MustCompile(`[-_.]+`)

// sizeless stands for a file that was not opened yet.
type sizeless struct{ name string }

func (s sizeless) Name() string     { return s.name }
func (sizeless) Size() int64        { return 0 }
func (sizeless) Mode() fs.FileMode  { return 0 }
func (sizeless) ModTime() time.Time { return time.Time{} }
func (sizeless) IsDir() bool        { return false }
func (sizeless) Sys() any           { return nil }

// packagesDir remembers a directory of installed packages, which is read
// through the lockfile next to it.
func (r *lockReader) packagesDir(e disk.Entry) {
	holds := func(yes func(name string) bool) bool {
		names, _ := os.ReadDir(e.Path)
		return slices.ContainsFunc(names, func(n fs.DirEntry) bool { return yes(n.Name()) })
	}
	add := func(eco string) {
		r.installed = append(r.installed, installed{eco, path.Dir(e.Rel), e.Path, disk.NoLockfile})
	}
	switch strings.ToLower(e.Name) {
	case "node_modules":
		if holds(func(n string) bool { return !strings.HasPrefix(n, ".") }) {
			add(EcoNPM)
		}
	case "vendor":
		if _, err := os.Stat(filepath.Join(e.Path, "composer", "installed.json")); err == nil {
			add(EcoPackagist)
		}
		if _, err := os.Stat(filepath.Join(e.Path, "bundle", "ruby")); err == nil {
			add(EcoRubyGems)
		}
	case "site-packages", "dist-packages":
		if holds(func(n string) bool { return rePyInstalled.MatchString(n) && !rePyTools.MatchString(n) }) {
			add(EcoPyPI)
		}
	case "bin":
		if holds(func(n string) bool { return strings.EqualFold(filepath.Ext(n), ".dll") }) {
			add(EcoNuGet) // the libraries of an ASP.NET site
		}
	}
}

// The packages that a virtual environment always holds are not the ones of the
// project.
var (
	rePyInstalled = regexp.MustCompile(`\.(dist-info|egg-info|egg)$`)
	rePyTools     = regexp.MustCompile(`(?i)^(pip|setuptools|wheel)-`)
)

// packagesFile remembers a program that holds its libraries: they are not read.
func (r *lockReader) packagesFile(e disk.Entry) {
	switch {
	case reArchive.MatchString(e.Name) && !reWrapper.MatchString(e.Name):
		// one line for a directory of a hundred archives
		r.log.Add(disk.Unread{Path: filepath.Join(filepath.Dir(e.Path), "*"+strings.ToLower(filepath.Ext(e.Name))), Code: disk.Unsupported, Ecosystem: EcoMaven})
	case strings.HasSuffix(e.Name, ".deps.json"):
		r.installed = append(r.installed, installed{EcoNuGet, path.Dir(e.Rel), e.Path, disk.Unsupported})
	}
}

func (r *lockReader) read(eco string, x filesystem.Extractor, e disk.Entry) {
	data, info, err := r.data(e.Rel)
	if err != nil {
		r.log.Add(disk.Why(e.Path, err))
		return
	}
	if writtenByLine[e.Name] {
		if err := disk.Cut(data); err != nil {
			r.log.Add(disk.Unread{Path: e.Path, Code: disk.Damaged, Detail: err.Error()})
		}
	}
	pkgs, said, err := extract(x, &filesystem.ScanInput{FS: r.fs, Path: e.Rel, Root: r.dir, Info: info, Reader: bytes.NewReader(data)}, min(fileTime, time.Until(r.until)))
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		r.log.Add(disk.Unread{Path: e.Path, Code: disk.Timeout})
	case err != nil:
		r.log.Add(disk.Unread{Path: e.Path, Code: disk.Damaged, Detail: withoutQuotes(firstLine(err.Error()))})
	default:
		r.listed[eco] = append(r.listed[eco], path.Dir(e.Rel))
		if len(said) > 0 {
			detail := withoutQuotes(firstLine(said[0]))
			if n := len(said) - 1; n > 0 {
				detail += fmt.Sprintf(" +%d", n)
			}
			r.log.Add(disk.Unread{Path: e.Path, Code: disk.Skipped, Detail: detail, Ecosystem: eco})
		}
	}
	if e.Name == "package-lock.json" || e.Name == "npm-shrinkwrap.json" {
		r.members[path.Dir(e.Rel)] = fromRegistry(pkgs, data)
		if reWordPress.MatchString(e.Rel) && !isDir(filepath.Join(filepath.Dir(e.Path), "node_modules")) {
			pkgs = withoutTools(pkgs, data)
		}
	}
	all := true
	for _, pkg := range pkgs {
		c := Component{Kind: KindDependency, Name: pkg.Name, Version: pkg.Version,
			Ecosystem: eco, Package: pkg.Name, Source: e.Path, Exact: exact(pkg, e.Path), Raw: pkg}
		if pkg.Name == "" {
			continue
		}
		if EcosystemOfPURL(pkg.PURLType) != eco || strings.Contains(pkg.Version, "${") {
			// taken from a Git repository, or a version set somewhere else: the
			// package is there, and its version cannot be compared
			c.Version, c.Raw = "", nil
		}
		if v := smallestNuGet(c.Version); eco == EcoNuGet && v != c.Version {
			c.Version, c.Raw = v, nil
		}
		if c.Version == "" {
			if local(pkg) {
				continue // a part of the project
			}
			c.Exact = false
		}
		all = all && c.Exact
		r.out = append(r.out, c)
	}
	if err == nil && eco == EcoPyPI && strings.EqualFold(filepath.Ext(e.Name), ".txt") && byAddress(data) {
		r.log.Add(disk.Unread{Path: e.Path, Code: disk.Hidden, Ecosystem: eco})
	}
	if err == nil && r.directOnly(e, data, all) {
		r.log.Add(disk.Unread{Path: e.Path, Code: disk.DirectOnly, Ecosystem: eco})
	}
}

// rePinned is a line of requirements.txt that sets one version.
var rePinned = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*===?\s*[^\s*;,]+\s*(;.*|--hash.*|\\)?$`)

// reByAddress is a line of requirements.txt that takes a package from an address
// or from a directory: "flask @ https://...", "git+ssh://...", "-e ../lib", "./x.whl".
var reByAddress = regexp.MustCompile(`(?m)^[ \t]*(?:(?:-e|--editable)[ =]|[^-#\s][^#\n]*(?:://|[ \t]@[ \t])|\.{0,2}/)`)

// byAddress tells whether a requirements.txt has such a line: the library
// leaves the package out without a word.
func byAddress(data []byte) bool { return reByAddress.Match(data) }

// directOnly tells whether a file leaves out the packages that its own packages
// bring: one of them may be concerned by a CVE without being named here.
func (r *lockReader) directOnly(e disk.Entry, data []byte, exact bool) bool {
	switch ext := strings.ToLower(filepath.Ext(e.Name)); {
	case ext == ".csproj":
		_, err := r.fs.Stat(path.Join(path.Dir(e.Rel), "packages.lock.json"))
		return err != nil
	case ext == ".pom" || e.Name == "pom.xml":
		return true
	case ext != ".txt":
		return false
	}
	// the output of "pip freeze" or "pip-compile" pins everything
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i == 0 || i > 0 && line[i-1] == ' ' {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") || reByAddress.MatchString(line) {
			continue // the packages taken from an address are reported by byAddress
		}
		if !rePinned.MatchString(line) {
			return true
		}
	}
	return !exact
}

// local tells whether an npm package is a part of the project itself.
func local(p *extractor.Package) bool {
	m, ok := p.Metadata.(*jsmeta.JavascriptPackageMetadata)
	return ok && m.Source == jsmeta.Local
}

// fromRegistry corrects the packages of npm that the library takes for a part
// of the project, and never reports: the ones without "resolved", because
// they came inside of another package or because npm was told to leave it out.
// It returns the directories of the parts of the project.
func fromRegistry(pkgs []*extractor.Package, data []byte) map[string]bool {
	var lock struct {
		Packages map[string]struct {
			Resolved string `json:"resolved"`
			Name     string `json:"name"`
			Version  string `json:"version"`
		} `json:"packages"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil
	}
	own, members := map[string]bool{}, map[string]bool{}
	for p, d := range lock.Packages {
		if i := strings.LastIndex(p, "node_modules/"); i >= 0 && !strings.HasPrefix(d.Resolved, "file:") {
			continue
		}
		members[p] = true
		if d.Name == "" {
			d.Name = path.Base(p)
			if scope := path.Base(path.Dir(p)); strings.HasPrefix(scope, "@") {
				d.Name = scope + "/" + d.Name
			}
		}
		own[d.Name+"@"+d.Version] = true
	}
	for _, p := range pkgs {
		if local(p) && p.Version != "" && !own[p.Name+"@"+p.Version] {
			p.Metadata.(*jsmeta.JavascriptPackageMetadata).Source = jsmeta.Other
		}
	}
	return members
}

// withoutTools drops the development packages. The themes of WordPress come with
// the lockfile of the tools that built them, a hundred packages that no site
// has: a new WordPress had 66 false alarms.
func withoutTools(pkgs []*extractor.Package, data []byte) []*extractor.Package {
	var lock struct {
		Packages map[string]struct {
			Dev     bool   `json:"dev"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return pkgs
	}
	const dir = "node_modules/"
	dev, used := map[string]bool{}, map[string]bool{}
	for p, d := range lock.Packages {
		if i := strings.LastIndex(p, dir); i >= 0 {
			k := p[i+len(dir):] + "@" + d.Version
			dev[k] = dev[k] || d.Dev
			used[k] = used[k] || !d.Dev
		}
	}
	return slices.DeleteFunc(pkgs, func(p *extractor.Package) bool {
		k := p.Name + "@" + p.Version
		return dev[k] && !used[k]
	})
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	const most = 200
	if len(s) > most {
		s = s[:most] + "..."
	}
	return s
}

func (r *lockReader) data(rel string) ([]byte, fs.FileInfo, error) {
	f, info, err := r.fs.OpenFile(rel)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxLockfile))
	return data, info, err
}

// extract runs an extractor for a limited time. It returns the packages, what
// the library skipped, and the error. A panic of the library is an error.
func extract(e filesystem.Extractor, in *filesystem.ScanInput, limit time.Duration) ([]*extractor.Package, []string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	type result struct {
		pkgs []*extractor.Package
		err  error
	}
	said := &warnings{}
	heard.Store(said)
	defer heard.Store(nil)
	done := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			if p := recover(); p != nil {
				r = result{err: fmt.Errorf("%v", p)}
			}
			done <- r
		}()
		inv, err := e.Extract(ctx, in)
		r = result{inv.Packages, err}
	}()
	select {
	case r := <-done:
		return r.pkgs, said.all(), r.err
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// exact tells whether the version is pinned: lockfiles and packages.config
// are; a requirement such as "requests>=2.20" or a .csproj reference is a
// constraint whose smallest version is used.
func exact(p *extractor.Package, src string) bool {
	if m, ok := p.Metadata.(*requirements.Metadata); ok {
		return m.VersionComparator == "==" || m.VersionComparator == "==="
	}
	return !strings.EqualFold(filepath.Ext(src), ".csproj")
}

var frameworks = []struct{ pkg, product, label string }{
	{"react", "react", "React"},
	{"next", "nextjs", "Next.js"},
}

// Frameworks reports React and Next.js, from the lockfile packages or from
// node_modules/<name>/package.json.
func Frameworks(dir string, deps []Component, log *disk.Log) []Component {
	var out []Component
	for _, f := range frameworks {
		found := false
		for _, d := range deps {
			if d.Ecosystem == EcoNPM && d.Name == f.pkg {
				c := d
				c.Kind, c.Product, c.Name = KindFramework, f.product, f.label
				out = append(out, c)
				found = true
			}
		}
		if found {
			continue
		}
		p := filepath.Join(dir, "node_modules", f.pkg, "package.json")
		data, err := disk.ReadSmall(p)
		if err != nil {
			log.Err(p, err)
			continue
		}
		var pj struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(data, &pj) == nil && pj.Name == f.pkg && pj.Version != "" {
			out = append(out, Component{Kind: KindFramework, Product: f.product, Name: f.label, Version: pj.Version,
				Ecosystem: EcoNPM, Package: f.pkg, Source: p, Exact: true})
		}
	}
	return out
}

// goSum reads a go.sum without its go.mod: the highest version of each
// module is kept. The versions are exact but may include unused ones.
func (r *lockReader) goSum(e disk.Entry) {
	data, _, err := r.data(e.Rel)
	if err != nil {
		r.log.Add(disk.Why(e.Path, err))
		return
	}
	bad := disk.Cut(data)
	best := map[string]string{}
	var order []string
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 && len(f) != 0 && bad == nil {
			bad = fmt.Errorf("line %d", i+1)
		}
		if len(f) != 3 || strings.HasSuffix(f[1], "/go.mod") {
			continue
		}
		v := strings.TrimPrefix(f[1], "v")
		if old, ok := best[f[0]]; !ok {
			order = append(order, f[0])
			best[f[0]] = v
		} else if semverLess(old, v) {
			best[f[0]] = v
		}
	}
	if bad != nil {
		r.log.Add(disk.Unread{Path: e.Path, Code: disk.Damaged, Detail: bad.Error()})
	}
	for _, m := range order {
		r.out = append(r.out, Component{Kind: KindDependency, Name: m, Version: best[m], Ecosystem: EcoGo, Package: m, Source: e.Path, Exact: true})
	}
}

// semverLess compares the numeric parts of two versions.
func semverLess(a, b string) bool {
	pa := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	pb := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	for i := 0; i < len(pa) && i < len(pb) && i < 3; i++ {
		if pa[i] != pb[i] {
			return numLess(pa[i], pb[i])
		}
	}
	return len(pa) < len(pb) && len(pa) < 3
}
