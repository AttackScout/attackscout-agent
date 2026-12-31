// Package cli parses the command line and runs the commands.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/eol"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/report"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/share"
	"github.com/attackscout/attackscout-agent/internal/ua"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// Version is set at build time with -ldflags "-X ...cli.Version=x.y.z".
// Left empty (go install), the module version of the build is used.
var Version = ""

// version returns the version printed by "version" and written in the reports.
func version() string { return resolveVersion(Version, debug.ReadBuildInfo) }

func resolveVersion(v string, read func() (*debug.BuildInfo, bool)) string {
	if v != "" {
		return v
	}
	if bi, ok := read(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return "dev"
}

// Exit codes.
const (
	ExitOK       = 0
	ExitFindings = 1 // a finding reached --fail-on
	ExitUsage    = 2 // usage error, or the report could not be written
)

// Remote locations, replaced by tests with local servers.
var (
	osvAPI      = vulns.DefaultAPI
	archiveHost = vulns.DefaultArchiveHost
	kevURL      = vulns.DefaultKEVURL
	epssURL     = vulns.DefaultEPSSURL
	eolBase     = vulns.DefaultEOLBase
)

// Environment of a run, replaced by tests.
type env struct {
	exec    inventory.Exec
	now     func() time.Time
	goos    string
	getwd   func() (string, error)
	nginx   []string
	apache  []string
	roots   []string
	phpDirs []string
	sysroot string
	// noRoots tells whether the system has no root certificate, without which
	// nothing can be downloaded.
	noRoots func() bool
	// anonymous sharing (see internal/share)
	getenv share.Env
	store  share.Store
	send   func(share.Payload) error
	stdin  io.Reader
	// interactive tells whether standard input and error are a terminal,
	// where the sharing question may be asked.
	interactive func() bool
}

func defaultEnv() env {
	e := env{exec: inventory.LocalExec, now: time.Now, goos: runtime.GOOS, getwd: os.Getwd,
		noRoots: vulns.NoRootCertificates,
		getenv:  os.Getenv, store: share.DefaultStore(), send: sendShare,
		stdin: os.Stdin, interactive: isTerminal}
	if e.goos == "windows" {
		e.nginx = []string{`C:\nginx\conf`}
		e.apache = []string{`C:\Apache24\conf`}
		e.roots = []string{`C:\inetpub\wwwroot`}
		return e
	}
	e.nginx = []string{"/etc/nginx", "/usr/local/etc/nginx", "/opt/homebrew/etc/nginx"}
	e.apache = []string{"/etc/apache2", "/etc/httpd", "/usr/local/etc/httpd", "/opt/homebrew/etc/httpd"}
	e.roots = []string{"/var/www/html", "/srv/www", "/usr/share/nginx/html", "/var/www"}
	e.phpDirs = []string{"/etc/php", "/etc/opt/remi"}
	e.sysroot = "/"
	return e
}

const usage = `attackscout-agent checks a website from inside its server. Read only, no network by default.

Usage:
  attackscout-agent scan [flags]       scan the server
  attackscout-agent affected CVE-ID    tell whether this server is affected by one CVE:
                                       yes (exit 1), no (0) or cannot tell (3)
  attackscout-agent diff OLD NEW       compare two JSON reports: new, fixed and unchanged findings
  attackscout-agent db update [flags]  download the OSV, CISA KEV, EPSS and end-of-life data (network)
  attackscout-agent share status|on|off  anonymous statistics, only with your consent
  attackscout-agent init github|gitlab  write a ready-to-use CI file (scan on every push)
  attackscout-agent badge [flags]      print the code of a README badge
  attackscout-agent version            print the version
  attackscout-agent help               print this help

Scan flags:
  --root DIR       web root (default: detected)
  --project DIR    extra project directory with lockfiles or Terraform (repeatable)
  --nginx DIR      nginx configuration directory (default: detected)
  --apache DIR     Apache configuration directory (default: detected)
  --cert FILE      PEM certificate to check (repeatable)
  --format F       text (default), json, sarif or markdown (a pull request
                   comment, an issue or a CI job summary)
  --json           same as --format json
  --output FILE    write the report to FILE instead of the standard output
  --fail-on SEV    exit 1 when a finding is at least critical, high, medium, low or info
  --no-audit-link  hide the link to the free external audit (text and markdown)
  --sysroot DIR    where to read the dpkg, rpm and apk databases (default: /);
                   "" with --root or --project: leave this machine out (CI)
  --repository     DIR is a checkout of source code (CI), not a site that is served:
                   leave this machine out, accept its .git, do not check the permissions
                   (default DIR: the current directory)
  --lang LANG      en (default) or fr
  --online         query api.osv.dev (sends package names, versions and ecosystems only;
                   "affected" also sends the CVE identifier)
  --explain        explain each finding in plain words (risk, first step, guide)
  --baseline FILE  show only the findings absent from FILE, a previous JSON report
  --min-epss P     hide CVEs whose EPSS score is below P (0 to 1); exploited ones stay
  --share on|off   share an anonymous summary of this run (default: your saved answer, else off)
  --share-preview  print on stderr the anonymous summary that would be shared, send nothing
  --db DIR         database directory (default: user cache; for root without HOME,
                   /var/cache/attackscout-agent)
  --quiet          print nothing on stderr except errors
  --verbose        also print every file read on stderr

diff flags (OLD and NEW are reports of "scan --format json"):
  --format F       text (default), json or markdown (a pull request comment)
  --fail-on SEV    exit 1 when a new finding is at least critical, high, medium, low or info
  --unchanged      also list the unchanged findings (text output)
  --lang LANG      en (default) or fr

db update flags (downloads OSV archives, the CISA KEV list and endoflife.date data):
  --db DIR         database directory (default: user cache; for root without HOME,
                   /var/cache/attackscout-agent)
  --ecosystems L   comma-separated OSV ecosystems (default: npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven
                   and the ecosystem of this system: Debian, Ubuntu, Alpine, Red Hat...)

Anonymous statistics, only with your consent: the first interactive run asks
once (Enter means no); without a terminal, in CI or with --quiet nothing is sent
unless you run "share on" or set ATTACKSCOUT_SHARE=1. "share off", DO_NOT_TRACK=1
or ATTACKSCOUT_SHARE=0 withdraw it. Sent: agent version, OS, architecture,
command, duration, names and versions of runtimes, servers and CMS, finding and
CVE identifiers with their severity. Never a host name, path, domain, IP address
or file content.

Exit codes:
  0  success
  1  scan, diff: a (new) finding reached --fail-on; affected: the server is affected;
     db update: a source could not be downloaded
  2  usage error (command, flag, format, severity, language), or the report
     could not be written
  3  unknown. scan: a directory given with --root or --project could not be read,
     nothing was checked there. affected: no source says that this server is not
     affected (the distribution has published nothing on this CVE, the kernel is
     the one of the host, a lockfile or a directory could not be read, CVE
     databases missing or outdated...). The answer gives the reason and where to
     look. It never means "not affected".

Examples:
  attackscout-agent db update
  attackscout-agent scan
  attackscout-agent scan --root /var/www/html --fail-on high
  attackscout-agent scan --project . --format sarif --output attackscout.sarif
  attackscout-agent scan --explain --lang fr
  attackscout-agent affected CVE-2024-4577
  attackscout-agent scan --format json --output base.json   # then, later:
  attackscout-agent scan --baseline base.json --fail-on high
  attackscout-agent diff base.json now.json --format markdown
  attackscout-agent scan --format markdown --output report.md
  attackscout-agent init github
  attackscout-agent badge --report now.json

Every request (db update, --online, shared summary) names the tool in its
User-Agent header: "attackscout-agent/<version>" and the address of its
source code, nothing else about you.
`

// Run executes the command line and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, defaultEnv())
}

func run(args []string, stdout, stderr io.Writer, e env) int {
	vulns.UserAgent = ua.String(version())
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr, e)
	case "affected":
		return runAffected(args[1:], stdout, stderr, e)
	case "diff":
		return runDiff(args[1:], stdout, stderr, e)
	case "share":
		return runShare(args[1:], stdout, stderr, e)
	case "badge":
		return runBadge(args[1:], stdout, stderr, e)
	case "init":
		return runInit(args[1:], stdout, stderr, e)
	case "db":
		if len(args) > 1 && args[1] == "update" {
			return runDBUpdate(args[2:], stdout, stderr, e)
		}
		if len(args) > 1 && isHelp(args[1]) {
			_, _ = fmt.Fprint(stdout, usage)
			return ExitOK
		}
		_, _ = fmt.Fprint(stderr, usage)
		return ExitUsage
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "attackscout-agent %s\n", version())
		return ExitOK
	case "help", "--help", "-h", "-help":
		_, _ = fmt.Fprint(stdout, usage)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return ExitUsage
}

func isHelp(a string) bool { return a == "help" || a == "--help" || a == "-h" || a == "-help" }

// parseFlags parses the flags of a command: the help goes to the standard
// output with exit code 0, an error to the standard error with exit code 2.
func parseFlags(fs *flag.FlagSet, args []string, stdout io.Writer) (int, bool) {
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprint(stdout, usage)
		return ExitOK, false
	}
	if err != nil {
		return ExitUsage, false
	}
	return ExitOK, true
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func runScan(args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var projects, certs multi
	root := fs.String("root", "", "")
	nginx := fs.String("nginx", "", "")
	apache := fs.String("apache", "", "")
	asJSON := fs.Bool("json", false, "")
	format := fs.String("format", "text", "")
	output := fs.String("output", "", "")
	noAudit := fs.Bool("no-audit-link", false, "")
	sysroot := fs.String("sysroot", e.sysroot, "")
	failOn := fs.String("fail-on", "none", "")
	lang := fs.String("lang", "en", "")
	repository := fs.Bool("repository", false, "")
	online := fs.Bool("online", false, "")
	db := fs.String("db", "", "")
	quiet := fs.Bool("quiet", false, "")
	verbose := fs.Bool("verbose", false, "")
	explainF := fs.Bool("explain", false, "")
	baseline := fs.String("baseline", "", "")
	minEPSS := fs.Float64("min-epss", 0, "")
	shareFlag := fs.String("share", "", "")
	sharePreview := fs.Bool("share-preview", false, "")
	fs.Var(&projects, "project", "")
	fs.Var(&certs, "cert", "")
	fs.Usage = func() {}
	if code, ok := parseFlags(fs, args, stdout); !ok {
		if code == ExitUsage {
			_, _ = fmt.Fprint(stderr, usage)
		}
		return code
	}
	threshold, err := scan.ParseSeverity(*failOn)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	if *asJSON {
		*format = "json"
	}
	if *format == "md" {
		*format = "markdown"
	}
	if *format != "text" && *format != "json" && *format != "sarif" && *format != "markdown" {
		_, _ = fmt.Fprintf(stderr, "unknown format %q (text, json, sarif, markdown)\n", *format)
		return ExitUsage
	}
	if !i18n.Valid(*lang) {
		_, _ = fmt.Fprintf(stderr, "unknown language %q (en, fr)\n", *lang)
		return ExitUsage
	}
	shareMode, err := share.ParseFlag(*shareFlag)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	if *minEPSS < 0 || *minEPSS > 1 {
		_, _ = fmt.Fprintln(stderr, "--min-epss takes a probability between 0 and 1 (for example 0.1)")
		return ExitUsage
	}
	var base *report.Baseline
	if *baseline != "" {
		if base, err = report.LoadBaseline(*baseline); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return ExitUsage
		}
	}
	start := e.now()
	if *repository {
		switch {
		case *root == "" && len(projects) == 0:
			*root, projects = ".", multi{"."}
		case *root == "":
			*root = projects[0]
		}
		if !given(fs, "sysroot") {
			*sysroot = ""
		}
	}
	if *repository && *sysroot == "" || withoutMachine(fs, *root, projects) {
		e = e.projectsOnly()
	}
	if *nginx == "" {
		*nginx = firstDir(e.nginx)
	}
	if *apache == "" {
		*apache = firstDir(e.apache)
	}
	var others []string
	named := append([]string{}, projects...)
	if *root != "" {
		named = append(named, *root)
	}
	if *root == "" {
		*root, others = detectRoot(*nginx, *apache, e)
	}
	dirs := withProjects(*root, append(append([]string{}, projects...), others...))
	dbDir, dbErr := database(*db, *online, stderr)
	var m vulns.Matcher = vulns.Offline{Dir: dbDir, Err: dbErr, Now: e.now()}
	if *online {
		m = onlineMatcher()
	}
	databases := *db // also when it must not be read: its archives are still ours
	if databases == "" {
		databases = dbDir
	}
	o := scan.Options{Repository: *repository, CI: share.InCI(e.getenv), Databases: databases, Root: *root, Projects: dirs, OtherSites: others, Nginx: *nginx, Apache: *apache, Certs: certs,
		Now: e.now(), Exec: e.exec, PHPHintDirs: e.phpDirs, Matcher: m, GOOS: e.goos,
		EOL: eol.Load(dbDir), KEV: vulns.LoadKEV(dbDir), SysRoot: *sysroot,
		EPSS: func(w map[string]bool) (vulns.EPSS, bool) { return vulns.LoadEPSS(dbDir, w) }}
	if *quiet && *verbose {
		_, _ = fmt.Fprintln(stderr, "--quiet and --verbose cannot be used together")
		return ExitUsage
	}
	warnAbsent(stderr, *root, *nginx, *apache, projects, *sysroot)
	prog := newProgress(stderr, *quiet, *verbose, nil)
	o.Progress = prog.step
	rep := scan.Run(context.Background(), o)
	prog.summary(len(rep.Items))
	if *minEPSS > 0 {
		if rep.EPSSLoaded {
			rep.Findings, rep.EPSSFiltered = scan.FilterEPSS(rep.Findings, *minEPSS)
		} else if !*quiet {
			_, _ = fmt.Fprintln(stderr, "--min-epss ignored: EPSS scores not downloaded (run \"attackscout-agent db update\")")
		}
	}
	if base != nil {
		rep.Findings, rep.BaselineHidden, rep.BaselineUnused = base.Filter(rep.Findings, *root)
	}
	sh := sharing{"scan", e.now().Sub(start), shareMode, *sharePreview, *lang, *quiet, stderr, e, *format == "json"}
	out := stdout
	if *output != "" {
		f, ferr := os.Create(*output)
		if ferr != nil {
			_, _ = fmt.Fprintln(stderr, ferr)
			return ExitUsage
		}
		defer func() { _ = f.Close() }()
		out = f
	}
	sh.before(&rep)
	defer sh.after(rep)
	switch *format {
	case "json":
		err = report.JSON(out, rep, version(), *lang)
	case "sarif":
		err = report.SARIF(out, rep, version(), *lang)
	case "markdown":
		err = report.Markdown(out, rep, version(), *lang, !*noAudit)
	default:
		err = report.TextWith(out, rep, version(), *lang, report.TextOptions{AuditLink: !*noAudit, Explain: *explainF})
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	if threshold >= 0 {
		for _, f := range rep.Findings {
			if f.Severity >= threshold {
				return ExitFindings
			}
		}
	}
	// a directory that the user named and that cannot be read: nothing was
	// checked there, and an exit code 0 would say that all is well
	for _, d := range named {
		if err := disk.CheckRoot(d); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: nothing was checked there, the result is unknown (exit code %d)\n", disk.Why(d, err).Message().Render("en"), ExitUnknown)
			return ExitUnknown
		}
	}
	return ExitOK
}

// withoutMachine tells whether the user excluded this machine: --sysroot "", with
// the directories to look at. On a CI runner, PHP, Node.js, nginx and Apache
// are the ones of the runner, not of the project.
func withoutMachine(fs *flag.FlagSet, root string, projects []string) bool {
	return given(fs, "sysroot") && fs.Lookup("sysroot").Value.String() == "" && (root != "" || len(projects) > 0)
}

// given tells whether the user wrote this flag.
func given(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}

// projectsOnly runs no command and looks at no configuration that the user did
// not name.
func (e env) projectsOnly() env {
	e.exec, e.phpDirs, e.nginx, e.apache = nil, nil, nil, nil
	return e
}

// database returns the directory of the databases, "" when they must not be
// read; the reason is written on stderr, also with --quiet.
func database(flag string, online bool, stderr io.Writer) (string, error) {
	dir, err := flag, error(nil)
	if dir == "" {
		dir, err = vulns.DefaultDir()
	}
	if err == nil {
		err = vulns.CheckDir(dir, flag != "")
	}
	if err != nil {
		if !online {
			_, _ = fmt.Fprintf(stderr, "CVE database not read: %v\n", err)
		}
		return "", err
	}
	return dir, nil
}

// warnAbsent names the directories given by the user that cannot be read: the
// report says it too, but a mistyped path deserves a line of its own.
func warnAbsent(stderr io.Writer, root, nginx, apache string, projects []string, sysroot string) {
	for _, d := range append([]string{root, nginx, apache, sysroot}, projects...) {
		if d == "" {
			continue
		}
		if err := disk.CheckDir(d); err != nil {
			_, _ = fmt.Fprintln(stderr, disk.Why(d, err).Message().Render("en"))
		}
	}
}

// onlineMatcher is one of the two paths allowed to use the network (--online).
func onlineMatcher() matcher {
	return vulns.Online{BaseURL: osvAPI, Client: vulns.NewHTTPClient()}
}

// runDBUpdate is one of the two paths allowed to use the network (db update).
func runDBUpdate(args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("db update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	db := fs.String("db", "", "")
	var defaults []string
	if osEco := inventory.OSEcosystem(e.sysroot); osEco != "" {
		defaults = append(defaults, osEco) // the longest first: it is indexed during the other downloads
	}
	defaults = append(defaults, inventory.Ecosystems...)
	ecos := fs.String("ecosystems", strings.Join(defaults, ","), "")
	fs.Usage = func() {}
	if code, ok := parseFlags(fs, args, stdout); !ok {
		if code == ExitUsage {
			_, _ = fmt.Fprint(stderr, usage)
		}
		return code
	}
	dir, err := *db, error(nil)
	if dir == "" {
		dir, err = vulns.DefaultDir()
	}
	if err == nil {
		err = vulns.CheckDir(dir, *db != "")
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	var list []string
	for _, eco := range strings.Split(*ecos, ",") {
		if eco = strings.TrimSpace(eco); eco != "" {
			list = append(list, eco)
		}
	}
	announceSize(stderr, dir, vulns.RemoteSizes(context.Background(), archiveHost, vulns.NewHTTPClient(), list))
	res := vulns.Update(context.Background(), dir, archiveHost, vulns.NewHTTPClient(), list)
	for k, v := range vulns.UpdateFeeds(context.Background(), dir, kevURL, epssURL, eolBase, vulns.NewHTTPClient(), eol.Slugs, eol.CachePath) {
		res[k] = v
	}
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	code, certificates := ExitOK, false
	for _, k := range keys {
		if res[k] != nil {
			certificates = certificates || vulns.CertificateProblem(res[k])
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", k, res[k])
			code = ExitFindings
			continue
		}
		_, _ = fmt.Fprintf(stdout, "%s: ok (%s)\n", k, dir)
	}
	if certificates {
		hint := certificatesHint(e)
		if hint.IsZero() {
			hint = i18n.M("certs.unknown")
		}
		_, _ = fmt.Fprintln(stderr, hint.Render("en"))
	}
	return code
}

// announceSize says how much room the databases take, before their download: 1.4
// GB for Ubuntu, more than some servers have left. The indexes and the
// other sources add less than a tenth to the archives.
func announceSize(w io.Writer, dir string, sizes map[string]int64) {
	var total int64
	ecos := make([]string, 0, len(sizes))
	for eco, n := range sizes {
		total += n
		ecos = append(ecos, eco)
	}
	if total == 0 {
		return
	}
	sort.Slice(ecos, func(a, b int) bool {
		if sizes[ecos[a]] != sizes[ecos[b]] {
			return sizes[ecos[a]] > sizes[ecos[b]]
		}
		return ecos[a] < ecos[b]
	})
	for i, eco := range ecos {
		ecos[i] = eco + " " + humanSize(sizes[eco])
	}
	_, _ = fmt.Fprintln(w, i18n.M("db.size", dir, humanSize(total+total/12), strings.Join(ecos, ", ")).Render("en"))
}

// humanSize writes a size as the disks count it: 1 GB is 1000 MB.
func humanSize(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%d MB", n/1e6)
	}
	return "1 MB"
}

// certificatesHint says what to install when this system has no root
// certificate, the case of the minimal container images; else it is empty.
func certificatesHint(e env) i18n.Msg {
	if e.noRoots == nil || !e.noRoots() {
		return i18n.Msg{}
	}
	if cmd := inventory.ReadOSRelease(e.sysroot).InstallCertificates(); cmd != "" {
		return i18n.M("certs.install", cmd)
	}
	return i18n.M("certs.missing")
}

func firstDir(candidates []string) string {
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

// siteMarkers tell that a directory is a web root.
var siteMarkers = []string{"wp-config.php", "index.php", "index.html", "web.config", "composer.json", "package.json", "wp-includes"}

func looksLikeSite(dir string) bool {
	for _, m := range siteMarkers {
		if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

// detectRoot picks the web root: from the server configuration, then the
// usual places, then the current directory. others are the other sites of the
// configuration: their packages are read too.
func detectRoot(nginx, apache string, e env) (root string, others []string) {
	w := scan.LoadWebConfig(nginx, apache, "")
	for _, r := range w.Roots {
		switch {
		case root == "" && looksLikeSite(r):
			root = r
		case strings.HasPrefix(filepath.ToSlash(r), "/usr/share/nginx/"): // the welcome page of the package
		case !noSite(r):
			others = append(others, r)
		}
	}
	if root != "" {
		return root, others
	}
	for _, r := range e.roots {
		if looksLikeSite(r) {
			return r, others
		}
	}
	if wd, err := e.getwd(); err == nil && looksLikeSite(wd) {
		return wd, others
	}
	return "", others
}

// notSites are what a web root holds before a site is installed there, and
// what the renewal of the certificates leaves.
var notSites = map[string]bool{"index.nginx-debian.html": true, "50x.html": true, ".well-known": true}

// noSite tells whether a web root of the configuration is absent or empty. One
// that cannot be read, or without an index file (Rails), is a site.
func noSite(dir string) bool {
	if err := disk.CheckDir(dir); err != nil {
		return disk.IsAbsent(err)
	}
	es, err := os.ReadDir(dir)
	return err == nil && !slices.ContainsFunc(es, func(e os.DirEntry) bool { return !notSites[e.Name()] })
}

// projectMarkers tell that a directory is the one of a project.
var projectMarkers = []string{"composer.json", "composer.lock", "package.json", "Gemfile", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml"}

// withProjects adds the project around each web root to the directories to read.
func withProjects(root string, dirs []string) []string {
	out := dirs
	for _, d := range append([]string{root}, dirs...) {
		d = filepath.Clean(d)
		up := filepath.Dir(d)
		if !scan.PublicDirs[strings.ToLower(filepath.Base(d))] || slices.ContainsFunc(out, func(o string) bool { return filepath.Clean(o) == up }) {
			continue
		}
		if slices.ContainsFunc(projectMarkers, func(m string) bool {
			_, err := os.Stat(filepath.Join(up, m))
			return !disk.IsAbsent(err)
		}) {
			out = append(out, up)
		}
	}
	return out
}
