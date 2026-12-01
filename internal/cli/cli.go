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
	"sort"
	"strings"
	"time"

	"github.com/attackscout/attackscout-agent/internal/eol"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/report"
	"github.com/attackscout/attackscout-agent/internal/scan"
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
}

func defaultEnv() env {
	e := env{exec: inventory.LocalExec, now: time.Now, goos: runtime.GOOS, getwd: os.Getwd}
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
  attackscout-agent db update [flags]  download the OSV databases (network)
  attackscout-agent version            print the version
  attackscout-agent help               print this help

Scan flags:
  --root DIR       web root (default: detected)
  --project DIR    extra project directory with lockfiles or Terraform (repeatable)
  --nginx DIR      nginx configuration directory (default: detected)
  --apache DIR     Apache configuration directory (default: detected)
  --cert FILE      PEM certificate to check (repeatable)
  --format F       text (default), json or sarif
  --json           same as --format json
  --output FILE    write the report to FILE instead of the standard output
  --fail-on SEV    exit 1 when a finding is at least critical, high, medium, low or info
  --no-audit-link  hide the link to the free external audit (text output)
  --sysroot DIR    where to read the dpkg, rpm and apk databases (default: /)
  --lang LANG      en (default) or fr
  --online         query api.osv.dev (sends package names, versions and ecosystems only)
  --db DIR         database directory (default: user cache)
  --quiet          print nothing on stderr except errors
  --verbose        also print every file read on stderr

db update flags (downloads OSV archives, the CISA KEV list and endoflife.date data):
  --db DIR         database directory (default: user cache)
  --ecosystems L   comma-separated OSV ecosystems (default: npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven
                   and the ecosystem of this system: Debian, Ubuntu, Alpine, Red Hat...)

Exit codes:
  0  success
  1  scan: a finding reached --fail-on; db update: a source could not be downloaded
  2  usage error (command, flag, format, severity, language), or the report
     could not be written

Examples:
  attackscout-agent db update
  attackscout-agent scan
  attackscout-agent scan --root /var/www/html --fail-on high
  attackscout-agent scan --project . --format sarif --output attackscout.sarif
`

// Run executes the command line and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, defaultEnv())
}

func run(args []string, stdout, stderr io.Writer, e env) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr, e)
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
	online := fs.Bool("online", false, "")
	db := fs.String("db", "", "")
	quiet := fs.Bool("quiet", false, "")
	verbose := fs.Bool("verbose", false, "")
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
	if *format != "text" && *format != "json" && *format != "sarif" {
		_, _ = fmt.Fprintf(stderr, "unknown format %q (text, json, sarif)\n", *format)
		return ExitUsage
	}
	if !i18n.Valid(*lang) {
		_, _ = fmt.Fprintf(stderr, "unknown language %q (en, fr)\n", *lang)
		return ExitUsage
	}
	if *nginx == "" {
		*nginx = firstDir(e.nginx)
	}
	if *apache == "" {
		*apache = firstDir(e.apache)
	}
	if *root == "" {
		*root = detectRoot(*nginx, *apache, e)
	}
	dbDir := *db
	if dbDir == "" {
		dbDir = vulns.DefaultDir()
	}
	var m vulns.Matcher = vulns.Offline{Dir: dbDir}
	if *online {
		m = onlineMatcher()
	}
	o := scan.Options{Root: *root, Projects: projects, Nginx: *nginx, Apache: *apache, Certs: certs,
		Now: e.now(), Exec: e.exec, PHPHintDirs: e.phpDirs, Matcher: m, GOOS: e.goos,
		EOL: eol.Load(dbDir), KEV: vulns.LoadKEV(dbDir), SysRoot: *sysroot}
	if *quiet && *verbose {
		_, _ = fmt.Fprintln(stderr, "--quiet and --verbose cannot be used together")
		return ExitUsage
	}
	prog := newProgress(stderr, *quiet, *verbose, nil)
	o.Progress = prog.step
	rep := scan.Run(context.Background(), o)
	prog.summary(len(rep.Items))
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
	switch *format {
	case "json":
		err = report.JSON(out, rep, version(), *lang)
	case "sarif":
		err = report.SARIF(out, rep, version(), *lang)
	default:
		err = report.Text(out, rep, version(), *lang, !*noAudit)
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
	return ExitOK
}

// onlineMatcher is one of the two paths allowed to use the network (--online).
func onlineMatcher() vulns.Matcher {
	return vulns.Online{BaseURL: osvAPI, Client: vulns.NewHTTPClient()}
}

// runDBUpdate is one of the two paths allowed to use the network (db update).
func runDBUpdate(args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("db update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	db := fs.String("db", "", "")
	defaults := append([]string{}, inventory.Ecosystems...)
	if osEco := inventory.OSEcosystem(e.sysroot); osEco != "" {
		defaults = append(defaults, osEco)
	}
	ecos := fs.String("ecosystems", strings.Join(defaults, ","), "")
	fs.Usage = func() {}
	if code, ok := parseFlags(fs, args, stdout); !ok {
		if code == ExitUsage {
			_, _ = fmt.Fprint(stderr, usage)
		}
		return code
	}
	dir := *db
	if dir == "" {
		dir = vulns.DefaultDir()
	}
	var list []string
	for _, eco := range strings.Split(*ecos, ",") {
		if eco = strings.TrimSpace(eco); eco != "" {
			list = append(list, eco)
		}
	}
	res := vulns.Update(context.Background(), dir, archiveHost, vulns.NewHTTPClient(), list)
	for k, v := range vulns.UpdateFeeds(context.Background(), dir, kevURL, eolBase, vulns.NewHTTPClient(), eol.Slugs, eol.CachePath) {
		res[k] = v
	}
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	code := ExitOK
	for _, k := range keys {
		if res[k] != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", k, res[k])
			code = ExitFindings
			continue
		}
		_, _ = fmt.Fprintf(stdout, "%s: ok (%s)\n", k, dir)
	}
	return code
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
// usual places, then the current directory.
func detectRoot(nginx, apache string, e env) string {
	w := scan.LoadWebConfig(nginx, apache, "")
	for _, r := range append(append([]string{}, w.Roots...), e.roots...) {
		if looksLikeSite(r) {
			return r
		}
	}
	if wd, err := e.getwd(); err == nil && looksLikeSite(wd) {
		return wd
	}
	return ""
}
