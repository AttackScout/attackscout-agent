package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/eol"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/report"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/share"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// ExitUnknown: "affected" could not tell, or "scan" could not read a directory
// that the user named. It is never an exit code 0: finding
// nothing is not a proof.
const ExitUnknown = 3

var reVulnID = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+)$`)

// matcher finds the components affected, then the source that allows to say
// that there are none.
type matcher interface {
	vulns.Matcher
	vulns.Judge
}

// affectedReason is one reason of the answer "unknown", with where to look.
type affectedReason struct {
	vulns.Reason
	Message string `json:"message"`
	// Command and URL are what the distribution offers to follow this CVE.
	Command string `json:"command,omitempty"`
	URL     string `json:"url"`
}

// affectedMatch is one component affected by the CVE.
type affectedMatch struct {
	Component inventory.Component `json:"component"`
	Vuln      vulns.Vuln          `json:"vulnerability"`
}

type affectedResult struct {
	Tool      string      `json:"tool"`
	Version   string      `json:"version"`
	ID        string      `json:"id"`
	Status    string      `json:"status"` // affected, not_affected, unknown
	CVEMode   string      `json:"cve_mode"`
	Unchecked []string    `json:"cve_unchecked_ecosystems,omitempty"`
	Gaps      []vulns.Gap `json:"cve_gaps,omitempty"`
	// Hint says what to do first when the databases cannot be downloaded.
	Hint string `json:"hint,omitempty"`
	// Unread lists the files and directories that could not be read.
	Unread []string `json:"read_errors,omitempty"`
	// Reasons say why the answer is "unknown", Sources what allows "not_affected".
	Reasons []affectedReason `json:"reasons,omitempty"`
	Sources []vulns.Source   `json:"sources,omitempty"`
	Matches []affectedMatch  `json:"matches"`
	// Summary is the anonymous summary sent with the consent of the user.
	Summary *scan.Summary `json:"anonymous_summary,omitempty"`
}

func matchesID(v vulns.Vuln, id string) bool {
	if strings.EqualFold(v.ID, id) {
		return true
	}
	for _, a := range v.Aliases {
		if strings.EqualFold(a, id) {
			return true
		}
	}
	return false
}

// runAffected tells whether the server is affected by one CVE.
func runAffected(args []string, stdout, stderr io.Writer, e env) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		if len(args) > 0 && isHelp(args[0]) {
			_, _ = fmt.Fprint(stdout, usage)
			return ExitOK
		}
		_, _ = fmt.Fprintln(stderr, "usage: attackscout-agent affected CVE-YYYY-NNNN [--root DIR] [--project DIR] [--online] [--json]")
		return ExitUsage
	}
	id := strings.ToUpper(strings.TrimSpace(args[0]))
	if strings.HasPrefix(id, "GHSA-") {
		id = "GHSA-" + strings.ToLower(id[5:])
	}
	if !reVulnID.MatchString(id) {
		_, _ = fmt.Fprintf(stderr, "%q is not a vulnerability identifier (CVE-2024-4577, GHSA-xxxx-xxxx-xxxx)\n", args[0])
		return ExitUsage
	}
	fs := flag.NewFlagSet("affected", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var projects multi
	root := fs.String("root", "", "")
	sysroot := fs.String("sysroot", e.sysroot, "")
	asJSON := fs.Bool("json", false, "")
	lang := fs.String("lang", "en", "")
	online := fs.Bool("online", false, "")
	db := fs.String("db", "", "")
	shareFlag := fs.String("share", "", "")
	fs.Var(&projects, "project", "")
	fs.Usage = func() {}
	if code, ok := parseFlags(fs, args[1:], stdout); !ok {
		return code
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
	warnAbsent(stderr, *root, "", "", projects, *sysroot)
	start := e.now()
	if withoutMachine(fs, *root, projects) {
		e = e.projectsOnly()
	}
	nginx, apache := firstDir(e.nginx), firstDir(e.apache)
	named := *root != "" || len(projects) > 0
	var others []string
	if *root == "" {
		*root, others = detectRoot(nginx, apache, e)
	}
	dirs := withProjects(*root, append(append([]string{}, projects...), others...))
	dbDir, dbErr := database(*db, *online, stderr)
	var m matcher = vulns.Offline{Dir: dbDir, Err: dbErr, Now: e.now()}
	if *online {
		m = onlineMatcher()
	}
	rep := scan.Run(context.Background(), scan.Options{Root: *root, Projects: dirs, Nginx: nginx, Apache: apache,
		Now: e.now(), Exec: e.exec, PHPHintDirs: e.phpDirs, Matcher: m, GOOS: e.goos,
		EOL: eol.Load(dbDir), KEV: vulns.LoadKEV(dbDir), SysRoot: *sysroot,
		EPSS: func(w map[string]bool) (vulns.EPSS, bool) { return vulns.LoadEPSS(dbDir, w) }})
	res := affectedResult{Tool: "attackscout-agent", Version: version(), ID: id, CVEMode: rep.CVEMode,
		Unchecked: rep.Unchecked, Gaps: rep.Gaps, Unread: report.Unread(rep.Missing, *lang), Matches: []affectedMatch{}}
	checked, incomplete := false, len(rep.Unchecked) > 0
	for _, g := range rep.Gaps {
		// a package from elsewhere is listed, but does not hide the answer for the others
		incomplete = incomplete || g.Blocks()
	}
	for _, it := range rep.Items {
		checked = checked || it.CVE != vulns.StateNotChecked
		for _, v := range it.Vulns {
			if matchesID(v, id) {
				if it.Headers {
					continue // the flaw is in the kernel, not in its headers: Judge says where to look
				}
				res.Matches = append(res.Matches, affectedMatch{Component: it.Component, Vuln: v})
			}
		}
	}
	code := ExitOK
	switch {
	case len(res.Matches) > 0:
		res.Status, code = "affected", ExitFindings
	case !checked || incomplete:
		res.Status, code = "unknown", ExitUnknown
	default:
		comps := make([]inventory.Component, 0, len(rep.Items))
		for _, it := range rep.Items {
			comps = append(comps, it.Component)
		}
		j, err := m.Judge(context.Background(), id, comps, inventory.RunningKernel(*sysroot))
		if err != nil {
			j.Reasons = append(j.Reasons, vulns.Reason{Code: vulns.ReasonFailed, Ecosystem: "OSV", Detail: err.Error()})
		}
		res.Sources, res.Reasons = notListed(j, rep, named, id, *lang)
		for _, r := range j.Reasons {
			res.Reasons = append(res.Reasons, explainReason(r, id, *lang))
		}
		if langs := blindLanguages(j.Blind, res, named); len(langs) > 0 {
			res.Reasons = append(res.Reasons, completeDatabase(langs, *db, id, *lang))
		}
		res.Status = "not_affected"
		if len(res.Reasons) > 0 || len(res.Sources) == 0 {
			res.Status, code = "unknown", ExitUnknown
		}
	}
	if res.Status == "unknown" && needsDownload(rep.Gaps) {
		if hint := certificatesHint(e); !hint.IsZero() {
			res.Hint = hint.Render(*lang)
		}
	}
	// Only the findings of this CVE are shared, never the rest of the scan.
	kept := rep.Findings[:0:0]
	for _, f := range rep.Findings {
		if f.Vuln != nil && matchesID(*f.Vuln, id) {
			kept = append(kept, f)
		}
	}
	rep.Findings = kept
	sh := sharing{"affected", e.now().Sub(start), shareMode, false, *lang, *asJSON, stderr, e, false}
	sh.before(&rep)
	res.Summary = rep.Summary
	defer sh.after(rep)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		writeAffected(stdout, res, *lang)
	}
	return code
}

// notListed withdraws the sources that say "not installed here" when nothing
// proves it: no project of this language was read, or a file of the projects
// does not list every package of the language. named: the user said which
// directories to look at; the ones that the tool finds alone may not be all.
func notListed(j vulns.Judgement, rep scan.Report, named bool, id, lang string) (sources []vulns.Source, reasons []affectedReason) {
	concerned := map[string]vulns.Source{}
	for _, s := range j.Sources {
		if s.Distro != "" {
			if !named && rep.Root == "" && len(s.Installed) == 0 && slices.ContainsFunc(s.Packages, reCMS.MatchString) {
				reasons = append(reasons, explainReason(vulns.Reason{Code: vulns.ReasonNoSite, Ecosystem: s.Ecosystem, Distro: s.Distro}, id, lang))
				continue
			}
			sources = append(sources, s)
			continue
		}
		if !named && len(s.Installed) == 0 && !slices.ContainsFunc(rep.Items, func(it scan.Item) bool {
			return it.Ecosystem == s.Ecosystem && (it.Kind == inventory.KindDependency || it.Kind == inventory.KindFramework)
		}) {
			reasons = append(reasons, explainReason(vulns.Reason{Code: vulns.ReasonNoProject, Ecosystem: s.Ecosystem}, id, lang))
			continue
		}
		concerned[s.Ecosystem] = s
	}
	for _, g := range rep.Gaps {
		if g.Code != vulns.GapPartialList {
			continue
		}
		s, named := concerned[g.Ecosystem]
		if !named && !slices.Contains(j.Blind, g.Ecosystem) {
			continue // the CVE does not concern this language
		}
		var paths, lines []string
		for _, u := range g.Missing {
			if u.Code == disk.DirectOnly && lists(rep.Items, u.Path, s.Installed) {
				continue // the package is named there, with its version
			}
			paths = append(paths, u.Path)
			lines = append(lines, u.Message().Render(lang))
		}
		if len(paths) == 0 {
			continue
		}
		r := explainReason(vulns.Reason{Code: vulns.ReasonPartialList, Ecosystem: g.Ecosystem, Packages: paths}, id, lang)
		r.Message += ": " + short(lines)
		reasons = append(reasons, r)
		delete(concerned, g.Ecosystem)
	}
	for _, s := range j.Sources {
		if _, ok := concerned[s.Ecosystem]; ok && s.Distro == "" {
			sources = append(sources, s)
		}
	}
	return sources, reasons
}

// blindLanguages lists the languages without data, when they matter: the record
// of a distribution says nothing of the libraries of the projects, and "db
// update --ecosystems Debian" leaves nobody to say that the CVE is one of npm.
// When the user named the directories, a language without data is one that they
// do not hold; the tool must still know the libraries of one language at least.
// Nothing is missing when a language names the CVE and its package was found.
func blindLanguages(blind []string, res affectedResult, named bool) []string {
	if named && len(blind) < len(inventory.Ecosystems) ||
		slices.ContainsFunc(res.Sources, func(s vulns.Source) bool { return s.Distro == "" && len(s.Installed) > 0 }) {
		return nil
	}
	for _, r := range res.Reasons {
		if r.Code != vulns.ReasonNoRecord && r.Code != vulns.ReasonNotPublished {
			return nil // the answer is already unknown, for a better reason
		}
	}
	return blind
}

// completeDatabase says which languages are missing, and how to get them.
func completeDatabase(langs []string, db, id, lang string) affectedReason {
	command := "attackscout-agent db update --ecosystems " + strings.Join(langs, ",")
	if db != "" {
		if strings.ContainsAny(db, " \t") {
			db = `"` + db + `"`
		}
		command += " --db " + db
	}
	r := explainReason(vulns.Reason{Code: vulns.ReasonNoLanguages, Ecosystem: strings.Join(langs, ", "), Packages: langs}, id, lang)
	r.Ecosystem = ""
	r.Command = command
	r.Message += ": " + command
	return r
}

// reCMS recognizes the packages of the software that is mostly installed without
// a package, in a web root.
var reCMS = regexp.MustCompile(`^(wordpress|drupal\d*|joomla)$`)

// lists tells whether one of the installed packages ("lodash 4.17.21") comes
// from the file. For pip, another requirements.txt of the directory that sets
// the version is enough: only one version is installed.
func lists(items []scan.Item, file string, installed []string) bool {
	return slices.ContainsFunc(items, func(it scan.Item) bool {
		same := it.Source == file || it.Ecosystem == inventory.EcoPyPI && it.Exact && filepath.Dir(it.Source) == filepath.Dir(file)
		return same && slices.Contains(installed, it.Name+" "+it.Version)
	})
}

// needsDownload tells whether "db update" or --online would complete the answer.
func needsDownload(gaps []vulns.Gap) bool {
	for _, g := range gaps {
		switch g.Code {
		case vulns.GapNoDatabase, vulns.GapDatabase, vulns.GapOutdated, vulns.GapLookup:
			return true
		}
	}
	return false
}

// whereToLook returns the command and the page of a distribution for a CVE.
func whereToLook(eco, id string) (command, page string) {
	if !strings.HasPrefix(id, "CVE-") {
		return "", vulns.AdvisoryURL(id)
	}
	switch eco {
	case "Debian":
		return "", "https://security-tracker.debian.org/tracker/" + id
	case "Ubuntu":
		return "", "https://ubuntu.com/security/" + id
	case "Alpine":
		return "", "https://security.alpinelinux.org/vuln/" + id
	case "Red Hat", "AlmaLinux", "Rocky Linux":
		// Red Hat follows the CVEs without a fix too; AlmaLinux and Rocky Linux are
		// built from the same sources
		return "dnf updateinfo list --all --cve " + id, "https://access.redhat.com/security/cve/" + id
	}
	return "", "https://osv.dev/list?q=" + id
}

func explainReason(r vulns.Reason, id, lang string) affectedReason {
	name := r.Distro
	if name == "" {
		name = r.Ecosystem
	}
	args := []any{name}
	switch r.Code {
	case vulns.ReasonNotComparable, vulns.ReasonOtherName:
		args = append(args, short(r.Packages))
	case vulns.ReasonFailed:
		args = append(args, r.Detail)
	}
	msg := i18n.M("reason."+r.Code, args...).Render(lang)
	if r.NoKernel && r.Code != vulns.ReasonHostKernel {
		msg += ". " + i18n.M("reason.kernel.maybe").Render(lang)
	}
	if r.Kernel != "" {
		msg += ". " + i18n.M("reason.kernel.running", r.Kernel).Render(lang)
	}
	out := affectedReason{Reason: r, Message: msg}
	out.Command, out.URL = whereToLook(r.Ecosystem, id)
	return out
}

// short keeps the first names of a list: a flaw of the kernel of Ubuntu
// concerns fifty packages.
func short(names []string) string {
	const most = 5
	if len(names) > most {
		return strings.Join(names[:most], ", ") + "..."
	}
	return strings.Join(names, ", ")
}

// sourceLine says what a source tells of the CVE.
func sourceLine(s vulns.Source) i18n.Msg {
	name := s.Distro
	if name == "" {
		name = s.Ecosystem
	}
	records := short(s.Records)
	switch {
	case len(s.Installed) > 0:
		return i18n.M("affected.src.installed", name, records, short(s.Installed))
	case len(s.Packages) > 0:
		return i18n.M("affected.src.absent", name, records, short(s.Packages))
	}
	return i18n.M("affected.src.release", name, records)
}

func writeAffected(w io.Writer, r affectedResult, lang string) {
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	var b strings.Builder
	switch r.Status {
	case "affected":
		fmt.Fprintln(&b, t("affected.yes", r.ID, len(r.Matches)))
	case "not_affected":
		fmt.Fprintln(&b, t("affected.no", r.ID))
		for _, s := range r.Sources {
			fmt.Fprintf(&b, "  %s\n", sourceLine(s).Render(lang))
		}
	default:
		if len(r.Reasons) > 0 {
			writeReasons(&b, r, lang)
			break
		}
		head := "affected.unknown"
		switch {
		case len(r.Gaps)+len(r.Unchecked) == 0:
			head = "affected.nothing" // the databases are not the problem
		case len(r.Gaps) > 0 && !needsDownload(r.Gaps):
			head = "affected.cannot" // a download would not help: the lines below say why
		}
		fmt.Fprintln(&b, t(head, r.ID))
		if len(r.Unchecked) > 0 {
			fmt.Fprintln(&b, t("affected.unchecked", strings.Join(r.Unchecked, ", ")))
		}
		if r.Hint != "" {
			fmt.Fprintln(&b, r.Hint)
		}
	}
	for _, g := range r.Gaps {
		switch g.Code {
		case vulns.GapNoKernel, vulns.GapKernel, vulns.GapRestart:
			continue // said above when the CVE is one of the kernel
		case vulns.GapPartialList:
			if r.Status != "unknown" || len(r.Reasons) > 0 {
				continue // said above when the CVE concerns this language
			}
		case vulns.GapFixedOnly, vulns.GapModules, vulns.GapOrigin:
			if len(r.Reasons) > 0 {
				continue
			}
		}
		fmt.Fprintf(&b, "  ! %s\n", report.GapMessage(g).Render(lang))
	}
	for _, m := range r.Matches {
		c := m.Component
		fmt.Fprintf(&b, "\n  %s %s (%s, %s)\n", i18n.Printable(c.Name), i18n.Printable(c.Version), c.Kind, c.Ecosystem)
		where := c.InstallPath
		if where == "" {
			where = c.Source
		}
		if where != "" {
			fmt.Fprintf(&b, "      %s\n", t("report.kv", t("affected.where"), where))
		}
		fmt.Fprintf(&b, "      %s\n", t("report.kv", t("report.fix"), scan.Fix(c, m.Vuln).Render(lang)))
		if m.Vuln.KEV {
			fmt.Fprintf(&b, "      %s\n", t("affected.kev", m.Vuln.KEVDateAdded))
		}
		if m.Vuln.EPSS > 0 {
			fmt.Fprintf(&b, "      %s\n", t("report.epss", m.Vuln.EPSS*100, m.Vuln.EPSSPercentile*100))
		}
		if m.Vuln.URL != "" {
			fmt.Fprintf(&b, "      %s\n", t("report.kv", t("report.advisory"), m.Vuln.URL))
		}
	}
	fmt.Fprintf(&b, "\n%s\n%s\n", t("report.external"), report.AuditURL)
	fmt.Fprintf(&b, "%s\n%s\n", t("report.monitor"), report.Monitor(lang))
	_, _ = io.WriteString(w, b.String())
}

// writeReasons says why the tool cannot tell, and where to look.
func writeReasons(b *strings.Builder, r affectedResult, lang string) {
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	fmt.Fprintln(b, t("affected.cannot", r.ID))
	seen, absent := map[string]bool{}, false
	for _, x := range r.Reasons {
		fmt.Fprintf(b, "  - %s\n", x.Message)
		absent = absent || x.Code == vulns.ReasonNoRecord || x.Code == vulns.ReasonNotPublished
	}
	if absent && r.CVEMode == "offline" {
		fmt.Fprintf(b, "  %s\n", t("affected.refresh"))
	}
	for _, x := range r.Reasons {
		if x.Code == vulns.ReasonNoLanguages {
			continue // the message gives the command
		}
		for _, where := range []string{x.Command, x.URL} {
			if where != "" && !seen[where] {
				seen[where] = true
				fmt.Fprintf(b, "  %s\n", t("report.kv", t("affected.check"), where))
			}
		}
	}
	for _, s := range r.Sources {
		fmt.Fprintf(b, "  %s\n", sourceLine(s).Render(lang))
		if s.Distro == "" && len(r.Sources) == 1 {
			fmt.Fprintf(b, "  %s\n", t("affected.projects"))
		}
	}
}
