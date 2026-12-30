package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/eol"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/report"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/share"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// ExitUnknown: "affected" could not tell (CVE databases missing).
const ExitUnknown = 3

var reVulnID = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+)$`)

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
	Hint    string          `json:"hint,omitempty"`
	Matches []affectedMatch `json:"matches"`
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
	start := e.now()
	nginx, apache := firstDir(e.nginx), firstDir(e.apache)
	if *root == "" {
		*root = detectRoot(nginx, apache, e)
	}
	dbDir := *db
	if dbDir == "" {
		dbDir = vulns.DefaultDir()
	}
	var m vulns.Matcher = vulns.Offline{Dir: dbDir, Now: e.now()}
	if *online {
		m = onlineMatcher()
	}
	rep := scan.Run(context.Background(), scan.Options{Root: *root, Projects: projects, Nginx: nginx, Apache: apache,
		Now: e.now(), Exec: e.exec, PHPHintDirs: e.phpDirs, Matcher: m, GOOS: e.goos,
		EOL: eol.Load(dbDir), KEV: vulns.LoadKEV(dbDir), SysRoot: *sysroot,
		EPSS: func(w map[string]bool) (vulns.EPSS, bool) { return vulns.LoadEPSS(dbDir, w) }})
	res := affectedResult{Tool: "attackscout-agent", Version: version(), ID: id, CVEMode: rep.CVEMode,
		Unchecked: rep.Unchecked, Gaps: rep.Gaps, Matches: []affectedMatch{}}
	checked, incomplete := false, len(rep.Unchecked) > 0
	for _, g := range rep.Gaps {
		// a package from elsewhere is listed, but does not hide the answer for the others
		incomplete = incomplete || g.State() != vulns.StateChecked && g.Code != vulns.GapForeign && g.Code != vulns.GapOrigin
	}
	for _, it := range rep.Items {
		checked = checked || it.CVE != vulns.StateNotChecked
		for _, v := range it.Vulns {
			if matchesID(v, id) {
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
		res.Status = "not_affected"
	}
	if res.Status == "unknown" && needsDownload(rep.Gaps) {
		if hint := certificatesHint(e); !hint.IsZero() {
			res.Hint = hint.Render(*lang)
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		writeAffected(stdout, res, *lang)
	}
	// Only the findings of this CVE are shared, never the rest of the scan.
	kept := rep.Findings[:0:0]
	for _, f := range rep.Findings {
		if f.Vuln != nil && matchesID(*f.Vuln, id) {
			kept = append(kept, f)
		}
	}
	rep.Findings = kept
	shareRun(rep, "affected", e.now().Sub(start), shareMode, false, *lang, *asJSON, stderr, e)
	return code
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

func writeAffected(w io.Writer, r affectedResult, lang string) {
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	var b strings.Builder
	switch r.Status {
	case "affected":
		fmt.Fprintln(&b, t("affected.yes", r.ID, len(r.Matches)))
	case "not_affected":
		fmt.Fprintln(&b, t("affected.no", r.ID))
	default:
		fmt.Fprintln(&b, t("affected.unknown", r.ID))
		if len(r.Unchecked) > 0 {
			fmt.Fprintln(&b, t("affected.unchecked", strings.Join(r.Unchecked, ", ")))
		}
		if r.Hint != "" {
			fmt.Fprintln(&b, r.Hint)
		}
	}
	for _, g := range r.Gaps {
		fmt.Fprintf(&b, "  ! %s\n", report.GapMessage(g).Render(lang))
	}
	for _, m := range r.Matches {
		c := m.Component
		fmt.Fprintf(&b, "\n  %s %s (%s, %s)\n", c.Name, c.Version, c.Kind, c.Ecosystem)
		where := c.InstallPath
		if where == "" {
			where = c.Source
		}
		if where != "" {
			fmt.Fprintf(&b, "      %s\n", t("report.kv", t("affected.where"), where))
		}
		fix := t("cve.nofix", c.Name)
		if m.Vuln.Fixed != "" {
			fix = t("cve.fix", c.Name, m.Vuln.Fixed)
		} else if m.Vuln.FixedPro != "" {
			fix = t("cve.fix.pro", c.Name, m.Vuln.FixedPro)
		}
		fmt.Fprintf(&b, "      %s\n", t("report.kv", t("report.fix"), fix))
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
