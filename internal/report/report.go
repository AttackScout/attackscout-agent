// Package report writes the scan result as text or JSON, in English or French.
package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// AuditURL is the free external audit, shown at the end of the text report
// only (never in JSON or SARIF); --no-audit-link hides it.
const AuditURL = "https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=cli&utm_campaign=report"

// MonitorURL is the free account that follows a domain from the outside
// (alerts when its exposure changes), shown after AuditURL, in the report
// language. --no-audit-link hides it too.
var MonitorURL = map[string]string{
	"en": "https://attackscout.com/en/login?inscription&utm_source=attackscout-agent&utm_medium=cli&utm_campaign=monitor",
	"fr": "https://attackscout.com/fr/connexion?inscription&utm_source=attackscout-agent&utm_medium=cli&utm_campaign=monitor",
}

// Monitor returns the monitoring link of a language (English by default).
func Monitor(lang string) string {
	if u, ok := MonitorURL[lang]; ok {
		return u
	}
	return MonitorURL["en"]
}

// maxDeps is the number of plain dependencies listed in the text report.
const maxDeps = 15

// Counts returns the number of findings per severity.
func Counts(fs []scan.Finding) map[string]int {
	out := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range fs {
		out[f.Severity.String()]++
	}
	return out
}

func cveLabel(it scan.Item, lang string) string {
	switch {
	case it.CVE == vulns.StateNotChecked && it.Ecosystem == "":
		return i18n.M("report.cve.nodata").Render(lang)
	case it.CVE == vulns.StateNotChecked:
		return i18n.M("report.cve.notchecked").Render(lang)
	case len(it.Vulns) == 0 && it.CVE == vulns.StatePartial:
		return i18n.M("report.cve.partial").Render(lang)
	case len(it.Vulns) == 0:
		return i18n.M("report.cve.ok").Render(lang)
	}
	return i18n.M("report.cve.count", len(it.Vulns)).Render(lang)
}

// location is the "found in ... (detected by ...)" line of a component.
func location(c inventory.Component, lang string) string {
	if c.Source == "" {
		return ""
	}
	how := c.DetectedBy
	if how == "" {
		how = "file"
	}
	src := i18n.M("detect."+how, c.Source).Render(lang)
	if c.InstallPath == "" {
		return i18n.M("report.found.nopath", src).Render(lang)
	}
	return i18n.M("report.found", c.InstallPath, src).Render(lang)
}

// Text writes the human report. auditLink adds the invitation to the free
// external audit at the end.
func Text(w io.Writer, r scan.Report, version, lang string, auditLink bool) error {
	return TextWith(w, r, version, lang, TextOptions{AuditLink: auditLink})
}

// TextOptions changes the human report.
type TextOptions struct {
	AuditLink bool // invitation to the free external audit at the end
	Explain   bool // plain-language explanation under each finding
}

// networkLines says what left the machine, and where it went.
func networkLines(r scan.Report) []i18n.Msg {
	first := i18n.M("report.network.off")
	switch {
	case r.CVEMode == "online":
		first = i18n.M("report.network.on")
	case r.Summary != nil || r.Asking:
		first = i18n.M("report.network.scan")
	}
	if r.Summary == nil {
		return []i18n.Msg{first}
	}
	return []i18n.Msg{first, SummaryLine(*r.Summary)}
}

// acceptedLine names what --repository made normal: on a server that serves this
// directory, it would be a leak.
func acceptedLine(r scan.Report) (i18n.Msg, bool) {
	names := make([]string, 0, maxListed+1)
	for i, n := range r.Accepted {
		if i == maxListed {
			names = append(names, "...")
			break
		}
		names = append(names, i18n.Printable(n))
	}
	return i18n.M("report.accepted", strings.Join(names, ", ")), len(names) > 0
}

// SummaryLine says what an anonymous summary held, and where it was sent.
func SummaryLine(s scan.Summary) i18n.Msg {
	if !s.Sent {
		return i18n.M("share.failed", s.URL, i18n.Printable(s.Error))
	}
	if s.MonthID {
		return i18n.M("share.sent.month", s.URL, s.Software, s.Identifiers)
	}
	return i18n.M("share.sent", s.URL, s.Software, s.Identifiers)
}

// TextWith writes the human report with options.
func TextWith(w io.Writer, r scan.Report, version, lang string, o TextOptions) error {
	auditLink := o.AuditLink
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	var b strings.Builder
	fmt.Fprintln(&b, t("report.title", version))
	for _, m := range networkLines(r) {
		fmt.Fprintln(&b, m.Render(lang))
	}
	for _, kv := range [][2]string{{"root", r.Root}, {"nginx", r.Nginx}, {"apache", r.Apache}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "%s: %s\n", kv[0], kv[1])
		}
	}

	fmt.Fprintf(&b, "\n%s\n", t("report.checks"))
	for _, c := range r.Checks {
		line := fmt.Sprintf("  [%-14s] %s", t("status."+string(c.Status)), t("check."+c.ID))
		if !c.Note.IsZero() {
			line += " - " + c.Note.Render(lang)
		}
		fmt.Fprintln(&b, line)
		if c.ID == "vulnerabilities" {
			for _, g := range r.Gaps {
				fmt.Fprintf(&b, "      ! %s\n", GapMessage(g).Render(lang))
			}
		}
		if m, ok := acceptedLine(r); ok && c.ID == "sensitive-files" {
			fmt.Fprintf(&b, "      ! %s\n", m.Render(lang))
		}
	}

	if len(r.Missing) > 0 {
		fmt.Fprintf(&b, "\n%s\n", t("report.unread", len(r.Missing)))
		for _, l := range firstUnread(r.Missing, lang) {
			fmt.Fprintf(&b, "  ! %s\n", l)
		}
	}

	if len(r.Items) > 0 {
		fmt.Fprintf(&b, "\n%s\n", t("report.components"))
		hidden := 0
		shown := 0
		for _, it := range r.Items {
			if it.Kind == inventory.KindSystemPackage {
				continue
			}
			if it.Kind == inventory.KindDependency && len(it.Vulns) == 0 {
				if shown >= maxDeps {
					hidden++
					continue
				}
				shown++
			}
			ver := it.Version
			if ver == "" {
				ver = "?"
			}
			eco := it.Ecosystem
			if eco == "" {
				eco = "-"
			}
			fmt.Fprintf(&b, "  %-18s %-32s %-14s %-9s %-20s %s\n", it.Kind, i18n.Printable(it.Name), i18n.Printable(ver), eco,
				t("report.kv", t("report.certainty"), t("certainty."+it.Certainty())), cveLabel(it, lang))
			if loc := location(it.Component, lang); loc != "" {
				fmt.Fprintf(&b, "      %s\n", loc)
			}
		}
		if hidden > 0 {
			fmt.Fprintf(&b, "  %s\n", t("report.more-deps", hidden))
		}
		if line, ok := systemLine(r); ok {
			fmt.Fprintf(&b, "  %s\n", line.Render(lang))
		}
	}

	fmt.Fprintf(&b, "\n%s\n", t("report.findings"))
	if len(r.Findings) == 0 {
		fmt.Fprintf(&b, "  %s\n", t("report.none"))
	}
	for _, en := range entries(r) {
		if en.update != nil {
			writeUpdate(&b, *en.update, lang)
			if o.Explain {
				writeExplain(&b, en.update.findings[0], lang)
			}
			continue
		}
		f := *en.finding
		fmt.Fprintf(&b, "  [%s] %s: %s\n", t("sev."+f.Severity.String()), f.ID, f.Title.Render(lang))
		if f.Path != "" {
			fmt.Fprintf(&b, "      %s\n", i18n.Printable(f.Path))
		}
		if f.Component != nil {
			if loc := location(*f.Component, lang); loc != "" {
				fmt.Fprintf(&b, "      %s\n", loc)
			}
		}
		if f.Certainty != "" {
			fmt.Fprintf(&b, "      %s\n", t("report.kv", t("report.certainty"), t("certainty."+f.Certainty)))
		}
		if !f.Fix.IsZero() {
			fmt.Fprintf(&b, "      %s\n", t("report.kv", t("report.fix"), f.Fix.Render(lang)))
		}
		if f.Vuln != nil && f.Vuln.URL != "" {
			fmt.Fprintf(&b, "      %s\n", t("report.kv", t("report.advisory"), f.Vuln.URL))
		}
		if f.Vuln != nil && f.Vuln.EPSS > 0 {
			fmt.Fprintf(&b, "      %s\n", t("report.epss", f.Vuln.EPSS*100, f.Vuln.EPSSPercentile*100))
		}
		if o.Explain {
			writeExplain(&b, f, lang)
		}
	}
	for _, m := range unfixedLines(r) {
		fmt.Fprintf(&b, "  %s\n", m.Render(lang))
	}
	c := Counts(r.Findings)
	fmt.Fprintf(&b, "\n%s\n", t("report.summary", c["critical"], c["high"], c["medium"], c["low"], c["info"]))
	if line, ok := coverage(r); ok {
		fmt.Fprintf(&b, "%s\n", line.Render(lang))
	}
	if r.Exploited > 0 {
		fmt.Fprintf(&b, "%s\n", t("report.kev.count", r.Exploited))
	} else if !r.KEVLoaded {
		fmt.Fprintf(&b, "%s\n", t("report.kev.missing"))
	}
	if !r.BaselineUnused.IsZero() {
		fmt.Fprintf(&b, "%s\n", r.BaselineUnused.Render(lang))
	}
	if n := len(r.BaselineHidden); n > 0 {
		fmt.Fprintf(&b, "%s\n", t("report.baseline.hidden", n))
		for _, l := range hiddenLines(r, lang) {
			fmt.Fprintf(&b, "  - %s\n", l)
		}
	}
	if r.EPSSFiltered > 0 {
		fmt.Fprintf(&b, "%s\n", t("report.epss.filtered", r.EPSSFiltered))
	}
	if !o.Explain && len(r.Findings) > 0 {
		fmt.Fprintf(&b, "%s\n", t("report.explain.hint"))
	}
	if auditLink {
		fmt.Fprintf(&b, "\n%s\n%s\n", t("report.external"), AuditURL)
		fmt.Fprintf(&b, "%s\n%s\n", t("report.monitor"), Monitor(lang))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeExplain writes the plain-language level of a finding.
func writeExplain(b *strings.Builder, f scan.Finding, lang string) {
	e, ok := explain(f, lang)
	if !ok {
		return
	}
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	for _, kv := range [][2]string{{"plain", e.Plain}, {"risk", e.Risk}, {"action", e.Action}, {"guide", e.Guide}} {
		fmt.Fprintf(b, "      %s\n", t("report.kv", t("report.explain."+kv[0]), kv[1]))
	}
}

type jsonCheck struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	Status scan.Status `json:"status"`
	Note   string      `json:"note,omitempty"`
	// Missing is the number of places that the check could not read.
	Missing int `json:"not_read,omitempty"`
}

type jsonComponent struct {
	inventory.Component
	Certainty string       `json:"certainty"`
	CVEStatus string       `json:"cve_status"`
	OldKernel bool         `json:"old_kernel,omitempty"`
	Headers   bool         `json:"kernel_headers,omitempty"`
	Vulns     []vulns.Vuln `json:"vulnerabilities,omitempty"`
}

type jsonFinding struct {
	ID        string               `json:"id"`
	Check     string               `json:"check"`
	Severity  string               `json:"severity"`
	Message   string               `json:"message"`
	Fix       string               `json:"fix,omitempty"`
	Path      string               `json:"path,omitempty"`
	Certainty string               `json:"certainty,omitempty"`
	Component *inventory.Component `json:"component,omitempty"`
	Vuln      *vulns.Vuln          `json:"vulnerability,omitempty"`
	Explain   *i18n.Explanation    `json:"explain,omitempty"`
}

// explain returns the plain-language level of a finding.
func explain(f scan.Finding, lang string) (i18n.Explanation, bool) {
	return i18n.Explain(f.ID, f.Vuln != nil && f.Vuln.KEV, lang)
}

type jsonReport struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	Lang        string         `json:"lang"`
	Generated   string         `json:"generated"`
	NetworkUsed bool           `json:"network_used"`
	Summarized  *scan.Summary  `json:"anonymous_summary,omitempty"`
	CVEMode     string         `json:"cve_mode"`
	EOLDataDate string         `json:"eol_data_date"`
	Root        string         `json:"root,omitempty"`
	Nginx       string         `json:"nginx,omitempty"`
	Apache      string         `json:"apache,omitempty"`
	Checks      []jsonCheck    `json:"checks"`
	Components  string         `json:"components"` // see streamed
	Findings    string         `json:"findings"`
	Summary     map[string]int `json:"summary"`
	Accepted    []string       `json:"accepted_vcs,omitempty"`
	Unchecked   []string       `json:"cve_unchecked_ecosystems,omitempty"`
	Gaps        []jsonGap      `json:"cve_gaps,omitempty"`
	Unfixed     *scan.Unfixed  `json:"cve_without_update,omitempty"`
	ReadErrors  []string       `json:"read_errors,omitempty"`
	KEVLoaded   bool           `json:"kev_loaded"`
	Exploited   int            `json:"known_exploited"`
	EPSSLoaded  bool           `json:"epss_loaded"`
	EPSSDate    string         `json:"epss_date,omitempty"`
	Hidden      int            `json:"baseline_hidden,omitempty"`
	HiddenList  []string       `json:"baseline_hidden_findings,omitempty"`
	NotUsed     string         `json:"baseline_not_used,omitempty"`
	Filtered    int            `json:"epss_filtered,omitempty"`
}

type jsonGap struct {
	vulns.Gap
	Message string `json:"message"`
}

// JSON writes the machine report.
func JSON(w io.Writer, r scan.Report, version, lang string) error {
	out := jsonReport{Tool: "attackscout-agent", Version: version, Lang: lang, Generated: r.Generated.Format("2006-01-02T15:04:05Z"),
		NetworkUsed: r.CVEMode == "online" || r.Summary != nil, Summarized: r.Summary, CVEMode: r.CVEMode, EOLDataDate: r.EOLDate,
		Root: r.Root, Nginx: r.Nginx, Apache: r.Apache, Summary: Counts(r.Findings), Unchecked: r.Unchecked, Accepted: r.Accepted,
		ReadErrors: Unread(r.Missing, lang), KEVLoaded: r.KEVLoaded, Exploited: r.Exploited,
		EPSSLoaded: r.EPSSLoaded, EPSSDate: r.EPSSDate, Hidden: len(r.BaselineHidden), HiddenList: hiddenLines(r, lang), Filtered: r.EPSSFiltered,
		Unfixed: r.Unfixed,
		Checks:  []jsonCheck{}, Components: streamed, Findings: streamed}
	if !r.BaselineUnused.IsZero() {
		out.NotUsed = r.BaselineUnused.Render(lang)
	}
	for _, c := range r.Checks {
		out.Checks = append(out.Checks, jsonCheck{ID: c.ID, Name: i18n.M("check." + c.ID).Render(lang), Status: c.Status, Note: checkNote(r, c, lang), Missing: c.Missing})
	}
	for _, g := range r.Gaps {
		out.Gaps = append(out.Gaps, jsonGap{Gap: g, Message: GapMessage(g).Render(lang)})
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	head, rest, _ := bytes.Cut(data, []byte(`"components": "`+streamed+`"`))
	middle, tail, _ := bytes.Cut(rest, []byte(`"findings": "`+streamed+`"`))
	b := bufio.NewWriter(w)
	_, _ = b.Write(head)
	err = writeArray(b, "components", len(r.Items), func(i int) any {
		it := r.Items[i]
		return jsonComponent{Component: it.Component, Certainty: it.Certainty(), CVEStatus: it.CVE, OldKernel: it.OldKernel, Headers: it.Headers, Vulns: it.Vulns}
	})
	if err != nil {
		return err
	}
	_, _ = b.Write(middle)
	err = writeArray(b, "findings", len(r.Findings), func(i int) any {
		f := r.Findings[i]
		jf := jsonFinding{ID: f.ID, Check: f.Check, Severity: f.Severity.String(),
			Message: f.Title.Render(lang), Fix: f.Fix.Render(lang), Path: f.Path, Certainty: f.Certainty,
			Component: f.Component, Vuln: f.Vuln}
		if e, ok := explain(f, lang); ok {
			jf.Explain = &e
		}
		return jf
	})
	if err != nil {
		return err
	}
	_, _ = b.Write(tail)
	_ = b.WriteByte('\n')
	return b.Flush()
}

// streamed stands for the arrays written one element at a time: thousands of
// CVEs of an old system would otherwise be held three times in memory. The
// key followed by this value cannot appear inside a JSON string, where quotes
// are escaped.
const streamed = "@"

func writeArray(b *bufio.Writer, key string, n int, at func(i int) any) error {
	_, _ = fmt.Fprintf(b, "%q: [", key)
	for i := range n {
		data, err := json.MarshalIndent(at(i), "    ", "  ")
		if err != nil {
			return err
		}
		if i > 0 {
			_ = b.WriteByte(',')
		}
		_, _ = b.WriteString("\n    ")
		if _, err := b.Write(data); err != nil {
			return err
		}
	}
	if n > 0 {
		_, _ = b.WriteString("\n  ")
	}
	return b.WriteByte(']')
}
