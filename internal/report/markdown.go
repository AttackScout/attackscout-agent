package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/scan"
)

// MarkdownAuditURL is the free external audit linked from the Markdown report
// (a pull request comment, an issue, a job summary), told apart from the text
// report by its utm_medium.
const MarkdownAuditURL = "https://attackscout.com/en?utm_source=attackscout-agent&utm_medium=markdown&utm_campaign=report"

// RepoURL is the home of the tool, linked from the Markdown report and the badge.
const RepoURL = "https://github.com/AttackScout/attackscout-agent"

// maxMarkdownRows keeps a pull request comment readable (GitHub caps a
// comment at 65,536 characters).
const maxMarkdownRows = 50

// MDCell keeps a table cell on one line and its pipes literal.
func MDCell(s string) string {
	// a backslash before a pipe would make it a separator again
	s = strings.ReplaceAll(strings.ReplaceAll(s, `\|`, `\ |`), "|", `\|`)
	return i18n.Printable(strings.Join(strings.Fields(s), " "))
}

// MDText keeps the text of a finding from becoming a link or an image: it
// quotes names of files that anybody may have chosen.
func MDText(s string) string {
	return strings.NewReplacer(`\`, `\\`, "[", `\[`, "<", "&lt;").Replace(s)
}

// mdCode puts a path in a code span that cannot be broken by a backtick.
func mdCode(s string) string {
	if s == "" {
		return ""
	}
	return "`" + strings.ReplaceAll(MDCell(s), "`", "'") + "`"
}

// markdownUpdate is the row of the update of a system package.
func markdownUpdate(u update, lang string) string {
	sev := i18n.M("sev." + u.severity().String()).Render(lang)
	if u.severity() >= scan.High {
		sev = "**" + sev + "**"
	}
	cves, exploited, _ := u.cves()
	what := u.title().Render(lang) + ": " + list(cves, lang)
	if len(exploited) > 0 {
		what += " " + i18n.M("report.md.kev").Render(lang) + " (" + list(exploited, lang) + ")"
	}
	return fmt.Sprintf("| %s | %s | %s | %s |", sev, MDCell(what), mdCode(list(u.versions, lang)), MDCell(i18n.M("cve.fix", list(u.names, lang), u.target).Render(lang)))
}

// Markdown writes a report ready to paste into a pull request, an issue or a
// CI job summary: the summary by severity, then the findings in a table, the
// most severe first. auditLink adds the invitation to the free external audit.
func Markdown(w io.Writer, r scan.Report, version, lang string, auditLink bool) error {
	t := func(key string, args ...any) string { return i18n.M(key, args...).Render(lang) }
	var b strings.Builder
	c := Counts(r.Findings)
	fmt.Fprintf(&b, "### %s\n\n", t("report.md.title"))
	fmt.Fprintf(&b, "%s\n", t("report.summary", c["critical"], c["high"], c["medium"], c["low"], c["info"]))
	if line, ok := coverage(r); ok {
		fmt.Fprintf(&b, "\n%s\n", line.Render(lang))
	}
	if r.Exploited > 0 {
		fmt.Fprintf(&b, "\n> **%s**\n", t("report.kev.count", r.Exploited))
	}
	if len(r.Findings) == 0 {
		fmt.Fprintf(&b, "\n%s\n", t("report.none"))
	} else {
		fmt.Fprintf(&b, "\n| %s | %s | %s | %s |\n|---|---|---|---|\n", t("report.md.sev"), t("report.md.finding"), t("report.md.where"), t("report.md.fix"))
		all := entries(r)
		for i, en := range all {
			if i == maxMarkdownRows {
				fmt.Fprintf(&b, "\n%s\n", t("report.md.more", len(all)-maxMarkdownRows))
				break
			}
			if en.update != nil {
				fmt.Fprintln(&b, markdownUpdate(*en.update, lang))
				continue
			}
			f := *en.finding
			sev := t("sev." + f.Severity.String())
			if f.Severity >= scan.High {
				sev = "**" + sev + "**"
			}
			what := MDText(f.Title.Render(lang))
			if f.Vuln != nil && f.Vuln.URL != "" {
				what += " ([" + MDCell(f.Vuln.ID) + "](" + f.Vuln.URL + "))"
			}
			if f.Vuln != nil && f.Vuln.KEV {
				what += " " + t("report.md.kev")
			}
			where := mdCode(f.Path)
			if where == "" && f.Component != nil {
				where = mdCode(f.Component.InstallPath)
				if where == "" {
					where = mdCode(f.Component.Source)
				}
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", sev, MDCell(what), where, MDCell(MDText(f.Fix.Render(lang))))
		}
	}
	for _, m := range unfixedLines(r) {
		fmt.Fprintf(&b, "\n%s\n", m.Render(lang))
	}
	if m, ok := acceptedLine(r); ok {
		fmt.Fprintf(&b, "\n%s\n", MDText(m.Render(lang)))
	}
	if len(r.Gaps) > 0 {
		fmt.Fprintf(&b, "\n**%s**\n\n", t("report.gaps"))
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "- %s\n", MDCell(MDText(GapMessage(g).Render(lang))))
		}
	}
	if len(r.Missing) > 0 {
		fmt.Fprintf(&b, "\n**%s**\n\n", t("report.unread", len(r.Missing)))
		for _, l := range firstUnread(r.Missing, lang) {
			fmt.Fprintf(&b, "- %s\n", mdCode(l))
		}
	}
	if !r.KEVLoaded {
		fmt.Fprintf(&b, "\n%s\n", t("report.kev.missing"))
	}
	if !r.BaselineUnused.IsZero() {
		fmt.Fprintf(&b, "\n%s\n", MDText(r.BaselineUnused.Render(lang)))
	}
	if n := len(r.BaselineHidden); n > 0 {
		fmt.Fprintf(&b, "\n%s\n\n", t("report.baseline.hidden", n))
		for i, l := range hiddenLines(r, lang) {
			if i == maxMarkdownRows {
				fmt.Fprintf(&b, "\n%s\n", t("report.md.more", n-maxMarkdownRows))
				break
			}
			fmt.Fprintf(&b, "- %s\n", mdCode(l))
		}
	}
	if auditLink {
		fmt.Fprintf(&b, "\n%s [%s](%s)\n", t("report.md.external"), t("report.md.external.link"), MarkdownAuditURL)
	}
	fmt.Fprintf(&b, "\n<sub>%s [attackscout-agent](%s) %s</sub>\n", t("report.md.by"), RepoURL, version)
	_, err := io.WriteString(w, b.String())
	return err
}
