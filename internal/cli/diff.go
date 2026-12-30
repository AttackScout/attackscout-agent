package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/report"
	"github.com/attackscout/attackscout-agent/internal/scan"
)

const diffUsage = "usage: attackscout-agent diff OLD.json NEW.json [--format text|json|markdown] [--fail-on SEV] [--unchanged] [--lang en|fr]"

// diffText holds the few sentences of "diff", in English and French.
var diffText = map[string]map[string]string{
	"en": {"head": "AttackScout agent %s: %s -> %s", "counts": "%d new, %d fixed, %d unchanged",
		"new": "New", "fixed": "Fixed", "unchanged": "Unchanged", "none": "No change in the findings.",
		"unverified": "Not verified: gone from the new report, which could not read or check everything",
		"found":      "found: %s", "fix": "fix: %s", "upgrade": "Upgrade %s to %s or later",
		"monitor":  "Follow this domain from the outside for free: create an account and add it, you get an alert when what the Internet sees changes:",
		"md.state": "State", "md.sev": "Severity", "md.finding": "Finding", "md.where": "Where",
		"md.new": "new", "md.fixed": "fixed", "md.unverified": "not verified", "md.by": "Compared by"},
	"fr": {"head": "Agent AttackScout %s : %s -> %s", "counts": "%d nouveaux, %d corrigés, %d inchangés",
		"new": "Nouveaux", "fixed": "Corrigés", "unchanged": "Inchangés", "none": "Aucun changement dans les constats.",
		"unverified": "Non vérifiés : absents du nouveau rapport, qui n'a pas tout pu lire ou contrôler",
		"found":      "trouvé : %s", "fix": "correctif : %s", "upgrade": "Mettre %s à jour en %s ou plus",
		"monitor":  "Suivez aussi ce domaine depuis l'extérieur, gratuitement : créez un compte et ajoutez-le, vous êtes alerté quand ce qu'Internet en voit change :",
		"md.state": "État", "md.sev": "Gravité", "md.finding": "Constat", "md.where": "Où",
		"md.new": "nouveau", "md.fixed": "corrigé", "md.unverified": "non vérifié", "md.by": "Comparé par"},
}

// diffResult is the JSON output of "diff".
type diffResult struct {
	Tool    string         `json:"tool"`
	Version string         `json:"version"`
	Old     string         `json:"old"`
	Current string         `json:"current"`
	Counts  map[string]int `json:"counts"`
	report.Diff
}

// runDiff compares two JSON reports: what is new, fixed and unchanged.
func runDiff(args []string, stdout, stderr io.Writer, _ env) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "")
	failOn := fs.String("fail-on", "none", "")
	lang := fs.String("lang", "en", "")
	unchanged := fs.Bool("unchanged", false, "")
	fs.Usage = func() {}
	// Flags may come before, between or after the two files.
	var files []string
	rest := args
	for {
		if code, ok := parseFlags(fs, rest, stdout); !ok {
			if code == ExitUsage {
				_, _ = fmt.Fprintln(stderr, diffUsage)
			}
			return code
		}
		if fs.NArg() == 0 {
			break
		}
		files = append(files, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(files) != 2 {
		_, _ = fmt.Fprintln(stderr, diffUsage)
		return ExitUsage
	}
	threshold, err := scan.ParseSeverity(*failOn)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	if *format != "text" && *format != "json" && *format != "markdown" {
		_, _ = fmt.Fprintf(stderr, "unknown format %q (text, json, markdown)\n", *format)
		return ExitUsage
	}
	if !i18n.Valid(*lang) {
		_, _ = fmt.Fprintf(stderr, "unknown language %q (en, fr)\n", *lang)
		return ExitUsage
	}
	old, err := report.LoadReport(files[0])
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	cur, err := report.LoadReport(files[1])
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	d := report.Compare(old, cur)
	t := diffText[*lang]
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(diffResult{Tool: "attackscout-agent", Version: version(), Old: files[0], Current: files[1],
			Counts: map[string]int{"new": len(d.New), "fixed": len(d.Fixed), "unverified": len(d.Unverified), "unchanged": len(d.Unchanged)}, Diff: d})
	case "markdown":
		writeDiffMarkdown(stdout, d, t)
	default:
		writeDiffText(stdout, d, t, files, *unchanged, *lang)
	}
	for _, f := range d.New {
		if threshold >= 0 && f.Rank >= threshold {
			return ExitFindings
		}
	}
	return ExitOK
}

func diffWhat(f report.SavedFinding) string {
	what := f.Message
	if what == "" {
		what = f.ID
	}
	return what
}

func writeDiffText(w io.Writer, d report.Diff, t map[string]string, files []string, withUnchanged bool, lang string) {
	var b strings.Builder
	fmt.Fprintf(&b, t["head"]+"\n", version(), files[0], files[1])
	fmt.Fprintf(&b, t["counts"]+"\n", len(d.New), len(d.Fixed), len(d.Unchanged))
	if len(d.New)+len(d.Fixed)+len(d.Unverified) == 0 {
		fmt.Fprintf(&b, "\n%s\n", t["none"])
	}
	section := func(title string, fs []report.SavedFinding, details bool) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s (%d)\n", title, len(fs))
		for _, f := range fs {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(f.Severity), f.ID, diffWhat(f))
			if !details {
				continue
			}
			if f.Path != "" {
				fmt.Fprintf(&b, "      "+t["found"]+"\n", f.Path)
			}
			switch {
			case f.Fix != "":
				fmt.Fprintf(&b, "      "+t["fix"]+"\n", f.Fix)
			case f.Fixed != "" && f.Component != "":
				fmt.Fprintf(&b, "      "+t["fix"]+"\n", fmt.Sprintf(t["upgrade"], f.Component, f.Fixed))
			}
		}
	}
	section(t["new"], d.New, true)
	section(t["fixed"], d.Fixed, false)
	section(t["unverified"], d.Unverified, false)
	if withUnchanged {
		section(t["unchanged"], d.Unchanged, false)
	}
	if len(d.New) > 0 {
		fmt.Fprintf(&b, "\n%s\n%s\n", t["monitor"], report.Monitor(lang))
	}
	_, _ = io.WriteString(w, b.String())
}

// mdCell keeps a table cell on one line and its pipes literal.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.Join(strings.Fields(s), " ")
}

// writeDiffMarkdown prints a summary ready for a pull request comment.
func writeDiffMarkdown(w io.Writer, d report.Diff, t map[string]string) {
	var b strings.Builder
	fmt.Fprintf(&b, "### attackscout-agent: "+t["counts"]+"\n\n", len(d.New), len(d.Fixed), len(d.Unchanged))
	if len(d.New)+len(d.Fixed)+len(d.Unverified) == 0 {
		fmt.Fprintf(&b, "%s\n", t["none"])
	} else {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n|---|---|---|---|\n", t["md.state"], t["md.sev"], t["md.finding"], t["md.where"])
		row := func(state string, f report.SavedFinding) {
			where := ""
			if f.Path != "" {
				where = "`" + strings.ReplaceAll(mdCell(f.Path), "`", "'") + "`"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", state, f.Severity, mdCell(diffWhat(f)), where)
		}
		for _, f := range d.New {
			row("**"+t["md.new"]+"**", f)
		}
		for _, f := range d.Fixed {
			row(t["md.fixed"], f)
		}
		for _, f := range d.Unverified {
			row(t["md.unverified"], f)
		}
	}
	fmt.Fprintf(&b, "\n<sub>%s [attackscout-agent](https://github.com/AttackScout/attackscout-agent) %s</sub>\n", t["md.by"], version())
	_, _ = io.WriteString(w, b.String())
}
