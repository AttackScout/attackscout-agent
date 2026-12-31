package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/report"
)

const badgeUsage = `usage: attackscout-agent badge [--report FILE] [--format markdown|html|url]

Prints the code of a README badge that links to attackscout-agent. Nothing is
downloaded: the badge is a static shields.io image computed here.
  --report FILE   show the state of a JSON report ("scan --format json"):
                  "no high finding", "2 high", "1 critical"; yellow when the
                  CVEs were not checked or something could not be read
  --format F      markdown (default), html or url (the image address only)
Coming soon: --domain, the free grade badge of your domain on attackscout.com.
`

// shieldsEscape escapes a static shields.io badge segment: "-" and "_" are
// doubled, spaces become "_" and the rest is percent-encoded (no net/url: this
// package never touches the network).
func shieldsEscape(s string) string {
	s = strings.ReplaceAll(s, "-", "--")
	s = strings.ReplaceAll(s, "_", "__")
	s = strings.ReplaceAll(s, " ", "_")
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// badgeImage returns the address of a static shields.io badge.
func badgeImage(label, message, color string) string {
	return fmt.Sprintf("https://img.shields.io/badge/%s-%s-%s", shieldsEscape(label), shieldsEscape(message), color)
}

// badgeState returns the message and color of a badge for a JSON report.
func badgeState(r report.Saved) (string, string) {
	n := map[string]int{}
	for _, f := range r.Findings {
		n[f.Severity]++
	}
	switch {
	case n["critical"] > 0:
		return fmt.Sprintf("%d critical", n["critical"]), "e05d44"
	case n["high"] > 0:
		return fmt.Sprintf("%d high", n["high"]), "fe7d37"
	}
	if r.Incomplete() {
		return "no high finding, partial check", "dfb317"
	}
	return "no high finding", "44cc11"
}

// runBadge prints the code of a README badge linking to the tool.
func runBadge(args []string, stdout, stderr io.Writer, _ env) int {
	fs := flag.NewFlagSet("badge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reportFile := fs.String("report", "", "")
	format := fs.String("format", "markdown", "")
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(stdout, badgeUsage)
			return ExitOK
		}
		_, _ = fmt.Fprint(stderr, badgeUsage)
		return ExitUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected argument %q\n\n%s", fs.Arg(0), badgeUsage)
		return ExitUsage
	}
	label, message, color := "checked with", "attackscout-agent", "1f6feb"
	alt := "Checked with attackscout-agent"
	if *reportFile != "" {
		saved, err := report.LoadReport(*reportFile)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return ExitUsage
		}
		label = "attackscout-agent"
		message, color = badgeState(saved)
		alt = "attackscout-agent: " + message
	}
	img := badgeImage(label, message, color)
	switch *format {
	case "markdown", "md":
		_, _ = fmt.Fprintf(stdout, "[![%s](%s)](%s)\n", alt, img, report.RepoURL)
	case "html":
		_, _ = fmt.Fprintf(stdout, "<a href=\"%s\"><img alt=\"%s\" src=\"%s\"></a>\n", report.RepoURL, alt, img)
	case "url":
		_, _ = fmt.Fprintln(stdout, img)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown format %q (markdown, html, url)\n", *format)
		return ExitUsage
	}
	return ExitOK
}
