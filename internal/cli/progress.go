package cli

import (
	"fmt"
	"io"
	"time"

	"github.com/attackscout/attackscout-agent/internal/i18n"
)

// progress writes the scan steps on stderr; stdout stays the report only.
// Quiet writes nothing; verbose also lists every file read.
type progress struct {
	w        io.Writer
	quiet    bool
	verbose  bool
	start    time.Time
	now      func() time.Time
	projects int
	files    int
}

func newProgress(w io.Writer, quiet, verbose bool, now func() time.Time) *progress {
	if now == nil {
		now = time.Now
	}
	return &progress{w: w, quiet: quiet, verbose: verbose, now: now, start: now()}
}

func (p *progress) elapsed() string {
	return p.now().Sub(p.start).Round(100 * time.Millisecond).String()
}

var stepLabels = map[string]string{
	"web-config": "reading the web server configuration",
	"runtimes":   "looking for runtimes (PHP, Node.js, .NET)",
	"system":     "reading the system package database",
	"checks":     "checking end of life and exposed files",
	"cve":        "matching CVEs",
}

// step is the callback given to scan.Options.Progress.
func (p *progress) step(step string, n, total int, detail string) {
	switch step {
	case "project":
		p.projects++
	case "file":
		p.files++
	}
	if p.quiet {
		return
	}
	switch step {
	case "project":
		_, _ = fmt.Fprintf(p.w, "[%s] project %d/%d: %s\n", p.elapsed(), n, total, i18n.Printable(detail))
	case "file":
		if p.verbose {
			_, _ = fmt.Fprintf(p.w, "[%s]   read %s\n", p.elapsed(), i18n.Printable(detail))
		}
	default:
		label := stepLabels[step]
		if label == "" {
			label = step
		}
		if detail != "" && p.verbose {
			label += " (" + detail + ")"
		}
		_, _ = fmt.Fprintf(p.w, "[%s] %s\n", p.elapsed(), label)
	}
}

// summary is the last line on stderr.
func (p *progress) summary(packages int) {
	if p.quiet {
		return
	}
	_, _ = fmt.Fprintf(p.w, "Scanned %d projects, %d files, %d packages in %s\n", p.projects, p.files, packages, p.elapsed())
}
