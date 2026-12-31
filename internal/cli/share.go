package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/attackscout/attackscout-agent/internal/report"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/share"
)

// sendShare is the only path of the CLI that sends the anonymous summary;
// it is reached only after share.Decide returned true.
func sendShare(p share.Payload) error {
	return share.Send(context.Background(), share.Endpoint, share.NewHTTPClient(), p)
}

// sharing is the anonymous summary of one run. It never changes the exit code
// and prints nothing in quiet mode.
type sharing struct {
	command string
	d       time.Duration
	flag    string // --share
	preview bool
	lang    string
	quiet   bool
	stderr  io.Writer
	e       env
	// askFirst: the question comes before the report. A JSON report says whether
	// the network was used: it cannot be corrected afterwards.
	askFirst bool
}

func (s sharing) decision() share.Decision {
	interactive := !s.quiet && s.e.interactive != nil && s.e.interactive()
	return share.Decision{Flag: s.flag, Getenv: s.e.getenv, Store: s.e.store, Interactive: interactive,
		In: s.e.stdin, Out: s.stderr, Lang: s.lang, Now: s.e.now()}
}

// before sends the summary when the user has already agreed, so that the report
// says what was sent. Otherwise it tells the report that the question comes.
func (s sharing) before(rep *scan.Report) {
	if s.preview {
		return
	}
	on, asks := share.Known(s.decision())
	if asks && s.askFirst {
		on, asks = share.Decide(s.decision()), false
	}
	if rep.Asking = asks; on {
		rep.Summary = s.send(*rep)
	}
	if c, ok := s.e.store.Load(); ok && c.Share == "off" && s.flag == "" && share.Available && share.OptIn(s.e.getenv) && !s.quiet {
		_, _ = fmt.Fprintln(s.stderr, "ATTACKSCOUT_SHARE is ignored: you turned the anonymous sharing off. To turn it on again: attackscout-agent share on")
	}
}

// after prints the preview, or asks the question once the report is written.
func (s sharing) after(rep scan.Report) {
	if s.preview {
		p := share.Build(rep, version(), s.command, s.d, s.e.now(), "<random, renewed every month>")
		data, _ := json.MarshalIndent(p, "", "  ")
		_, _ = fmt.Fprintf(s.stderr, "Anonymous summary (not sent, --share-preview):\n%s\n", data)
		if !share.Available {
			_, _ = fmt.Fprintln(s.stderr, "Anonymous sharing is not available in this version: nothing is ever sent.")
		}
		return
	}
	if s.flag == "on" && !share.Available && !s.quiet {
		_, _ = fmt.Fprintln(s.stderr, "--share on: anonymous sharing is not available in this version, nothing was sent.")
	}
	if rep.Asking && share.Decide(s.decision()) {
		rep.Summary = s.send(rep)
	}
	if rep.Summary != nil && !s.quiet {
		_, _ = fmt.Fprintln(s.stderr, report.SummaryLine(*rep.Summary).Render(s.lang))
	}
}

func (s sharing) send(rep scan.Report) *scan.Summary {
	p := share.Build(rep, version(), s.command, s.d, s.e.now(), s.e.store.MonthID(s.e.now()))
	out := &scan.Summary{URL: share.Endpoint, Sent: true, Software: len(p.Technologies), Identifiers: len(p.Findings), MonthID: p.MonthID != ""}
	if err := s.e.send(p); err != nil {
		out.Sent, out.Error = false, err.Error()
	}
	return out
}

// isTerminal tells whether standard input and standard error are both a
// terminal (character device), where the sharing question may be asked.
func isTerminal() bool {
	for _, f := range []*os.File{os.Stdin, os.Stderr} {
		st, err := f.Stat()
		if err != nil || st.Mode()&os.ModeCharDevice == 0 {
			return false
		}
	}
	return true
}

// runShare shows or changes the saved choice.
func runShare(args []string, stdout, stderr io.Writer, e env) int {
	cmd := "status"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "on", "off":
		if cmd == "on" && !share.Available {
			_, _ = fmt.Fprintln(stderr, "Anonymous sharing is not available in this version: nothing is sent. Your choice is saved for later versions.")
		}
		c, _ := e.store.Load()
		c.Share, c.Asked, c.Question = cmd, e.now().UTC().Format("2006-01-02"), share.QuestionVersion
		if cmd == "off" {
			c.Month, c.MonthID = "", ""
		}
		if err := e.store.Save(c); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return ExitUsage
		}
		_, _ = fmt.Fprintf(stdout, "anonymous sharing: %s (saved in %s)\n", cmd, e.store.Dir)
		return ExitOK
	case "status":
		state := "off (not asked yet: the first interactive run asks)"
		if c, ok := e.store.Load(); ok {
			state = c.Share + " (saved on " + c.Asked + ")"
			if c.Share == "on" && !c.Agreed() {
				state = "off (the yes saved on " + c.Asked + " answered a shorter question: it no longer counts, and the question will be asked again)"
			}
		}
		c, saved := e.store.Load()
		switch {
		case share.Optout(e.getenv):
			state = "off (DO_NOT_TRACK or ATTACKSCOUT_SHARE=0)"
		case saved && c.Share == "off" && share.OptIn(e.getenv):
			state += "; ATTACKSCOUT_SHARE=1 is ignored"
		case !saved && share.OptIn(e.getenv):
			state = "on (ATTACKSCOUT_SHARE=1)"
		}
		if !share.Available {
			state += "; not available in this version: nothing is ever sent"
		}
		_, _ = fmt.Fprintf(stdout, "anonymous sharing: %s\n\n%s", state, shareDetails)
		return ExitOK
	case "help", "--help", "-h":
		_, _ = fmt.Fprint(stdout, shareDetails)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stderr, "unknown share command %q (status, on, off)\n", cmd)
	return ExitUsage
}

const shareDetails = `What is shared, only with your consent (one summary per scan, to ` + share.Endpoint + `):
  - agent version, operating system, architecture, command, duration, CVE mode
  - names and versions of runtimes, web servers, CMS, frameworks and Terraform
  - names and versions of dependencies and system packages that have a public advisory
  - finding and CVE identifiers, severity, exploited-in-the-wild flag, count per severity
  - the day of the run and a random identifier renewed every calendar month
Never shared: host name, path, domain, IP address (not stored by the server),
file contents, user names, private package names, any lasting identifier.

Turn it on: answer yes to the question, attackscout-agent share on, --share on or ATTACKSCOUT_SHARE=1.
Turn it off: attackscout-agent share off, --share off, ATTACKSCOUT_SHARE=0 or DO_NOT_TRACK=1
(DO_NOT_TRACK=1 and ATTACKSCOUT_SHARE=0 always win; share off also wins over
ATTACKSCOUT_SHARE=1, until you run share on).
What is kept and why: ` + share.PrivacyURL + `
See exactly what would be sent: attackscout-agent scan --share-preview
`
