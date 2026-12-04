package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/share"
)

// sendShare is the only path of the CLI that sends the anonymous summary;
// it is reached only after share.Decide returned true.
func sendShare(p share.Payload) error {
	return share.Send(context.Background(), share.Endpoint, share.NewHTTPClient(), p)
}

// shareRun decides, previews and sends the anonymous summary of a run.
// It never changes the exit code and prints nothing in quiet mode.
func shareRun(rep scan.Report, command string, d time.Duration, flag string, preview bool, lang string, quiet bool, stderr io.Writer, e env) {
	if preview {
		p := share.Build(rep, version(), command, d, e.now(), "<random, renewed every month>")
		data, _ := json.MarshalIndent(p, "", "  ")
		_, _ = fmt.Fprintf(stderr, "Anonymous summary (not sent, --share-preview):\n%s\n", data)
		if !share.Available {
			_, _ = fmt.Fprintln(stderr, "Anonymous sharing is not available in this version: nothing is ever sent.")
		}
		return
	}
	interactive := !quiet && e.interactive != nil && e.interactive()
	on := share.Decide(share.Decision{Flag: flag, Getenv: e.getenv, Store: e.store, Interactive: interactive,
		In: e.stdin, Out: stderr, Lang: lang, Now: e.now()})
	if !on {
		if flag == "on" && !share.Available && !quiet {
			_, _ = fmt.Fprintln(stderr, "--share on: anonymous sharing is not available in this version, nothing was sent.")
		}
		return
	}
	p := share.Build(rep, version(), command, d, e.now(), e.store.MonthID(e.now()))
	// A failed send is silent unless sharing was asked for explicitly.
	if err := e.send(p); err != nil && flag == "on" && !quiet {
		_, _ = fmt.Fprintf(stderr, "anonymous summary not sent: %v\n", err)
	}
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
		c.Share, c.Asked = cmd, e.now().UTC().Format("2006-01-02")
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
		}
		if share.Optout(e.getenv) {
			state = "off (DO_NOT_TRACK or ATTACKSCOUT_SHARE=0)"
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
(DO_NOT_TRACK=1 and ATTACKSCOUT_SHARE=0 always win).
See exactly what would be sent: attackscout-agent scan --share-preview
`
