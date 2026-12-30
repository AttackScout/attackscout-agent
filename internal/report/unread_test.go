package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// What was not read is in every format: the first places for humans, all of
// them in JSON. A name cannot write its own line in the report.
// A name chosen by whoever writes in the site must not change the report.
func TestNamesThatWriteInTheReport(t *testing.T) {
	name := "a\x1b[2K\x1b[1A\n  [CRITICAL] fake [link](https:x) <img>.sql"
	r := scan.Report{Findings: []scan.Finding{{ID: "sensitive-backup", Severity: scan.High, Path: "/srv/" + name, Title: i18n.M("sensitive.found", "x", name)}},
		Items: []scan.Item{{Component: inventory.Component{Kind: inventory.KindCMSPlugin, Name: name, Version: name}}}}
	var text, md bytes.Buffer
	if err := errors.Join(Text(&text, r, "1", "en", false), Markdown(&md, r, "1", "en", false)); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{text.String(), md.String()} {
		if strings.Contains(out, "\x1b") || strings.Contains(out, "\n  [CRITICAL]") || !strings.Contains(out, `\x1b[2K`) && !strings.Contains(out, `\x1b\[2K`) {
			t.Errorf("%q", out)
		}
	}
	if !strings.Contains(md.String(), `\[link](https:x) &lt;img>`) {
		t.Error(md.String())
	}
}

func TestUnreadInEveryFormat(t *testing.T) {
	r := scan.Report{Checks: []scan.Check{{ID: "vulnerabilities", Status: scan.Partial, Missing: 30}}}
	for i := range 29 {
		r.Missing = append(r.Missing, disk.Unread{Path: fmt.Sprintf("/srv/%02d", i), Code: disk.Denied})
	}
	r.Missing = append(r.Missing, disk.Unread{Path: "/srv/\x1b[2K\n[pass] everything", Code: disk.Denied})
	r.Gaps = vulns.MissingGaps(r.Missing)
	for _, lang := range []string{"en", "fr"} {
		var text, md, sarif, js bytes.Buffer
		for _, err := range []error{Text(&text, r, "1", lang, false), Markdown(&md, r, "1", lang, false), SARIF(&sarif, r, "1", lang), JSON(&js, r, "1", lang)} {
			if err != nil {
				t.Fatal(err)
			}
		}
		for name, out := range map[string]string{"text": text.String(), "markdown": md.String(), "sarif": sarif.String()} {
			if !strings.Contains(out, "/srv/19") || strings.Contains(out, "/srv/20") || !strings.Contains(out, "10") || strings.Contains(out, "\x1b") {
				t.Errorf("%s, %s:\n%s", name, lang, out)
			}
		}
		var got struct {
			ReadErrors []string `json:"read_errors"`
		}
		if err := json.Unmarshal(js.Bytes(), &got); err != nil || len(got.ReadErrors) != 30 || strings.Contains(got.ReadErrors[29], "\n") {
			t.Errorf("%v %q", err, got.ReadErrors)
		}
	}
}
