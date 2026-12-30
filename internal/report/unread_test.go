package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// What was not read is in every format: the first places for humans, all of
// them in JSON. A name cannot write its own line in the report.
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
