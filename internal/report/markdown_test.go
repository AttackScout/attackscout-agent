package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

func TestMarkdown(t *testing.T) {
	r := sample()
	r.Findings[0].Vuln.KEV = true
	r.Findings[0].Vuln.URL = "https://osv.dev/vulnerability/GO-2099-0001"
	r.Exploited, r.BaselineHidden = 1, make([]scan.Finding, 3)
	// a finding found by its component only, with a pipe in its path
	dep := inventory.Component{Name: "dep", Version: "1.0.0", InstallPath: "/srv/a|b"}
	r.Findings = append(r.Findings, scan.Finding{ID: "x", Severity: scan.Medium, Title: i18n.M("eol.supported", "PHP", "8.3.1", "8.3"), Component: &dep})
	var b bytes.Buffer
	if err := Markdown(&b, r, "0.3.0", "en", true); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"### attackscout-agent: server scan", "Summary: 1 critical, 0 high, 1 medium, 0 low, 1 info",
		"> **1 vulnerabilities are exploited in the wild", "| **CRITICAL** |", "([GO-2099-0001](https://osv.dev/vulnerability/GO-2099-0001)) **exploited in the wild**",
		"`/srv/infra/.terraform.lock.hcl`", "`/srv/a\\|b`", "CISA KEV list not downloaded", "3 findings already in the baseline",
		MarkdownAuditURL, "Checked with [attackscout-agent](" + RepoURL + ") 0.3.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestMarkdownEmptyAndLong(t *testing.T) {
	r := scan.Report{KEVLoaded: true}
	var b bytes.Buffer
	_ = Markdown(&b, r, "0.3.0", "fr", false)
	if out := b.String(); !strings.Contains(out, "Aucun constat.") || strings.Contains(out, "attackscout.com") || strings.Contains(out, "KEV") {
		t.Fatal(out)
	}
	for i := 0; i < maxMarkdownRows+7; i++ {
		r.Findings = append(r.Findings, scan.Finding{ID: "f", Severity: scan.Low, Title: i18n.M("eol.supported", "PHP", "8.3.1", "8.3"), Vuln: &vulns.Vuln{ID: "CVE-1"}})
	}
	b.Reset()
	_ = Markdown(&b, r, "0.3.0", "en", true)
	if out := b.String(); strings.Count(out, "| LOW |") != maxMarkdownRows || !strings.Contains(out, "... and 7 more findings") {
		t.Fatal(out)
	}
	if mdCode("") != "" || mdCode("a`b") != "`a'b`" {
		t.Fatal(mdCode("a`b"))
	}
}
