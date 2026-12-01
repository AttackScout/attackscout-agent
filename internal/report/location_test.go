package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
)

func locSample() scan.Report {
	r := sample()
	c := inventory.Component{Kind: inventory.KindFramework, Name: "lodash", Version: "4.17.20", Ecosystem: "npm",
		Source: "/var/www/site/package-lock.json", InstallPath: "/var/www/site", DetectedBy: "file", Exact: true}
	r.Items = append(r.Items, scan.Item{Component: c, CVE: "not_checked"})
	r.Findings = append(r.Findings, scan.Finding{ID: "x", Check: "vulnerabilities", Severity: scan.High,
		Title: i18n.M("report.none"), Path: c.Source, Component: &c})
	return r
}

func TestLocationText(t *testing.T) {
	for lang, want := range map[string]string{
		"en": "found in /var/www/site (read from /var/www/site/package-lock.json)",
		"fr": "trouvé dans /var/www/site (lu dans /var/www/site/package-lock.json)",
	} {
		var b bytes.Buffer
		if err := Text(&b, locSample(), "0.2.3", lang, false); err != nil {
			t.Fatal(err)
		}
		if strings.Count(b.String(), want) < 2 {
			t.Errorf("%s: want %q on the component and the finding:\n%s", lang, want, b.String())
		}
		if strings.Contains(b.String(), "CVEs not checked\n") || strings.Contains(b.String(), "CVE non vérifiées\n") {
			t.Errorf("%s: bare \"not checked\" label left", lang)
		}
	}
}

func TestLocationJSONAndSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, locSample(), "0.2.3", "en"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"install_path": "/var/www/site"`) || !strings.Contains(b.String(), `"detected_by": "file"`) {
		t.Errorf("JSON without location:\n%s", b.String())
	}
	b.Reset()
	if err := SARIF(&b, locSample(), "0.2.3", "en"); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	for _, res := range log.Runs[0].Results {
		if res.RuleID == "x" {
			if res.Properties["install_path"] != "/var/www/site" || res.Properties["detection_source"] != "/var/www/site/package-lock.json" || res.Properties["detected_by"] != "file" {
				t.Errorf("SARIF properties: %v", res.Properties)
			}
			return
		}
	}
	t.Error("result x missing")
}
