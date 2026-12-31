package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

func TestBaselineRoundTrip(t *testing.T) {
	r := sample()
	r.Root = t.TempDir() // a full path on this system
	lodash := inventory.Component{Kind: inventory.KindDependency, Name: "lodash", Version: "4.17.20", Ecosystem: "npm"}
	ghsa := vulns.Vuln{ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}}
	r.Findings = append(r.Findings, scan.Finding{ID: "vulnerable-component", Severity: scan.High, Component: &lodash, Vuln: &ghsa})
	var b bytes.Buffer
	if err := JSON(&b, r, "0.2.4", "en"); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "base.json")
	_ = os.WriteFile(p, b.Bytes(), 0o600)
	base, err := LoadBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	// an upgrade that keeps the CVE is not new; a new path is
	up := lodash
	up.Version = "4.17.20-patched"
	next := append([]scan.Finding{}, r.Findings...)
	next = append(next, scan.Finding{ID: "vulnerable-component", Component: &up, Vuln: &ghsa}, scan.Finding{ID: "sensitive-env", Path: "/new/.env"})
	kept, hidden, unused := base.Filter(next, r.Root)
	if len(kept) != 1 || kept[0].Path != "/new/.env" || len(hidden) != len(next)-1 || !unused.IsZero() {
		t.Fatalf("kept %+v hidden %d %+v", kept, len(hidden), unused)
	}
	r.Findings, r.BaselineHidden, r.EPSSFiltered = kept, hidden, 2
	var txt bytes.Buffer
	_ = TextWith(&txt, r, "0.2.4", "fr", TextOptions{Explain: true})
	for _, want := range []string{"masqués (--baseline)", "vulnerable-component: CVE-2021-23337 lodash", "--min-epss", "en clair"} {
		if !strings.Contains(txt.String(), want) {
			t.Errorf("missing %q:\n%s", want, txt.String())
		}
	}
	for _, bad := range []string{"{", `{"tool":"trivy"}`} {
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if _, err := LoadBaseline(p); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := LoadBaseline(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Error("missing file accepted")
	}
}
