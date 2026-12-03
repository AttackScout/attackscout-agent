package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeReport(t *testing.T, name, findings string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	data := `{"tool":"attackscout-agent","version":"0.2.4","findings":[` + findings + `]}`
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	fPHP     = `{"id":"php-eol","severity":"high","message":"PHP 8.0.30 is end of life","path":"php -v","component":{"name":"PHP","version":"8.0.30"}}`
	fLodash  = `{"id":"vulnerable-component","severity":"critical","message":"lodash 4.17.20 | CVE-2021-23337","path":"/srv/app/package-lock.json","component":{"name":"lodash","version":"4.17.20"},"vulnerability":{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"fixed":"4.17.21","kev":false}}`
	fLodash2 = `{"id":"vulnerable-component","severity":"critical","message":"lodash 4.17.19","path":"/srv/app/package-lock.json","component":{"name":"lodash","version":"4.17.19"},"vulnerability":{"id":"CVE-2021-23337","fixed":"4.17.21"}}`
	fEnv     = `{"id":"sensitive-file","severity":"medium","message":".env is readable","fix":"Move .env out of the web root","path":"/var/www/.env"}`
	fHSTS    = `{"id":"header-hsts","severity":"low","message":"HSTS is missing"}`
)

func TestDiff(t *testing.T) {
	e := envWithStore(t)
	old := writeReport(t, "old.json", fPHP+","+fLodash+","+fHSTS)
	cur := writeReport(t, "new.json", fLodash2+","+fEnv+","+fHSTS)

	// text: the lodash upgrade that keeps the CVE is unchanged
	code, out, _ := runT(t, e, "diff", old, cur)
	for _, want := range []string{"1 new, 1 fixed, 2 unchanged", "New (1)", "[MEDIUM] sensitive-file: .env is readable", "found: /var/www/.env",
		"fix: Move .env out of the web root", "Fixed (1)", "[HIGH] php-eol", "Follow this domain from the outside"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if code != ExitOK || strings.Contains(out, "Unchanged") {
		t.Fatalf("%d\n%s", code, out)
	}
	// flags after the files, unchanged listed, French
	_, out, _ = runT(t, e, "diff", old, "--unchanged", cur, "--lang", "fr")
	if !strings.Contains(out, "1 nouveaux, 1 corrigés, 2 inchangés") || !strings.Contains(out, "Inchangés (2)") || !strings.Contains(out, "[CRITICAL] vulnerable-component") {
		t.Fatal(out)
	}
	// --fail-on is about new findings only
	if code, _, _ := runT(t, e, "diff", old, cur, "--fail-on", "medium"); code != ExitFindings {
		t.Fatal("new medium must fail at medium")
	}
	if code, _, _ := runT(t, e, "diff", old, cur, "--fail-on", "high"); code != ExitOK {
		t.Fatal("the unchanged critical must not fail")
	}
	// json
	_, out, _ = runT(t, e, "diff", "--format", "json", old, cur)
	var got struct {
		Tool   string         `json:"tool"`
		Counts map[string]int `json:"counts"`
		New    []struct {
			ID  string `json:"id"`
			CVE string `json:"cve"`
		} `json:"new"`
		Unchanged []struct {
			CVE   string `json:"cve"`
			Fixed string `json:"fixed"`
		} `json:"unchanged"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err, out)
	}
	if got.Tool != "attackscout-agent" || got.Counts["new"] != 1 || got.Counts["fixed"] != 1 || got.New[0].ID != "sensitive-file" ||
		got.Unchanged[0].CVE != "CVE-2021-23337" || got.Unchanged[0].Fixed != "4.17.21" {
		t.Fatalf("%+v", got)
	}
	// markdown: a table for a pull request comment, pipes escaped
	lodashNew := writeReport(t, "lodash.json", fLodash)
	_, out, _ = runT(t, e, "diff", old, lodashNew, "--format", "markdown")
	for _, want := range []string{"### attackscout-agent: 0 new, 2 fixed, 1 unchanged", "| State | Severity | Finding | Where |",
		"| fixed | high | PHP 8.0.30 is end of life | `php -v` |", "https://github.com/AttackScout/attackscout-agent"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	_, out, _ = runT(t, e, "diff", writeReport(t, "a.json", ""), lodashNew, "--format", "markdown", "--lang", "fr")
	if !strings.Contains(out, "| **nouveau** | critical | lodash 4.17.20 \\| CVE-2021-23337 |") {
		t.Fatal(out)
	}
	// a new CVE without a fix sentence: the fixed version is shown (French)
	_, out, _ = runT(t, e, "diff", writeReport(t, "b.json", ""), lodashNew, "--lang", "fr")
	if !strings.Contains(out, "correctif : Mettre lodash à jour en 4.17.21 ou plus") || !strings.Contains(out, "trouvé : /srv/app/package-lock.json") {
		t.Fatal(out)
	}
	// no change
	_, out, _ = runT(t, e, "diff", old, old)
	if !strings.Contains(out, "No change in the findings.") || strings.Contains(out, "Follow this domain") {
		t.Fatal(out)
	}
	_, out, _ = runT(t, e, "diff", old, old, "--format", "markdown")
	if !strings.Contains(out, "No change in the findings.") {
		t.Fatal(out)
	}
}

func TestDiffErrors(t *testing.T) {
	e := envWithStore(t)
	old := writeReport(t, "old.json", fPHP)
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte(`{"tool":"other","findings":[]}`), 0o600)
	for _, args := range [][]string{
		{"diff"}, {"diff", old}, {"diff", old, old, old},
		{"diff", old, old, "--format", "sarif"}, {"diff", old, old, "--fail-on", "huge"}, {"diff", old, old, "--lang", "xx"},
		{"diff", old, old, "--nope"}, {"diff", filepath.Join(t.TempDir(), "missing.json"), old}, {"diff", old, bad},
	} {
		if code, _, _ := runT(t, e, args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, out, _ := runT(t, e, "diff", "--help"); code != ExitOK || !strings.Contains(out, "diff OLD NEW") {
		t.Fatal(code)
	}
}
