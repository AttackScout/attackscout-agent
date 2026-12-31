package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/share"
)

// npmOnly is a project with the package-lock.json only (npm is checked).
func npmOnly(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	data, err := os.ReadFile(filepath.Join(td, "project", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func envWithStore(t *testing.T) env {
	e := testEnv()
	e.store = share.Store{Dir: t.TempDir()}
	return e
}

func TestAffected(t *testing.T) {
	db := localDB(t)
	proj := npmOnly(t)
	code, out, _ := runT(t, testEnv(), "affected", "cve-2021-23337", "--project", proj, "--db", db)
	if code != ExitFindings || !strings.Contains(out, "CVE-2021-23337: AFFECTED (1 component(s))") ||
		!strings.Contains(out, "lodash 4.17.20") || !strings.Contains(out, "found in") || !strings.Contains(out, "4.17.21") ||
		!strings.Contains(out, "utm_source=attackscout-agent") {
		t.Fatalf("%d\n%s", code, out)
	}
	// by the GHSA identifier too
	if code, _, _ = runT(t, testEnv(), "affected", "GHSA-35jh-r3h4-6jhm", "--project", proj, "--db", db); code != ExitFindings {
		t.Fatal(code)
	}
	code, out, _ = runT(t, testEnv(), "affected", "CVE-2099-0001", "--project", proj, "--db", db, "--lang", "fr")
	if code != ExitUnknown || !strings.Contains(out, "inconnu, rien ne permet") {
		t.Fatalf("%d\n%s", code, out)
	}
	// Packagist and PyPI are not downloaded: cannot tell
	code, out, _ = runT(t, testEnv(), "affected", "CVE-2099-0001", "--project", filepath.Join(td, "project"), "--db", db)
	if code != ExitUnknown || !strings.Contains(out, "unknown") || !strings.Contains(out, "PyPI") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = runT(t, testEnv(), "affected", "CVE-2021-23337", "--project", proj, "--db", db, "--json")
	var r affectedResult
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != ExitFindings || r.Status != "affected" || len(r.Matches) != 1 {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	for _, args := range [][]string{{"affected"}, {"affected", "--json"}, {"affected", "not-an-id!"}, {"affected", "CVE-2021-23337", "--lang", "xx"},
		{"affected", "CVE-2021-23337", "--share", "maybe"}, {"affected", "CVE-2021-23337", "--nope"}} {
		if code, _, _ := runT(t, testEnv(), args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, out, _ := runT(t, testEnv(), "affected", "--help"); code != ExitOK || !strings.Contains(out, "affected CVE-ID") {
		t.Fatal(code)
	}
}

func TestExplain(t *testing.T) {
	db := localDB(t)
	proj := npmOnly(t)
	_, out, _ := runT(t, testEnv(), "scan", "--project", proj, "--db", db)
	if strings.Contains(out, "in plain words: ") || !strings.Contains(out, "add --explain") {
		t.Fatalf("explain shown without --explain:\n%s", out)
	}
	_, out, _ = runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--explain", "--lang", "fr")
	for _, want := range []string{"en clair", "risque", "première action", "https://attackscout.com/fr/logiciels-fin-de-vie?utm_source=attackscout-agent", "utm_campaign=explain"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	_, out, _ = runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--json")
	if !strings.Contains(out, `"explain": {`) || !strings.Contains(out, `"plain":`) {
		t.Fatalf("no explanation in JSON:\n%s", out)
	}
}

func TestBaseline(t *testing.T) {
	db := localDB(t)
	proj := npmOnly(t)
	base := filepath.Join(t.TempDir(), "base.json")
	if code, _, errs := runT(t, hereEnv(), "scan", "--root", proj, "--project", proj, "--db", db, "--format", "json", "--output", base); code != ExitOK {
		t.Fatal(errs)
	}
	code, out, _ := runT(t, hereEnv(), "scan", "--root", proj, "--project", proj, "--db", db, "--baseline", base, "--fail-on", "low")
	if code != ExitOK || !strings.Contains(out, "vulnerable-component: CVE-2021-23337 lodash") || !strings.Contains(out, "already in the baseline report are hidden") {
		t.Fatalf("%d\n%s", code, out)
	}
	// without --root, nothing says that it is the same directory
	if code, out, _ = runT(t, hereEnv(), "scan", "--project", proj, "--db", db, "--baseline", base, "--fail-on", "low"); code != ExitFindings || !strings.Contains(out, "nothing is hidden: give the same --root") {
		t.Fatalf("%d\n%s", code, out)
	}
	// without the baseline, the CVE fails the build
	if code, _, _ = runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--fail-on", "low"); code != ExitFindings {
		t.Fatal(code)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte(`{"tool":"other"}`), 0o600)
	for _, p := range []string{bad, filepath.Join(t.TempDir(), "missing.json")} {
		if code, _, _ := runT(t, testEnv(), "scan", "--baseline", p); code != ExitUsage {
			t.Errorf("%s: %d", p, code)
		}
	}
}

func TestMinEPSS(t *testing.T) {
	db := localDB(t)
	if err := os.MkdirAll(filepath.Join(db, "epss"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(db, "epss", "epss_scores-current.csv.gz"), epssGz(t), 0o600); err != nil {
		t.Fatal(err)
	}
	proj := npmOnly(t)
	_, out, _ := runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--min-epss", "0.5")
	if strings.Contains(out, "CVE-2021-23337") || !strings.Contains(out, "under the --min-epss threshold") {
		t.Fatalf("not filtered:\n%s", out)
	}
	_, out, _ = runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--min-epss", "0.3")
	if !strings.Contains(out, "CVE-2021-23337") {
		t.Fatalf("filtered too much:\n%s", out)
	}
	// no EPSS file: warned, nothing hidden
	_, out, errs := runT(t, testEnv(), "scan", "--project", proj, "--db", localDB(t), "--min-epss", "0.5")
	if !strings.Contains(out, "CVE-2021-23337") || !strings.Contains(errs, "--min-epss ignored") {
		t.Fatalf("%s\n%s", out, errs)
	}
	for _, v := range []string{"-0.1", "1.5"} {
		if code, _, _ := runT(t, testEnv(), "scan", "--min-epss", v); code != ExitUsage {
			t.Errorf("%s: %d", v, code)
		}
	}
}

func TestShareUnavailable(t *testing.T) {
	share.Available = false
	defer func() { share.Available = true }()
	e := envWithStore(t)
	sent := 0
	e.send = func(share.Payload) error { sent++; return nil }
	e.interactive, e.stdin = func() bool { return true }, strings.NewReader("y\n")
	code, _, errs := runT(t, e, "scan", "--project", npmOnly(t), "--share", "on")
	if code != ExitOK || sent != 0 || !strings.Contains(errs, "not available in this version") {
		t.Fatalf("%d sent=%d %q", code, sent, errs)
	}
	// no question while unavailable
	_, _, errs = runT(t, e, "scan", "--project", npmOnly(t))
	if strings.Contains(errs, "May this tool send") || sent != 0 {
		t.Fatal("question asked while unavailable")
	}
	_, _, errs = runT(t, e, "scan", "--project", npmOnly(t), "--share-preview")
	if !strings.Contains(errs, `"schema": 1`) || strings.Contains(errs, npmOnly(t)) || sent != 0 {
		t.Fatalf("preview: %s", errs)
	}
	if code, _, _ := runT(t, e, "scan", "--share", "maybe"); code != ExitUsage {
		t.Fatal(code)
	}
}

func TestShareCommand(t *testing.T) {
	e := envWithStore(t)
	code, out, _ := runT(t, e, "share")
	if code != ExitOK || !strings.Contains(out, "off (not asked yet") || !strings.Contains(out, "Never shared: host name") ||
		!strings.Contains(out, "only with your consent") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out, errs := runT(t, e, "share", "on"); code != ExitOK || !strings.Contains(out, "anonymous sharing: on") || errs != "" {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if _, out, _ = runT(t, e, "share", "status"); !strings.Contains(out, "on (saved on 2026-11-25)") {
		t.Fatal(out)
	}
	if code, _, _ := runT(t, e, "share", "off"); code != ExitOK {
		t.Fatal(code)
	}
	e.getenv = func(k string) string {
		if k == "DO_NOT_TRACK" {
			return "1"
		}
		return ""
	}
	if _, out, _ = runT(t, e, "share", "status"); !strings.Contains(out, "DO_NOT_TRACK") {
		t.Fatal(out)
	}
	if code, out, _ := runT(t, e, "share", "--help"); code != ExitOK || !strings.Contains(out, "What is shared") {
		t.Fatal(code)
	}
	if code, _, _ := runT(t, e, "share", "maybe"); code != ExitUsage {
		t.Fatal(code)
	}
	e.store = share.Store{Dir: filepath.Join(t.TempDir(), "file")}
	_ = os.WriteFile(e.store.Dir, []byte("x"), 0o600) // a file where the directory should be
	if code, _, _ := runT(t, e, "share", "on"); code != ExitUsage {
		t.Fatal(code)
	}
}

// Sharing needs consent. Without a terminal (CI, cron, pipes) nothing is
// sent and nothing is asked; in a terminal the question is asked once and
// only a yes sends. A failure to send is silent and never changes the exit
// code; the summary never holds a path.
func TestShareOptIn(t *testing.T) {
	proj := npmOnly(t)
	var got []share.Payload
	newEnv := func(t *testing.T, tty bool, answer string) env {
		e := envWithStore(t)
		e.send = func(p share.Payload) error { got = append(got, p); return errors.New("offline") }
		e.interactive, e.stdin = func() bool { return tty }, strings.NewReader(answer)
		return e
	}
	// no terminal: nothing sent, nothing asked, nothing saved
	got = nil
	e := newEnv(t, false, "y\n")
	code, _, errs := runT(t, e, "scan", "--project", proj, "--db", localDB(t))
	if code != ExitOK || len(got) != 0 || strings.Contains(errs, "May this tool send") {
		t.Fatalf("%d %d %s", code, len(got), errs)
	}
	if _, ok := e.store.Load(); ok {
		t.Fatal("choice saved without a terminal")
	}
	// CI with a terminal: no question either
	e = newEnv(t, true, "y\n")
	e.getenv = func(k string) string {
		if k == "GITHUB_ACTIONS" {
			return "true"
		}
		return ""
	}
	if _, _, errs = runT(t, e, "scan", "--project", proj); len(got) != 0 || strings.Contains(errs, "May this tool send") {
		t.Fatalf("CI: %d %s", len(got), errs)
	}
	// --quiet in a terminal: no question
	e = newEnv(t, true, "y\n")
	if _, _, errs = runT(t, e, "scan", "--project", proj, "--quiet"); len(got) != 0 || errs != "" {
		t.Fatalf("quiet: %d %q", len(got), errs)
	}
	// terminal, Enter: no, saved, not asked again
	e = newEnv(t, true, "\n")
	_, _, errs = runT(t, e, "scan", "--project", proj, "--lang", "fr")
	if len(got) != 0 || !strings.Contains(errs, "Cet outil peut-il envoyer") {
		t.Fatalf("%d %s", len(got), errs)
	}
	e.stdin = strings.NewReader("y\n")
	if _, _, errs = runT(t, e, "scan", "--project", proj); len(got) != 0 || strings.Contains(errs, "May this tool send") {
		t.Fatalf("asked again after no: %s", errs)
	}
	// terminal, yes: one summary without any path, then no question
	e = newEnv(t, true, "y\n")
	code, out, errs := runT(t, e, "scan", "--project", proj, "--db", localDB(t))
	if code != ExitOK || !strings.Contains(errs, "May this tool send") || len(got) != 1 || !strings.Contains(errs, "not delivered") {
		t.Fatalf("%d %d\n%s\n%s", code, len(got), out, errs)
	}
	data, _ := json.Marshal(got[0])
	if strings.Contains(string(data), filepath.ToSlash(proj)) || strings.Contains(string(data), "package-lock") ||
		!strings.Contains(string(data), "CVE-2021-23337") || len(got[0].MonthID) != 16 {
		t.Fatalf("payload: %s", data)
	}
	e.interactive = func() bool { return false } // the saved yes holds without a terminal
	if _, _, errs = runT(t, e, "scan", "--project", proj, "--quiet"); errs != "" || len(got) != 2 {
		t.Fatalf("%d %s", len(got), errs)
	}
	// affected shares only the findings of its CVE
	_, _, _ = runT(t, e, "affected", "CVE-2021-23337", "--project", proj, "--db", localDB(t))
	if len(got) != 3 || got[2].Command != "affected" || len(got[2].Findings) != 1 {
		t.Fatalf("%+v", got[len(got)-1])
	}
	// --share off, ATTACKSCOUT_SHARE=0 and DO_NOT_TRACK=1 win over the saved yes
	_, _, _ = runT(t, e, "scan", "--project", proj, "--share", "off")
	for _, kv := range [][2]string{{"ATTACKSCOUT_SHARE", "0"}, {"DO_NOT_TRACK", "1"}} {
		e.getenv = func(k string) string {
			if k == kv[0] {
				return kv[1]
			}
			return ""
		}
		_, _, _ = runT(t, e, "scan", "--project", proj, "--share", "on")
	}
	if len(got) != 3 {
		t.Fatalf("sent despite a withdrawal: %d", len(got))
	}
	e.getenv = func(string) string { return "" }
	// --share on reports a failed send; "share off" withdraws for good
	_, _, errs = runT(t, e, "scan", "--project", proj, "--share", "on")
	if len(got) != 4 || !strings.Contains(errs, "not delivered to "+share.Endpoint+": offline") {
		t.Fatalf("%d %s", len(got), errs)
	}
	_, _, _ = runT(t, e, "share", "off")
	_, _, _ = runT(t, e, "scan", "--project", proj)
	if len(got) != 4 {
		t.Fatal("sent after share off")
	}
	// explicit consent without a terminal: share on, ATTACKSCOUT_SHARE=1
	e = newEnv(t, false, "")
	_, _, _ = runT(t, e, "share", "on")
	_, _, _ = runT(t, e, "scan", "--project", proj)
	e = newEnv(t, false, "")
	e.getenv = func(k string) string {
		if k == "ATTACKSCOUT_SHARE" {
			return "1"
		}
		return ""
	}
	_, _, _ = runT(t, e, "scan", "--project", proj)
	if len(got) != 6 {
		t.Fatalf("explicit consent: %d", len(got))
	}
}
