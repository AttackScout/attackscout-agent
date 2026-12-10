package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/report"
)

// TestScanMarkdown: a report ready for a pull request, with the external
// audit link unless --no-audit-link, and --fail-on still applied.
func TestScanMarkdown(t *testing.T) {
	db := localDB(t)
	proj := filepath.Join(td, "project")
	code, out, _ := runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--format", "markdown", "--fail-on", "high", "--quiet")
	if code != ExitFindings {
		t.Fatalf("--fail-on high: %d\n%s", code, out)
	}
	for _, want := range []string{"### attackscout-agent: server scan", "| Severity | Finding | Where | Fix |", "CVE-2021-23337",
		"](https://osv.dev/vulnerability/", report.MarkdownAuditURL, "Checked with [attackscout-agent](" + report.RepoURL + ")"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	_, out, _ = runT(t, testEnv(), "scan", "--project", proj, "--db", db, "--format", "md", "--no-audit-link", "--lang", "fr", "--quiet")
	if strings.Contains(out, "attackscout.com") || !strings.Contains(out, "| Gravité | Constat | Où | Correctif |") {
		t.Fatalf("French Markdown without link:\n%s", out)
	}
	if code, _, errs := runT(t, testEnv(), "scan", "--format", "html"); code != ExitUsage || !strings.Contains(errs, "markdown") {
		t.Fatalf("%d %s", code, errs)
	}
}

// TestUserAgent: every request names the tool and its version, nothing else.
func TestUserAgent(t *testing.T) {
	var mu sync.Mutex
	var agents []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		agents = append(agents, r.Header.Get("User-Agent"))
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old, oldKEV, oldEOL, oldEPSS := archiveHost, kevURL, eolBase, epssURL
	archiveHost, kevURL, eolBase, epssURL = srv.URL, srv.URL+"/kev", srv.URL+"/eol", srv.URL+"/epss"
	defer func() { archiveHost, kevURL, eolBase, epssURL = old, oldKEV, oldEOL, oldEPSS }()
	oldV := Version
	Version = "9.8.7"
	defer func() { Version = oldV }()
	runT(t, testEnv(), "db", "update", "--db", t.TempDir(), "--ecosystems", "npm")
	if len(agents) == 0 {
		t.Fatal("no request")
	}
	want := "attackscout-agent/9.8.7 (+https://github.com/AttackScout/attackscout-agent)"
	for _, a := range agents {
		if a != want {
			t.Errorf("User-Agent %q, want %q", a, want)
		}
	}
}

func TestBadge(t *testing.T) {
	e := testEnv()
	code, out, _ := runT(t, e, "badge")
	want := "[![Checked with attackscout-agent](https://img.shields.io/badge/checked_with-attackscout--agent-1f6feb)](" + report.RepoURL + ")\n"
	if code != ExitOK || out != want {
		t.Fatalf("%d\n%q\nwant\n%q", code, out, want)
	}
	clean := writeReport(t, "clean.json", fEnv+","+fHSTS)
	_, out, _ = runT(t, e, "badge", "--report", clean, "--format", "url")
	if out != "https://img.shields.io/badge/attackscout--agent-no_high_finding-44cc11\n" {
		t.Fatal(out)
	}
	bad := writeReport(t, "bad.json", fPHP+","+fLodash+","+fLodash2)
	_, out, _ = runT(t, e, "badge", "--format", "html", "--report", bad)
	if !strings.Contains(out, `<a href="`+report.RepoURL+`"><img alt="attackscout-agent: 2 critical" src="https://img.shields.io/badge/attackscout--agent-2_critical-e05d44"></a>`) {
		t.Fatal(out)
	}
	high := writeReport(t, "high.json", fPHP)
	if _, out, _ = runT(t, e, "badge", "--report", high); !strings.Contains(out, "1_high-fe7d37") {
		t.Fatal(out)
	}
	if shieldsEscape("a b/é") != "a_b%2F%C3%A9" {
		t.Fatal(shieldsEscape("a b/é"))
	}
	for _, args := range [][]string{{"badge", "--format", "svg"}, {"badge", "extra"}, {"badge", "--nope"}, {"badge", "--report", filepath.Join(t.TempDir(), "missing.json")}} {
		if code, _, _ := runT(t, e, args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, out, _ := runT(t, e, "badge", "--help"); code != ExitOK || !strings.Contains(out, "Coming soon: --domain") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestInit(t *testing.T) {
	dir := t.TempDir()
	e := testEnv()
	e.getwd = func() (string, error) { return dir, nil }
	oldV := Version
	Version = "0.3.0"
	defer func() { Version = oldV }()

	code, out, _ := runT(t, e, "init", "github")
	path := filepath.Join(dir, ".github", "workflows", "attackscout-agent.yml")
	if code != ExitOK || !strings.Contains(out, path) {
		t.Fatalf("%d %s", code, out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"uses: AttackScout/attackscout-agent@v0.3.0", "pull-requests: write", "security-events: write", "fail-on: high", "pull_request:"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %q in\n%s", want, data)
		}
	}
	// never overwritten without --force
	if code, _, errs := runT(t, e, "init", "github"); code != ExitUsage || !strings.Contains(errs, "--force") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := runT(t, e, "init", "--force", "github"); code != ExitOK {
		t.Fatal(code)
	}
	// gitlab, in another directory, flags after the platform
	other := t.TempDir()
	if code, _, _ := runT(t, e, "init", "gitlab", "--dir", other); code != ExitOK {
		t.Fatal(code)
	}
	data, _ = os.ReadFile(filepath.Join(other, ".gitlab-ci.yml"))
	if !strings.Contains(string(data), "AttackScout/attackscout-agent/v0.3.0/ci/gitlab/attackscout-agent.gitlab-ci.yml") {
		t.Fatal(string(data))
	}
	// --stdout writes nothing
	empty := t.TempDir()
	code, out, _ = runT(t, e, "init", "github", "--stdout", "--dir", empty)
	if entries, _ := os.ReadDir(empty); code != ExitOK || len(entries) != 0 || !strings.HasPrefix(out, "# attackscout-agent") {
		t.Fatalf("%d %d %s", code, len(entries), out)
	}
	// a development build points to main
	Version = "dev"
	if _, out, _ = runT(t, e, "init", "github", "--stdout"); !strings.Contains(out, "attackscout-agent@main") {
		t.Fatal(out)
	}
	for _, args := range [][]string{{"init"}, {"init", "bitbucket"}, {"init", "github", "gitlab"}, {"init", "--nope"}} {
		if code, _, _ := runT(t, e, args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
	if code, out, _ := runT(t, e, "init", "--help"); code != ExitOK || !strings.Contains(out, "init github|gitlab") {
		t.Fatalf("%d %s", code, out)
	}
	// no working directory
	e.getwd = testEnv().getwd
	if code, _, _ := runT(t, e, "init", "github"); code != ExitUsage {
		t.Fatal(code)
	}
}
