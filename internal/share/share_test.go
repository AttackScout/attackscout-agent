package share

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

var now = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func sample() scan.Report {
	php := inventory.Component{Kind: inventory.KindRuntime, Name: "php", Version: "8.1.2", Source: "/srv/acme-secret/php", InstallPath: "/opt/acme"}
	private := inventory.Component{Kind: inventory.KindDependency, Name: "@acme/billing-internal", Version: "1.0.0", Ecosystem: "npm", Source: "/srv/acme/package-lock.json"}
	lodash := inventory.Component{Kind: inventory.KindDependency, Name: "lodash", Version: "4.17.20", Ecosystem: "npm", Source: "/srv/acme/package-lock.json"}
	v := vulns.Vuln{ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}, Severity: "high", KEV: true}
	return scan.Report{CVEMode: "offline", Root: "/srv/acme", Nginx: "/etc/nginx",
		Items: []scan.Item{{Component: php}, {Component: private}, {Component: lodash, Vulns: []vulns.Vuln{v}}, {Component: php}},
		Findings: []scan.Finding{
			{ID: "vulnerable-component", Severity: scan.Critical, Path: "/srv/acme/package-lock.json", Vuln: &v, Component: &lodash},
			{ID: "sensitive-env", Severity: scan.Critical, Path: "/srv/acme/.env"},
			{ID: "sensitive-env", Severity: scan.Critical, Path: "/srv/acme/sub/.env"},
			{ID: "header-csp-missing", Severity: scan.Low, Path: "/etc/nginx"},
		}}
}

func TestBuildIsAnonymous(t *testing.T) {
	p := Build(sample(), "0.2.4", "scan", 1500*time.Millisecond, now, "0123456789abcdef")
	data, _ := json.Marshal(p)
	s := string(data)
	for _, leak := range []string{"/srv", "acme", "/etc", ".env\"", "package-lock", "/opt"} {
		if strings.Contains(s, leak) {
			t.Errorf("payload leaks %q: %s", leak, s)
		}
	}
	if p.Schema != 1 || p.AgentVersion != "0.2.4" || p.Command != "scan" || p.DurationMS != 1500 || p.Date != "2026-12-02" || p.CVEMode != "offline" {
		t.Fatalf("%+v", p)
	}
	if len(p.Technologies) != 2 || p.Technologies[0].Name != "php" || p.Technologies[1].Name != "lodash" {
		t.Fatalf("technologies: %+v", p.Technologies)
	}
	if len(p.Findings) != 3 || p.Findings[0].ID != "CVE-2021-23337" || !p.Findings[0].KEV {
		t.Fatalf("findings: %+v", p.Findings)
	}
	if p.Counts["critical"] != 3 || p.Counts["low"] != 1 {
		t.Fatalf("counts: %v", p.Counts)
	}
	if p.OS == "" || p.Arch == "" {
		t.Fatal("os/arch empty")
	}
}

func TestBuildLimitsAndCleaning(t *testing.T) {
	var r scan.Report
	for i := 0; i < 300; i++ {
		r.Items = append(r.Items, scan.Item{Component: inventory.Component{Kind: inventory.KindRuntime, Name: "php" + strings.Repeat("x", i%3) + string(rune('a'+i%26)), Version: "1.0." + string(rune('0'+i%10)) + "\n<script>"}})
	}
	for i := 0; i < 600; i++ {
		r.Findings = append(r.Findings, scan.Finding{ID: "id-" + strings.Repeat("a", i), Severity: scan.Info})
	}
	p := Build(r, "", "scan", 0, now, "")
	if len(p.Technologies) > maxTechnologies || len(p.Findings) > maxFindings || p.AgentVersion != "dev" || p.CVEMode != "none" {
		t.Fatalf("%d %d %q %q", len(p.Technologies), len(p.Findings), p.AgentVersion, p.CVEMode)
	}
	for _, x := range p.Technologies {
		if strings.ContainsAny(x.Version, "<>\n") {
			t.Fatalf("not cleaned: %q", x.Version)
		}
	}
	for _, f := range p.Findings {
		if len(f.ID) > 80 {
			t.Fatalf("too long: %d", len(f.ID))
		}
	}
	if orOther("plan9", knownOS) != "other" || orOther("linux", knownOS) != "linux" {
		t.Fatal("orOther")
	}
}

func env(m map[string]string) Env { return func(k string) string { return m[k] } }

func TestDecide(t *testing.T) {
	base := func(t *testing.T) Decision {
		return Decision{Getenv: env(nil), Store: Store{Dir: t.TempDir()}, Now: now, Lang: "en"}
	}
	ask := func(t *testing.T, answer string) (Decision, *strings.Builder) {
		d := base(t)
		var out strings.Builder
		d.Interactive, d.In, d.Out = true, strings.NewReader(answer), &out
		return d, &out
	}
	// not interactive (no terminal, cron, --quiet): off, no question, nothing saved
	d := base(t)
	if Decide(d) {
		t.Fatal("non-interactive default must not share")
	}
	if _, ok := d.Store.Load(); ok {
		t.Fatal("a choice was saved without an answer")
	}
	// interactive: the question is asked once; only a yes shares
	d, out := ask(t, "o\n")
	d.Lang = "fr"
	if !Decide(d) || !strings.Contains(out.String(), "Partager vos résultats de façon anonyme") || !strings.Contains(out.String(), "[o/N]") {
		t.Fatal(out.String())
	}
	if c, ok := d.Store.Load(); !ok || c.Share != "on" || c.Asked != "2026-12-02" {
		t.Fatalf("%+v", c)
	}
	out.Reset()
	d.In = strings.NewReader("n\n")
	if !Decide(d) || out.Len() != 0 {
		t.Fatal("asked twice")
	}
	for _, yes := range []string{"y\n", "YES\n", " oui \r\n", "y"} {
		if d, out := ask(t, yes); !Decide(d) || !strings.Contains(out.String(), "[y/N]") {
			t.Errorf("%q", yes)
		}
	}
	// Enter, no or anything else: off, saved, not asked again
	for _, no := range []string{"\n", "n\n", "non\n", "maybe\n"} {
		d, _ := ask(t, no)
		if Decide(d) {
			t.Errorf("%q shared", no)
		}
		if c, ok := d.Store.Load(); !ok || c.Share != "off" {
			t.Errorf("%q: %+v", no, c)
		}
	}
	// no answer at all (closed input): off, not saved, asked again next time
	d, _ = ask(t, "")
	if Decide(d) {
		t.Fatal("EOF shared")
	}
	if _, ok := d.Store.Load(); ok {
		t.Fatal("EOF saved a choice")
	}
	// CI: no question even with a terminal
	d, out = ask(t, "y\n")
	d.Getenv = env(map[string]string{"CI": "true"})
	if Decide(d) || out.Len() != 0 {
		t.Fatal("asked in CI")
	}
	// explicit consent without a terminal: --share on, ATTACKSCOUT_SHARE=1, a saved on
	d = base(t)
	d.Flag = "on"
	if !Decide(d) {
		t.Fatal("--share on")
	}
	d = base(t)
	d.Getenv = env(map[string]string{"ATTACKSCOUT_SHARE": "1", "CI": "1"})
	if !Decide(d) {
		t.Fatal("ATTACKSCOUT_SHARE=1")
	}
	d = base(t)
	_ = d.Store.Save(Choice{Share: "on"})
	if !Decide(d) {
		t.Fatal("saved on")
	}
	// withdrawal: --share off, saved off, ATTACKSCOUT_SHARE=0, DO_NOT_TRACK=1
	d.Flag = "off"
	if Decide(d) {
		t.Fatal("--share off")
	}
	d = base(t)
	_ = d.Store.Save(Choice{Share: "off"})
	if Decide(d) {
		t.Fatal("saved off")
	}
	d = base(t)
	_ = d.Store.Save(Choice{Share: "on"})
	d.Flag = "on"
	for _, k := range []string{"DO_NOT_TRACK=1", "ATTACKSCOUT_SHARE=0"} {
		n, v, _ := strings.Cut(k, "=")
		d.Getenv = env(map[string]string{n: v})
		if Decide(d) {
			t.Fatalf("%s must win over --share on and a saved on", k)
		}
	}
	// DO_NOT_TRACK wins over ATTACKSCOUT_SHARE=1
	d.Getenv = env(map[string]string{"DO_NOT_TRACK": "1", "ATTACKSCOUT_SHARE": "1"})
	if Decide(d) {
		t.Fatal("DO_NOT_TRACK must win over ATTACKSCOUT_SHARE=1")
	}
	// DO_NOT_TRACK: no question either
	d, out = ask(t, "y\n")
	d.Getenv = env(map[string]string{"DO_NOT_TRACK": "1"})
	if Decide(d) || out.Len() != 0 {
		t.Fatal("asked with DO_NOT_TRACK")
	}
	// unavailable: nothing, whatever the flag
	Available = false
	defer func() { Available = true }()
	d.Getenv, d.Flag = env(nil), "on"
	if Decide(d) {
		t.Fatal("unavailable")
	}
}

func TestInCI(t *testing.T) {
	if InCI(env(nil)) || InCI(env(map[string]string{"CI": "false"})) || InCI(env(map[string]string{"CI": "0"})) {
		t.Fatal("not CI")
	}
	for _, k := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "JENKINS_URL"} {
		if !InCI(env(map[string]string{k: "True"})) {
			t.Error(k)
		}
	}
}

func TestStoreAndMonthID(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if s.MonthID(now) != "" {
		t.Fatal("id without a yes")
	}
	_ = s.Save(Choice{Share: "on"})
	id := s.MonthID(now)
	if len(id) != 16 || s.MonthID(now.AddDate(0, 0, 5)) != id {
		t.Fatalf("%q", id)
	}
	if next := s.MonthID(now.AddDate(0, 1, 0)); next == id || len(next) != 16 {
		t.Fatal("not renewed next month")
	}
	_ = os.WriteFile(filepath.Join(s.Dir, "share.json"), []byte(`{"share":"maybe"}`), 0o600)
	if _, ok := s.Load(); ok {
		t.Fatal("invalid choice loaded")
	}
	bad := Store{Dir: filepath.Join(s.Dir, "share.json", "x")}
	_ = bad.Save(Choice{Share: "on"})
	if bad.MonthID(now) != "" {
		t.Fatal("id from an unwritable store")
	}
	if DefaultStore().Dir == "" {
		t.Fatal("default store")
	}
}

func TestFlagsAndEnv(t *testing.T) {
	for in, want := range map[string]string{"": "", "on": "on", "YES": "on", "1": "on", "off": "off", "no": "off", "false": "off"} {
		if got, err := ParseFlag(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := ParseFlag("maybe"); err == nil {
		t.Fatal("maybe")
	}
	if Optout(env(map[string]string{"DO_NOT_TRACK": "0"})) || !Optout(env(map[string]string{"DO_NOT_TRACK": "true"})) ||
		!Optout(env(map[string]string{"ATTACKSCOUT_SHARE": "off"})) || Optout(env(nil)) {
		t.Fatal("optout")
	}
}

func TestSend(t *testing.T) {
	var got Payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || !strings.HasPrefix(r.UserAgent(), "attackscout-agent/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if got.Command == "fail" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	p := Build(sample(), "0.2.4", "scan", time.Second, now, "")
	Available = false
	if err := Send(t.Context(), srv.URL, srv.Client(), p); err != ErrUnavailable {
		t.Fatalf("sent while unavailable: %v", err)
	}
	Available = true
	if err := Send(t.Context(), srv.URL, srv.Client(), p); err != nil || got.AgentVersion != "0.2.4" {
		t.Fatalf("%v %+v", err, got)
	}
	p.Command = "fail"
	if err := Send(t.Context(), srv.URL, srv.Client(), p); err == nil {
		t.Fatal("429 accepted")
	}
	if err := Send(t.Context(), "http://127.0.0.1:1", srv.Client(), p); err == nil {
		t.Fatal("closed port")
	}
	if err := Send(t.Context(), "://bad", srv.Client(), p); err == nil {
		t.Fatal("bad url")
	}
	if NewHTTPClient().Timeout == 0 {
		t.Fatal("no timeout")
	}
}

// Without a home directory, the choice was read in the temporary directory,
// where any account could write "on".
func TestStoreWithoutHome(t *testing.T) {
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(k, "")
	}
	s := DefaultStore()
	if s.Dir != "" {
		t.Errorf("choice read in %s", s.Dir)
	}
	if _, ok := s.Load(); ok {
		t.Error("a choice was found")
	}
	if err := s.Save(Choice{Share: "on"}); err == nil {
		t.Error("a choice was saved")
	}
}
