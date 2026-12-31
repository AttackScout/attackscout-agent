package share

import (
	"encoding/json"
	"fmt"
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

// The tests cover the version that shares: see TestSharingIsOffInThisVersion.
func init() { Available = true }

func sample() scan.Report {
	php := inventory.Component{Kind: inventory.KindRuntime, Name: "PHP", Version: "8.1.2", Source: "/srv/acme-secret/php", InstallPath: "/opt/acme"}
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
	if len(p.Technologies) != 2 || p.Technologies[0].Name != "PHP" || p.Technologies[1].Name != "lodash" {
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

func TestBuildLimits(t *testing.T) {
	var r scan.Report
	for i := 0; i < 300; i++ {
		r.Items = append(r.Items, scan.Item{Component: inventory.Component{Kind: inventory.KindRuntime, Name: "PHP", Version: fmt.Sprintf("8.1.%d", i)}})
	}
	for i := 0; i < 600; i++ {
		r.Findings = append(r.Findings, scan.Finding{ID: fmt.Sprintf("id-%d", i), Severity: scan.Info})
	}
	p := Build(r, "", "scan", 0, now, "")
	if len(p.Technologies) != maxTechnologies || len(p.Findings) != maxFindings || p.AgentVersion != "dev" || p.CVEMode != "none" {
		t.Fatalf("%d %d %q %q", len(p.Technologies), len(p.Findings), p.AgentVersion, p.CVEMode)
	}
	if orOther("plan9", knownOS) != "other" || orOther("linux", knownOS) != "linux" {
		t.Fatal("orOther")
	}
	for v, want := range map[string]string{"0.3.4": "0.3.4", "0.3.4-rc.1": "0.3.4-rc.1", "0.3.4-/srv": "dev", "https://x": "dev"} {
		if got := Build(r, v, "scan", 0, now, "").AgentVersion; got != want {
			t.Errorf("%s: %s", v, got)
		}
	}
}

// What the lockfiles of npm 6 and others give in the place of a version or of a
// name. None may leave, not even cut or cleaned.
var addresses = []string{
	"https://user:SECRET123@npm.corp.example/next.tgz", "//npm.corp.example/next.tgz", "http://10.0.0.1/x-1.2.3.tgz",
	"git+ssh://git@git.corp.example/team/lib.git#0123456", "git@git.corp.example:team/lib.git", "github:corp/lib#v1.2.3", "git+https://SECRET123@git.corp.example/x",
	"file:../corp/lib", "link:../corp", "portal:/srv/corp", "workspace:*", "npm:@corp/lib@1.2.3", "@corp/lib@1.2.3", "catalog:corp",
	"/srv/corp/lib", "../corp", `C:\corp\lib`, "corp.tar.gz", "1.2.3@corp", "1.2.3/corp", "1.2.3 corp", "1.2.3#SECRET", "1.2.3?token=SECRET", "1.2.3:SECRET", "1.2.3%40corp",
	"dev-customer-corp", "dev-main", "2.1.0-corp.3", "1.0.0-SECRET123", "1.0.0+SECRETTOKEN", "SECRET123", "1.2.3\nSECRET", "${corp.version}", "123456789012345678901234", strings.Repeat("1.", 40) + "1",
}

func TestNoAddressLeaves(t *testing.T) {
	advisory := []vulns.Vuln{{ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}, Severity: "high"}}
	kinds := []string{inventory.KindRuntime, inventory.KindFramework, inventory.KindWebServer, inventory.KindCMS, inventory.KindTerraform,
		inventory.KindDependency, inventory.KindSystemPackage, inventory.KindCMSModule, inventory.KindCMSPlugin, inventory.KindTerraformProvider}
	for _, a := range addresses {
		var r scan.Report
		for _, kind := range kinds {
			for _, eco := range append([]string{"", "Debian", "AlmaLinux", a}, inventory.Ecosystems...) {
				public := inventory.Component{Kind: kind, Name: "PHP", Package: "php", Version: a, Ecosystem: eco}
				named := inventory.Component{Kind: kind, Name: a, Package: a, Version: "1.2.3", Ecosystem: eco}
				r.Items = append(r.Items, scan.Item{Component: public, Vulns: advisory}, scan.Item{Component: named, Vulns: advisory})
			}
		}
		r.Findings = []scan.Finding{{ID: a, Severity: scan.High}, {ID: "vulnerable-component", Severity: scan.High, Vuln: &vulns.Vuln{ID: a}}}
		p := Build(r, a, "scan", 0, now, "")
		for _, x := range p.Technologies {
			// a word alone, or a path of Go, cannot be told from a name: only a public advisory lets it out
			if x.Version != "1.2.3" || x.Name == "PHP" || !inventory.ValidName(x.Ecosystem, x.Name) || strings.ContainsAny(x.Name+x.Version, "#?% "+"\\") || strings.Contains(x.Name, "//") || strings.HasPrefix(x.Name, ".") {
				t.Errorf("%q leaves as %+v", a, x)
			}
			if strings.Contains(a, "://") || strings.HasPrefix(a, "file:") || strings.HasPrefix(a, "git@") || strings.HasPrefix(a, "/") {
				t.Errorf("%q leaves as %+v", a, x)
			}
		}
		if p.AgentVersion != "dev" {
			t.Errorf("%q: version of the tool %q", a, p.AgentVersion)
		}
		for _, f := range p.Findings {
			if strings.HasPrefix(f.ID, "dev-") {
				continue // the shape of the identifiers of the checks, which are constants of this tool
			}
			t.Errorf("%q leaves as %+v", a, f)
		}
		if p.Counts["high"] != 2 {
			t.Error(p.Counts)
		}
	}
}

func TestRealVersionsAreShared(t *testing.T) {
	for _, v := range []string{"8.1.2", "4.17.20", "v1.2.3", "1.0.0-beta.2", "2.0.0-rc1", "1.1.1k", "5.4.1-1+deb12u2", "2:1.02.185-2", "2.39-0ubuntu8.13", "1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1",
		"3.0.7-24.el9", "1:20.16.0-1.module+el8.10.0+1856+4cdb8df5", "1.2.5-r21", "0.0.0-20260424063704-83285ce2a866", "3+0~20260321+0b77e1b-1", "1.46.6~rc1-1", "5.6.1+really5.4.5-1", "140.9.0esr-1~deb12u1", "31.1-jre"} {
		if !SharedVersion(v) {
			t.Error(v)
		}
	}
}

// The title of a module is free text; the package that has the advisory is not.
func TestModulesAreNamedByTheirPackage(t *testing.T) {
	it := scan.Item{Component: inventory.Component{Kind: inventory.KindCMSModule, Name: "Token for Corp", Package: "drupal/token", Version: "1.5.0", Ecosystem: "Packagist"}, Vulns: []vulns.Vuln{{ID: "GHSA-1"}}}
	if x, ok := technology(it); !ok || x.Name != "drupal/token" {
		t.Errorf("%v %+v", ok, x)
	}
}

// A yes to the shorter question of 0.2.6 to 0.3.3 is not a yes to this one.
func TestAnOldYesIsAskedAgain(t *testing.T) {
	var out strings.Builder
	d := Decision{Store: Store{Dir: t.TempDir()}, Now: now, Getenv: env(nil), Lang: "en"}
	_ = d.Store.Save(Choice{Share: "on", Asked: "2026-12-05", Month: "2026-12", MonthID: "0123456789abcdef"})
	if Decide(d) || d.Store.MonthID(now) != "" {
		t.Error("the old yes still counts")
	}
	d.Interactive, d.In, d.Out = true, strings.NewReader("\n"), &out
	if Decide(d) || !strings.Contains(out.String(), "duration") {
		t.Errorf("not asked again: %q", out.String())
	}
	out.Reset()
	d.In = strings.NewReader("yes\n")
	if Decide(d) || out.Len() != 0 {
		t.Error("asked twice")
	}
	// an old no is not asked again
	_ = d.Store.Save(Choice{Share: "off", Asked: "2026-12-05"})
	if Decide(d) || out.Len() != 0 {
		t.Error("an old no was asked again")
	}
}

func TestTheQuestionIsComplete(t *testing.T) {
	for lang, words := range map[string][]string{
		"en": {"operating system", "duration", "random number, renewed every month", "Purpose", "share off", "--share-preview", PrivacyURL, `"yes" or "y"`, "[y/N]"},
		"fr": {"système d'exploitation", "durée", "numéro aléatoire, renouvelé chaque mois", "But :", "share off", "--share-preview", PrivacyURL, "« oui » ou « o »", "[o/N]"},
	} {
		for _, w := range words {
			if !strings.Contains(Question[lang], w) {
				t.Errorf("%s: %q is missing", lang, w)
			}
		}
	}
	for _, c := range []struct {
		lang, answer string
		want         bool
	}{{"en", "y", true}, {"en", "Yes", true}, {"en", "oui", false}, {"en", "o", false}, {"fr", "Oui", true}, {"fr", "o", true}, {"fr", "yes", false}, {"fr", "y", false}, {"", "y", true}} {
		if Yes(c.lang, c.answer) != c.want {
			t.Errorf("%+v", c)
		}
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
	if !Decide(d) || !strings.Contains(out.String(), "Cet outil peut-il envoyer à AttackScout un résumé anonyme") || !strings.Contains(out.String(), "[o/N]") {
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
	for _, yes := range []string{"y\n", "YES\n", " yes \r\n", "y"} {
		if d, out := ask(t, yes); !Decide(d) || !strings.Contains(out.String(), "[y/N]") {
			t.Errorf("%q", yes)
		}
	}
	// Enter, no or anything else: off, saved, not asked again
	for _, no := range []string{"\n", "n\n", "no\n", "maybe\n", "oui\n", "o\n", "sí\n", "sì\n", "ja\n", "sim\n", "yes please\n", "1\n"} {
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
	_ = d.Store.Save(Choice{Share: "on", Question: QuestionVersion})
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
	_ = d.Store.Save(Choice{Share: "on", Question: QuestionVersion})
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
	_ = s.Save(Choice{Share: "on", Question: QuestionVersion})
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
	_ = bad.Save(Choice{Share: "on", Question: QuestionVersion})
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

// The group and the artifact of a Maven package are separated by ":".
func TestBuildKeepsMavenNames(t *testing.T) {
	const name = "org.apache.logging.log4j:log4j-core"
	log4j := inventory.Component{Kind: inventory.KindDependency, Name: name, Version: "2.14.1", Ecosystem: "Maven"}
	p := Build(scan.Report{Items: []scan.Item{{Component: log4j, Vulns: []vulns.Vuln{{ID: "GHSA-jfh8-c2jp-5v3q"}}}}}, "0.3.4", "scan", 0, now, "")
	if len(p.Technologies) != 1 || p.Technologies[0].Name != name {
		t.Errorf("%+v", p.Technologies)
	}
}

func TestRefusalWinsOverTheVariable(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	d := Decision{Store: s, Now: now, Getenv: env(map[string]string{"ATTACKSCOUT_SHARE": "1"})}
	for _, c := range []struct {
		saved, flag string
		want        bool
	}{{"", "", true}, {"off", "", false}, {"off", "on", true}, {"on", "", true}, {"on", "off", false}} {
		if c.saved != "" {
			_ = s.Save(Choice{Share: c.saved, Question: QuestionVersion})
		}
		d.Flag = c.flag
		if Decide(d) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestQuestionCitesThePrivacyPage(t *testing.T) {
	for lang, q := range Question {
		if !strings.Contains(q, "https://attackscout.com/privacy#agent") {
			t.Error(lang)
		}
	}
}
