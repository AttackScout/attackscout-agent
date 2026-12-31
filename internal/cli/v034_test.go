package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/share"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// The defects of 0.3.3 found on 31 December 2026: Debian 12 "concerned" by the
// backdoor of XZ, the kernel counted through its headers, a release without
// fixes announced without a finding, and a CI runner judged with the project.

const xzCVE = "CVE-2024-3094"

// Shortened real records of the backdoor of XZ. Debian 12 is not in its record: it is
// not affected (https://security-tracker.debian.org/tracker/CVE-2024-3094).
var xzRecords = map[string]map[string]string{
	"Debian": {"xz.json": `{"id":"DEBIAN-CVE-2024-3094","modified":"2026-12-29T00:00:00Z","published":"2024-03-29T17:15:00Z","upstream":["CVE-2024-3094"],"affected":[
{"package":{"name":"xz-utils","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.6.1+really5.4.5-1"}]}]}]}`},
	"Ubuntu": {"xz.json": `{"id":"UBUNTU-CVE-2024-3094","modified":"2026-12-29T00:00:00Z","published":"2024-03-29T17:15:00Z","upstream":["CVE-2024-3094"],"affected":[
{"package":{"name":"xz-utils","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.4.5-0.3"}]}]}]}`},
	"Alpine": {"xz.json": `{"id":"ALPINE-CVE-2024-3094","modified":"2026-12-29T00:00:00Z","published":"2024-03-29T17:15:00Z","upstream":["CVE-2024-3094"],"affected":[
{"package":{"name":"xz","ecosystem":"Alpine:v3.22"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.6.1-r2"}]}]}]}`},
}

func maintained(name, source, version, by string) string {
	return "Package: " + name + "\nStatus: install ok installed\nMaintainer: " + by + "\nArchitecture: amd64\nSource: " + source + "\nVersion: " + version + "\nDescription: x\n\n"
}

func TestAffectedByXZ(t *testing.T) {
	const person = "Sebastian Andrzej Siewior <sebastian@breakpoint.cc>"
	const developers = "Ubuntu Developers <x@lists.ubuntu.com>"
	for _, c := range []struct {
		name, eco, dir, release, packages, want string
		code                                    int
	}{
		{"Debian 12", "Debian", "Debian-2026", debian12, maintained("liblzma5", "xz-utils", "5.4.1-1+deb12u2", person), "DEBIAN-CVE-2024-3094", ExitOK},
		{"Debian 12, the package of the next release", "Debian", "Debian-2026", debian12, maintained("liblzma5", "xz-utils", "5.6.1-1", person), "liblzma5 5.6.1-1", ExitUnknown},
		{"Ubuntu 24.04", "Ubuntu", "Ubuntu-2026", noble, maintained("liblzma5", "xz-utils", "5.6.1+really5.4.5-1ubuntu0.3", developers), "UBUNTU-CVE-2024-3094", ExitOK},
		{"Ubuntu 24.04, from elsewhere", "Ubuntu", "Ubuntu-2026", noble, maintained("liblzma5", "xz-utils", "5.6.1-1", person), "from another source, not checked: liblzma5", ExitUnknown},
		{"Alpine 3.22", "Alpine", "Alpine-2026", alpine, apk("xz-libs", "xz", "5.8.1-r0"), "ALPINE-CVE-2024-3094", ExitOK},
		{"Alpine 3.22, to update", "Alpine", "Alpine-2026", alpine, apk("xz-libs", "xz", "5.6.1-r1"), "AFFECTED", ExitFindings},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out, errs := runT(t, testEnv(), "affected", xzCVE, "--sysroot", rootWith(t, c.release, c.packages, ""), "--db", distroDB(t, c.eco, c.dir, xzRecords[c.eco]))
			if code != c.code || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want %d with %q\n%s%s", code, c.code, c.want, out, errs)
			}
		})
	}
}

func TestKernelHeadersAreNotAKernel(t *testing.T) {
	db := distroDB(t, "Debian", "Debian-2026", fixedKernel)
	libc := deb("libc6", "glibc", "2.36-9+deb12u15")
	headers := deb("linux-libc-dev", "linux", "6.1.190-1")
	image := deb("linux-image-6.1.0-50-amd64", "linux-signed-amd64", "6.1.195-1")
	type result struct {
		Summary map[string]int
		Unfixed struct {
			CVEs    int `json:"cves"`
			Headers *struct {
				CVEs     int
				Packages []string
				Fixed    string
			} `json:"kernel_headers"`
		} `json:"cve_without_update"`
		Components []struct {
			Name    string
			Headers bool              `json:"kernel_headers"`
			Vulns   []json.RawMessage `json:"vulnerabilities"`
		}
	}
	scan := func(packages, running string) (result, string) {
		root := rootWith(t, debian12, packages, running)
		var r result
		_, js, _ := runT(t, testEnv(), "scan", "--quiet", "--json", "--sysroot", root, "--db", db)
		if err := json.Unmarshal([]byte(js), &r); err != nil {
			t.Fatal(err)
		}
		_, text, _ := runT(t, testEnv(), "scan", "--quiet", "--sysroot", root, "--db", db)
		return r, text
	}
	r, text := scan(libc+headers, wsl)
	if h := r.Unfixed.Headers; r.Unfixed.CVEs != 0 || h == nil || h.CVEs != 2 || h.Fixed != "6.1.197-1" || strings.Join(h.Packages, " ") != "linux-libc-dev" || r.Summary["medium"]+r.Summary["high"] != 0 {
		t.Errorf("container: %+v", r)
	}
	// nothing is hidden: one line, and the whole list in the JSON report
	if !strings.Contains(text, "2 CVEs of the Linux kernel are attached to linux-libc-dev") || !strings.Contains(text, "upgrade linux-libc-dev to 6.1.197-1") {
		t.Error(text)
	}
	for _, c := range r.Components {
		if c.Name == "linux-libc-dev" && (!c.Headers || len(c.Vulns) != 2) {
			t.Errorf("%+v", c)
		}
	}
	// with a kernel, its CVEs are counted once, and with it
	r, text = scan(libc+headers+image, "6.1.0-50-amd64")
	if r.Unfixed.Headers != nil || r.Unfixed.CVEs != 1 || r.Summary["medium"] != 1 || strings.Contains(text, "header files") {
		t.Errorf("server: %+v\n%s", r, text)
	}
	// one question: the kernel, not its headers
	for packages, want := range map[string]int{libc + headers: ExitUnknown, libc + headers + image: ExitFindings} {
		code, out, _ := runT(t, testEnv(), "affected", kernelCVE, "--sysroot", rootWith(t, debian12, packages, "6.1.0-50-amd64"), "--db", db)
		if code != want || strings.Contains(out, "linux-libc-dev") || strings.Contains(out, "not affected") {
			t.Errorf("exit %d, want %d\n%s", code, want, out)
		}
	}
}

func TestSystemEndOfLife(t *testing.T) {
	libc := deb("libc6", "glibc", "2.36-9+deb12u15")
	for _, c := range []struct {
		name, release, packages, want string
		code                          int
	}{
		{"ended", "ID=debian\nVERSION_ID=\"11\"\nPRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\n", libc, "[HIGH] system-eol: Debian GNU/Linux 11 (bullseye) has had no security fixes since 2026-08-31", ExitFindings},
		{"ended, Alpine", "ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n", apk("musl", "musl", "1.2.5-r1"), "since 2026-04-01", ExitFindings},
		{"followed", debian12, libc, "End of life - ", ExitOK},
		{"in preparation", "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux forky/sid\"\n", libc, "", ExitOK},
		{"not in the table", "ID=debian\nVERSION_ID=\"99\"\nPRETTY_NAME=\"Debian 99\"\n", libc, "[INFO] system-version: Debian 99", ExitOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out, _ := runT(t, testEnv(), "scan", "--quiet", "--fail-on", "high", "--sysroot", rootWith(t, c.release, c.packages, ""), "--db", t.TempDir())
			if code != c.code || !strings.Contains(out, c.want) || (c.code == ExitOK) == strings.Contains(out, "system-eol") {
				t.Errorf("exit %d\n%s", code, out)
			}
		})
	}
	// Ubuntu: the fixes go on with a subscription
	root := rootWith(t, "ID=ubuntu\nVERSION_ID=\"20.04\"\nPRETTY_NAME=\"Ubuntu 20.04\"\n", libc, "")
	_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--sysroot", root, "--db", t.TempDir())
	if !strings.Contains(out, "system-eol") || !strings.Contains(out, "paid support that goes on until 20") {
		t.Error(out)
	}
	p := filepath.Join(root, "etc", "apt", "sources.list.d", "ubuntu-esm-infra.sources")
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, _ = runT(t, testEnv(), "scan", "--quiet", "--sysroot", root, "--db", t.TempDir()); strings.Contains(out, "system-eol") {
		t.Error(out)
	}
}

// A CI runner has its own PHP, Node.js and web servers.
func TestTheMachineIsLeftOut(t *testing.T) {
	e := testEnv()
	e.exec = func(name string, _ ...string) (string, error) {
		return map[string]string{"php": "PHP 7.4.3 (cli)", "node": "v12.22.9", "nginx": "nginx version: nginx/1.18.0"}[name], nil
	}
	e.nginx = []string{filepath.Join(td, "nginx")}
	e.phpDirs = []string{t.TempDir()}
	if err := os.Mkdir(filepath.Join(e.phpDirs[0], "7.4"), 0o750); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "README.md"), []byte("# x"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", "--quiet", "--db", t.TempDir(), "--fail-on", "none", "--root", project, "--project", project}
	if code, out, _ := runT(t, e, args...); code != ExitOK || !strings.Contains(out, "php-eol") || !strings.Contains(out, "header-") {
		t.Errorf("on a server: exit %d\n%s", code, out)
	}
	code, out, _ := runT(t, e, append(args, "--sysroot", "")...)
	if strings.Contains(out, "-eol") || strings.Contains(out, "header-") {
		t.Errorf("in CI: exit %d\n%s", code, out)
	}
	// what the user names is read
	if _, out, _ = runT(t, e, append(args, "--sysroot", "", "--nginx", filepath.Join(td, "nginx"))...); !strings.Contains(out, "header-") {
		t.Error(out)
	}
	// without a directory, the sites of the server are still looked for
	if _, out, _ = runT(t, e, "scan", "--quiet", "--db", t.TempDir(), "--sysroot", ""); !strings.Contains(out, "php-eol") {
		t.Error(out)
	}
}

func TestDBUpdateAnnouncesItsSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if size := map[string]string{"/Ubuntu/all.zip": "1027433729", "/npm/all.zip": "226316326", "/Go/all.zip": "500"}[r.URL.Path]; r.Method == http.MethodHead && size != "" {
			w.Header().Set("Content-Length", size)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old, oldKEV, oldEOL, oldEPSS := archiveHost, kevURL, eolBase, epssURL
	archiveHost, kevURL, eolBase, epssURL = srv.URL, srv.URL+"/kev", srv.URL+"/eol", srv.URL+"/epss"
	defer func() { archiveHost, kevURL, eolBase, epssURL = old, oldKEV, oldEOL, oldEPSS }()
	_, _, errs := runT(t, testEnv(), "db", "update", "--db", t.TempDir(), "--ecosystems", "npm,Go,Ubuntu,npm")
	if first, _, _ := strings.Cut(errs, "\n"); !strings.Contains(first, "about 1.4 GB (Ubuntu 1.0 GB, npm 226 MB, Go 1 MB)") {
		t.Error(errs)
	}
	if _, _, errs = runT(t, testEnv(), "db", "update", "--db", t.TempDir(), "--ecosystems", "PyPI"); strings.Contains(errs, "about") {
		t.Error("the size is not known", errs)
	}
}

// The report said "nothing was sent" when it had just sent the anonymous
// summary.
func TestReportSaysWhatWasShared(t *testing.T) {
	proj, db := npmOnly(t), localDB(t)
	var sent []share.Payload
	var failure error
	newEnv := func(tty bool, answer string) env {
		e := envWithStore(t)
		e.send = func(p share.Payload) error { sent = append(sent, p); return failure }
		e.interactive, e.stdin = func() bool { return tty }, strings.NewReader(answer)
		return e
	}
	const nothing, itself = "Network: nothing was sent", "Network: the scan itself sent nothing"
	what := "Anonymous summary sent to https://attackscout.com/api/v1/agent/partage"
	args := []string{"scan", "--project", proj, "--db", db}

	// no consent: nothing, and it is true
	if _, out, errs := runT(t, newEnv(false, ""), args...); !strings.Contains(out, nothing) || len(sent) != 0 || strings.Contains(out+errs, what) {
		t.Errorf("%d sent\n%s", len(sent), out)
	}
	// a saved yes: the report says what, how much and where
	e := newEnv(false, "")
	_, _, _ = runT(t, e, "share", "on")
	_, out, errs := runT(t, e, args...)
	p := sent[len(sent)-1]
	count := fmt.Sprintf("names and versions of %d programs, identifiers and severity of %d findings", len(p.Technologies), len(p.Findings))
	for _, s := range []string{out, errs} {
		if !strings.Contains(s, what) || !strings.Contains(s, count) || !strings.Contains(s, "random number of the month") || strings.Contains(s, nothing) {
			t.Errorf("want %q\n%s", count, s)
		}
	}
	// quiet: the report still says it
	if _, out, errs = runT(t, e, append(args, "--quiet", "--lang", "fr")...); !strings.Contains(out, "Résumé anonyme envoyé à "+share.Endpoint) || strings.Contains(out, "rien n'a été envoyé") || errs != "" {
		t.Errorf("%s\n%s", out, errs)
	}
	var js struct {
		Used    bool `json:"network_used"`
		Summary *struct {
			URL     string
			Sent    bool
			Error   string
			MonthID bool `json:"month_id"`
		} `json:"anonymous_summary"`
	}
	read := func(e env, extra ...string) {
		t.Helper()
		js.Used, js.Summary = false, nil
		_, out, _ := runT(t, e, append(append([]string{}, args...), extra...)...)
		if err := json.Unmarshal([]byte(out), &js); err != nil {
			t.Fatal(err)
		}
	}
	if read(e, "--json"); !js.Used || js.Summary == nil || !js.Summary.Sent || !js.Summary.MonthID || js.Summary.URL != share.Endpoint {
		t.Errorf("%+v", js)
	}
	if read(newEnv(false, ""), "--json"); js.Used || js.Summary != nil {
		t.Errorf("without consent: %+v", js)
	}
	// for one run: no number of the month
	if _, out, _ = runT(t, newEnv(false, ""), append(args, "--share", "on")...); !strings.Contains(out, what) || strings.Contains(out, "random number") {
		t.Error(out)
	}
	// the question comes after the text report, which does not say "nothing"
	n := len(sent)
	_, out, errs = runT(t, newEnv(true, "y\n"), args...)
	if len(sent) != n+1 || !strings.Contains(out, itself) || strings.Contains(out, nothing) || !strings.Contains(errs, share.PrivacyURL) || !strings.Contains(errs[strings.Index(errs, "[y/N]"):], what) {
		t.Errorf("%s\n%s", out, errs)
	}
	// and before the JSON report, which could not be corrected
	if read(newEnv(true, "y\n"), "--json"); !js.Used || js.Summary == nil {
		t.Errorf("%+v", js)
	}
	// one CVE
	if _, _, errs = runT(t, e, "affected", "CVE-2021-23337", "--project", proj, "--db", db); !strings.Contains(errs, what) {
		t.Error(errs)
	}
	if _, out, _ = runT(t, e, "affected", "CVE-2021-23337", "--project", proj, "--db", db, "--json"); !strings.Contains(out, `"anonymous_summary"`) {
		t.Error(out)
	}
	// refused by the server: never "sent"
	failure = errors.New("share: HTTP 404")
	if _, out, _ = runT(t, e, args...); !strings.Contains(out, "Anonymous summary not delivered to "+share.Endpoint+": share: HTTP 404") || strings.Contains(out, what) {
		t.Error(out)
	}
	if read(e, "--json"); !js.Used || js.Summary == nil || js.Summary.Sent || js.Summary.Error == "" {
		t.Errorf("%+v", js)
	}
}

// "share off" holds, whatever ATTACKSCOUT_SHARE says, until "share on".
func TestShareOffWinsOverTheVariable(t *testing.T) {
	proj, sent := npmOnly(t), 0
	e := envWithStore(t)
	e.send = func(share.Payload) error { sent++; return nil }
	e.getenv = func(k string) string { return map[string]string{"ATTACKSCOUT_SHARE": "1"}[k] }
	scan := func() (string, string) {
		_, out, errs := runT(t, e, "scan", "--project", proj, "--db", t.TempDir())
		return out, errs
	}
	if scan(); sent != 1 {
		t.Fatalf("the variable alone is a yes: %d", sent)
	}
	_, _, _ = runT(t, e, "share", "off")
	out, errs := scan()
	if sent != 1 || !strings.Contains(out, "nothing was sent") || !strings.Contains(errs, "ATTACKSCOUT_SHARE is ignored") {
		t.Errorf("%d sent after a refusal\n%s\n%s", sent, out, errs)
	}
	if _, out, _ = runT(t, e, "share", "status"); !strings.Contains(out, "sharing: off") || !strings.Contains(out, "is ignored") || !strings.Contains(out, share.PrivacyURL) {
		t.Error(out)
	}
	_, _, _ = runT(t, e, "share", "on")
	if _, errs = scan(); sent != 2 || strings.Contains(errs, "ignored") {
		t.Errorf("share on again: %d\n%s", sent, errs)
	}
}

// A healthy checkout failed in CI: its .git was "exposed", as in a web root.
func TestRepository(t *testing.T) {
	repo := t.TempDir()
	write := func(p string) {
		f := filepath.Join(repo, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".git/HEAD")
	write("other/.git/HEAD")
	write("README.md")
	// the databases that a GitLab job keeps in the project
	db := filepath.Join(repo, ".attackscout-db")
	write(".attackscout-db/osv-scalibr/npm/other.txt")
	scan := func(args ...string) (int, string) {
		code, out, _ := runT(t, testEnv(), append([]string{"scan", "--quiet", "--no-audit-link", "--db", db, "--fail-on", "low"}, args...)...)
		return code, out
	}
	if code, out := scan("--repository", "--root", repo, "--project", repo); code != ExitOK || !strings.Contains(out, "checkout") && !strings.Contains(out, "Windows") {
		t.Errorf("healthy checkout: exit %d\n%s", code, out)
	}
	// what was accepted is said, in each format, and where
	for format, want := range map[string]string{"text": "! Accepted because of --repository: .git, other/.git.", "markdown": "Accepted because of --repository: .git, other/.git.", "json": `"accepted_vcs": [`} {
		if _, out := scan("--repository", "--root", repo, "--format", format); !strings.Contains(out, want) {
			t.Errorf("%s: missing %q\n%s", format, want, out)
		}
		if _, out := scan("--root", repo, "--format", format); strings.Contains(out, "ccepted") {
			t.Errorf("%s, without the option\n%s", format, out)
		}
	}
	if _, out := scan("--repository", "--root", repo, "--lang", "fr"); !strings.Contains(out, "Accepté à cause de --repository : .git") {
		t.Error(out)
	}
	// a server: the same directory is a leak
	if code, out := scan("--root", repo, "--sysroot", ""); code != ExitFindings || strings.Count(out, "sensitive-vcs") != 2 || strings.Contains(out, "sensitive-backup") {
		t.Errorf("web root: exit %d\n%s", code, out)
	}
	// in a checkout, one that would be served still is
	for _, p := range []string{"public/.git/HEAD", "sites/WWW/a/.git/HEAD", "httpdocs/.git/HEAD"} {
		write(p)
	}
	if code, out := scan("--repository", "--root", repo); code != ExitFindings || strings.Count(out, "sensitive-vcs") != 3 {
		t.Errorf("served directories: exit %d\n%s", code, out)
	}
	if code, out := scan("--repository", "--root", filepath.Join(repo, "public")); code != ExitFindings || !strings.Contains(out, "sensitive-vcs") {
		t.Errorf("--root public: exit %d\n%s", code, out)
	}
	// a repository may be called web, or public
	named := filepath.Join(t.TempDir(), "web")
	if err := os.MkdirAll(filepath.Join(named, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if code, out := scan("--repository", "--project", named); code != ExitOK {
		t.Errorf("repository called web: exit %d\n%s", code, out)
	}
	// a directory that is known to be served keeps its finding
	for _, name := range []string{"public_html", "httpdocs", "www"} {
		dir := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
		if code, out := scan("--repository", "--root", dir); code != ExitFindings || !strings.Contains(out, "sensitive-vcs") || strings.Contains(out, "ccepted") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
	// secrets are never normal
	write(".env")
	write("deploy/server.key")
	if _, out := scan("--repository", "--root", repo); !strings.Contains(out, "sensitive-env") || !strings.Contains(out, "sensitive-private-key") {
		t.Error(out)
	}
	// the current directory, and nothing of the machine
	t.Chdir(named)
	e := testEnv()
	e.exec = func(string, ...string) (string, error) { return "PHP 7.4.3", nil }
	if code, out, _ := runT(t, e, "scan", "--repository", "--quiet", "--fail-on", "low", "--db", t.TempDir()); code != ExitOK || !strings.Contains(out, "root: .") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Intervals of NuGet: they counted for --fail-on, and must still do.
func TestNuGetIntervalsAreChecked(t *testing.T) {
	db := t.TempDir()
	p := vulns.ArchivePath(db, "NuGet")
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, archiveOf(t, map[string]string{"GHSA-5crp-9r3c-p9vr.json": `{"id":"GHSA-5crp-9r3c-p9vr","modified":"2026-11-20T00:00:00Z","aliases":["CVE-2024-21907"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],"affected":[{"package":{"name":"Newtonsoft.Json","ecosystem":"NuGet"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"13.0.1"}]}]}]}`}), 0o600); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]int{"12.0.1": ExitFindings, "[12.0.1]": ExitFindings, "[12.0.1,13.0.0)": ExitFindings, "12.0.*": ExitFindings, "[13.0.1,)": ExitOK} {
		project := t.TempDir()
		if err := os.WriteFile(filepath.Join(project, "app.csproj"), []byte(`<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="`+v+`" /></ItemGroup></Project>`), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out, _ := runT(t, testEnv(), "scan", "--quiet", "--project", project, "--db", db, "--fail-on", "high"); code != want {
			t.Errorf("%s: exit %d\n%s", v, code, out)
		}
	}
}

func archiveOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
