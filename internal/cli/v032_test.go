package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// The defect of 0.3.1: on Ubuntu, after "db update", the report said "no known
// CVE" for every package. These tests run the command line on a small Ubuntu
// 24.04 root (testdata/sysroot-ubuntu) with real OSV records (testdata/osv).

// osvZip builds the archive of an ecosystem from testdata/osv/<dir>.
func osvZip(t *testing.T, dir string, extra map[string]string) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(td, "osv", dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no record in %s: %v", dir, err)
	}
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	add := func(name string, data []byte) {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		add(filepath.Base(p), data)
	}
	for name, data := range extra {
		add(name, []byte(data))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const kevSudo = `{"vulnerabilities":[{"cveID":"CVE-2025-32463","dateAdded":"2025-09-29","dueDate":"2025-10-20","knownRansomwareCampaignUse":"Unknown"}]}`

// distroDB writes the archive of an ecosystem and the KEV list, dated two days
// before the clock of testEnv.
// The archives of the languages are there too, as after "db update".
func distroDB(t *testing.T, eco, dir string, extra map[string]string) string {
	t.Helper()
	return languages(t, distroOnly(t, eco, dir, extra))
}

func distroOnly(t *testing.T, eco, dir string, extra map[string]string) string {
	t.Helper()
	db := t.TempDir()
	write := func(p string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		when := testEnv().now().AddDate(0, 0, -2)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	write(vulns.ArchivePath(db, eco), osvZip(t, dir, extra))
	write(vulns.KEVPath(db), []byte(kevSudo))
	return db
}

type jsonOut struct {
	Checks []struct {
		ID, Status, Note string
	} `json:"checks"`
	Components []struct {
		Name      string `json:"name"`
		CVEStatus string `json:"cve_status"`
		Vulns     []struct {
			ID    string `json:"id"`
			Fixed string `json:"fixed"`
		} `json:"vulnerabilities"`
	} `json:"components"`
	Findings []struct {
		ID        string `json:"id"`
		Severity  string `json:"severity"`
		Component *struct {
			Name string `json:"name"`
		} `json:"component"`
		Vuln *struct {
			ID      string   `json:"id"`
			Aliases []string `json:"aliases"`
			Fixed   string   `json:"fixed"`
			KEV     bool     `json:"known_exploited"`
		} `json:"vulnerability"`
	} `json:"findings"`
	Exploited int `json:"known_exploited"`
}

func scanJSON(t *testing.T, sysroot, db string, args ...string) jsonOut {
	t.Helper()
	code, out, errs := runT(t, testEnv(), append([]string{"scan", "--quiet", "--json", "--sysroot", sysroot, "--db", db}, args...)...)
	if code != ExitOK {
		t.Fatalf("code %d: %s", code, errs)
	}
	var r jsonOut
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r jsonOut) cveCheck(t *testing.T) (status, note string) {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == "vulnerabilities" {
			return c.Status, c.Note
		}
	}
	t.Fatal("no vulnerabilities check")
	return "", ""
}

func (r jsonOut) status(name string) string {
	for _, c := range r.Components {
		if c.Name == name {
			return c.CVEStatus
		}
	}
	return "absent"
}

const ubuntuRoot = td + "/sysroot-ubuntu"

func TestUbuntuPackagesAreMatched(t *testing.T) {
	r := scanJSON(t, ubuntuRoot, distroDB(t, "Ubuntu", "Ubuntu", nil))
	got := map[string]string{}
	for _, f := range r.Findings {
		if f.Vuln != nil && f.Component != nil {
			cve := f.Vuln.ID
			for _, a := range append([]string{f.Vuln.ID}, f.Vuln.Aliases...) {
				if strings.HasPrefix(a, "CVE-") {
					cve = a
				}
			}
			got[f.Component.Name+" "+cve] = f.Vuln.Fixed
			if cve == "CVE-2025-32463" && (!f.Vuln.KEV || f.Severity != "critical") {
				t.Errorf("a CVE of the CISA KEV list must be found through the Ubuntu record: %+v %s", f.Vuln, f.Severity)
			}
		}
	}
	want := map[string]string{
		"sudo CVE-2025-32463": "1.9.15p5-3ubuntu5.24.04.1",
		// no record of its own in the test database: named by USN-7604-1
		"sudo CVE-2025-32462": "1.9.15p5-3ubuntu5.24.04.1",
		// bsdutils 1:2.39.3-6ubuntu2 is built from util-linux 2.39.3-6ubuntu2:
		// the source version counts, the epoch of the binary does not
		"bsdutils CVE-2024-28085": "2.39.3-9ubuntu6",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: fixed in %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("one finding per source package and CVE to update, and nothing else: %v", got)
	}
	if r.Exploited != 1 {
		t.Errorf("exploited: %d", r.Exploited)
	}
}

func TestUbuntuTextReport(t *testing.T) {
	db := distroDB(t, "Ubuntu", "Ubuntu", nil)
	_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--sysroot", ubuntuRoot, "--db", db)
	for _, want := range []string{"CVE-2025-32463", "1.9.15p5-3ubuntu5.24.04.1", "bsdutils 1:2.39.3-6ubuntu2, mount 2.39.3-6ubuntu2", "no fix", "Ubuntu Pro", "docker-ce"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CVE-2016-2781") {
		t.Errorf("CVEs without a fix are summed up in one line, not listed:\n%s", out)
	}
}

func TestUbuntuMarkdownAndExplain(t *testing.T) {
	db := distroDB(t, "Ubuntu", "Ubuntu", nil)
	_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--format", "markdown", "--sysroot", ubuntuRoot, "--db", db)
	for _, want := range []string{"| **CRITICAL** | sudo: 2 CVEs fixed by the update 1.9.15p5-3ubuntu5.24.04.1: CVE-2025-32463, CVE-2025-32462 **exploited in the wild** (CVE-2025-32463) |",
		"Upgrade bsdutils, mount to 2.39.3-9ubuntu6 or later", "**Not fully checked**", "docker-ce"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	_, out, _ = runT(t, testEnv(), "scan", "--quiet", "--explain", "--lang", "fr", "--sysroot", ubuntuRoot, "--db", db)
	if !strings.Contains(out, "en clair") || !strings.Contains(out, "2 CVE corrigées par la mise à jour") {
		t.Errorf("explanation of an update:\n%s", out)
	}
}

// A CVE without a fix does not fail a job, except when it is exploited.
func TestUnfixedAndFailOn(t *testing.T) {
	root := t.TempDir()
	for p, s := range map[string]string{
		"etc/os-release":      "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		"var/lib/dpkg/status": "Package: coreutils\nStatus: install ok installed\nArchitecture: amd64\nVersion: 9.4-3ubuntu6\nDescription: x\n\n",
	} {
		f := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := distroDB(t, "Ubuntu", "Ubuntu", nil)
	args := []string{"scan", "--quiet", "--sysroot", root, "--db", db, "--fail-on", "low"}
	if code, out, _ := runT(t, testEnv(), args...); code != ExitOK || !strings.Contains(out, "1 CVEs in 1 system packages have no fix yet") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if err := os.WriteFile(vulns.KEVPath(db), []byte(strings.ReplaceAll(kevSudo, "CVE-2025-32463", "CVE-2016-2781")), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runT(t, testEnv(), args...); code != ExitFindings || !strings.Contains(out, "CVE-2016-2781") {
		t.Errorf("exploited without a fix: exit %d\n%s", code, out)
	}
}

// The tool never says "no CVE" without the data to say so.
func TestNeverNoCVEWithoutData(t *testing.T) {
	root := func(t *testing.T, release string) string {
		t.Helper()
		dir := t.TempDir()
		for _, p := range []string{"etc", "var/lib/dpkg"} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(p)), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		// hostname only: no record mentions it, the case where 0.3.1 said "no CVE"
		status := "Package: hostname\nStatus: install ok installed\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nArchitecture: amd64\nVersion: 3.23+nmu2ubuntu2\nDescription: x\n\n"
		for p, s := range map[string]string{"etc/os-release": release, "var/lib/dpkg/status": status} {
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	noble := "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"
	old := distroDB(t, "Ubuntu", "Ubuntu", nil)
	when := testEnv().now().Add(-60 * 24 * time.Hour)
	if err := os.Chtimes(vulns.ArchivePath(old, "Ubuntu"), when, when); err != nil {
		t.Fatal(err)
	}
	broken := distroDB(t, "Ubuntu", "Ubuntu", nil)
	if err := os.WriteFile(vulns.ArchivePath(broken, "Ubuntu"), []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := distroDB(t, "Ubuntu", "Ubuntu", nil)
	arch := root(t, "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n")
	if err := os.RemoveAll(filepath.Join(arch, "var")); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, root, db, note string
		pass                 bool
	}{
		{"complete data", root(t, noble), fresh, "2026-11-23", true},
		{"no database", root(t, noble), t.TempDir(), "db update", false},
		{"unreadable archive", root(t, noble), broken, "cannot be read", false},
		{"unreadable record", root(t, noble), distroDB(t, "Ubuntu", "Ubuntu", map[string]string{"UBUNTU-CVE-2026-1.json": `{"id":"UBUNTU-CVE-2026-1","affected":[{`}), "could not be read", false},
		{"outdated", root(t, noble), old, "60 days", false},
		{"unknown release", root(t, "ID=ubuntu\nVERSION_ID=\"99.10\"\n"), fresh, "99.10", false},
		{"unknown distribution", root(t, "ID=linuxmint\nVERSION_ID=\"22\"\nPRETTY_NAME=\"Linux Mint 22\"\n"), fresh, "Linux Mint 22", false},
		{"no package database", arch, fresh, "Arch Linux", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := scanJSON(t, c.root, c.db)
			st, note := r.cveCheck(t)
			if (st == "pass") != c.pass || !strings.Contains(note, c.note) {
				t.Errorf("status %s, note %q (want %q)", st, note, c.note)
			}
			if got := r.status("hostname"); (got == "checked") != c.pass {
				t.Errorf("hostname: %s", got)
			}
			_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--sysroot", c.root, "--db", c.db)
			if !c.pass && strings.Contains(out, "no known CVE") {
				t.Errorf("\"no known CVE\" without complete data:\n%s", out)
			}
			_, md, _ := runT(t, testEnv(), "scan", "--quiet", "--format", "markdown", "--sysroot", c.root, "--db", c.db)
			if !c.pass && !strings.Contains(md, c.note) {
				t.Errorf("the Markdown report hides what was not checked:\n%s", md)
			}
			code, _, _ := runT(t, testEnv(), "affected", "CVE-2025-32463", "--sysroot", c.root, "--db", c.db)
			if want := map[bool]int{true: ExitOK, false: ExitUnknown}[c.pass]; code != want {
				t.Errorf("affected: exit %d, want %d", code, want)
			}
		})
	}
}

// A package that Ubuntu did not build (docker-ce) is not in its database.
func TestForeignPackageIsNotChecked(t *testing.T) {
	r := scanJSON(t, ubuntuRoot, distroDB(t, "Ubuntu", "Ubuntu", nil))
	if got := r.status("docker-ce"); got != "not_checked" {
		t.Errorf("docker-ce: %s", got)
	}
	if got := r.status("hostname"); got != "checked" {
		t.Errorf("hostname: %s", got)
	}
}

func TestAffectedOnUbuntu(t *testing.T) {
	db := distroDB(t, "Ubuntu", "Ubuntu", nil)
	for cve, want := range map[string]int{"CVE-2025-32463": ExitFindings, "CVE-2016-2781": ExitFindings, "CVE-2025-43965": ExitFindings} {
		code, out, _ := runT(t, testEnv(), "affected", cve, "--sysroot", ubuntuRoot, "--db", db)
		if code != want || !strings.Contains(out, cve) {
			t.Errorf("%s: exit %d\n%s", cve, code, out)
		}
	}
}
