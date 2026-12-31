package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/inventory"
)

// The defect of 0.3.2: "affected" answered "not affected" when it found
// nothing, even when the distribution had said nothing of the CVE. These tests
// use the real records of CVE-2026-157840 (kernel, not fixed on 30 December
// 2026) and CVE-2026-136270 (glibc, fixed).

const (
	kernelCVE   = "CVE-2026-157840"
	glibcCVE    = "CVE-2026-136270"
	inventedCVE = "CVE-2099-99999"
)

func deb(name, source, version string) string {
	return "Package: " + name + "\nStatus: install ok installed\nMaintainer: Debian and Ubuntu Developers <x@lists.debian.org>\nArchitecture: amd64\nSource: " + source + "\nVersion: " + version + "\nDescription: x\n\n"
}

func apk(name, origin, version string) string {
	return "C:Q1abc=\nP:" + name + "\nV:" + version + "\nA:x86_64\nT:x\no:" + origin + "\n\n"
}

const (
	debian12 = "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"
	noble    = "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"
	alpine   = "ID=alpine\nVERSION_ID=3.22.1\nPRETTY_NAME=\"Alpine Linux v3.22\"\n"
)

// rootWith writes a system with these packages; running is the version of the
// kernel that runs ("" when it is not known).
func rootWith(t *testing.T, release, packages, running string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"etc/os-release": release}
	if strings.Contains(release, "alpine") {
		files["lib/apk/db/installed"] = packages
	} else {
		files["var/lib/dpkg/status"] = packages
	}
	if running != "" {
		files["proc/sys/kernel/osrelease"] = running + "\n"
	}
	for p, s := range files {
		f := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const wsl = "6.6.87.2-microsoft-standard-WSL2"

// fixedKernel is the record of Debian as it would be once the kernel is fixed.
var fixedKernel = map[string]string{"DEBIAN-CVE-2026-90001.json": `{"id":"DEBIAN-CVE-2026-90001","details":"In the Linux kernel, the following vulnerability has been resolved: x","modified":"2026-12-29T00:00:00Z","published":"2026-12-29T00:00:00Z","upstream":["CVE-2026-90001"],"affected":[{"package":{"name":"linux","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.197-1"}]}]}]}`,
	// nginx is concerned; PHP too, in another release only
	"DEBIAN-CVE-2026-90002.json": `{"id":"DEBIAN-CVE-2026-90002","modified":"2026-12-29T00:00:00Z","published":"2026-12-29T00:00:00Z","upstream":["CVE-2026-90002"],"affected":[{"package":{"name":"php8.2","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.2.40-1"}]}]}]}`,
	"DEBIAN-CVE-2026-90003.json": `{"id":"DEBIAN-CVE-2026-90003","modified":"2026-12-29T00:00:00Z","published":"2026-12-29T00:00:00Z","upstream":["CVE-2026-90003"],"affected":[{"package":{"name":"glibc","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`}

func TestAffectedNeedsASource(t *testing.T) {
	image := func(abi, version string) string {
		return deb("linux-image-"+abi+"-amd64", "linux-signed-amd64", version)
	}
	oldLibc, newLibc := deb("libc6", "glibc", "2.36-9+deb12u13"), deb("libc6", "glibc", "2.36-9+deb12u15")
	debianDB := distroDB(t, "Debian", "Debian-2026", fixedKernel)
	ubuntuDB := distroDB(t, "Ubuntu", "Ubuntu-2026", nil)
	alpineDB := distroDB(t, "Alpine", "Alpine-2026", nil)
	const (
		trackerDebian = "https://security-tracker.debian.org/tracker/"
		trackerUbuntu = "https://ubuntu.com/security/"
		trackerAlpine = "https://security.alpinelinux.org/vuln/"
	)
	cases := []struct {
		name, release, packages, running, db, cve string
		code                                      int
		want, not                                 string
	}{
		{"Alpine, kernel installed, no record", alpine, apk("linux-lts", "linux-lts", "6.12.123-r0"), "6.12.123-0-lts", alpineDB, kernelCVE, ExitUnknown, trackerAlpine + kernelCVE, "uname -r"},
		{"Alpine, container, no record", alpine, apk("musl", "musl", "1.2.5-r21"), wsl, alpineDB, kernelCVE, ExitUnknown, "uname -r", "not affected"},
		{"Alpine, glibc is not a package", alpine, apk("musl", "musl", "1.2.5-r21"), "", alpineDB, glibcCVE, ExitUnknown, "once it is fixed", "not affected"},
		{"Alpine, invented number", alpine, apk("musl", "musl", "1.2.5-r21"), "", alpineDB, inventedCVE, ExitUnknown, trackerAlpine + inventedCVE, "not affected"},
		{"Alpine, fixed", alpine, apk("musl", "musl", "1.2.5-r99"), "", alpineDB, "CVE-2026-6042", ExitOK, "ALPINE-CVE-2026-6042", ""},
		{"Alpine, to update", alpine, apk("musl", "musl", "1.2.5-r1"), "", alpineDB, "CVE-2026-6042", ExitFindings, "AFFECTED", ""},

		{"Debian, container", debian12, newLibc, wsl, debianDB, kernelCVE, ExitUnknown, "uname -r", "not affected"},
		{"Debian, container, the kernel that runs", debian12, newLibc, wsl, debianDB, kernelCVE, ExitUnknown, wsl, "db update"},
		{"Debian, kernel without a fix", debian12, image("6.1.0-50", "6.1.195-1"), "6.1.0-50-amd64", debianDB, kernelCVE, ExitFindings, "restart", "isolate"},
		{"Debian, metapackage of the kernel", debian12, deb("linux-image-amd64", "linux-signed-amd64", "6.1.195-1"), "", debianDB, kernelCVE, ExitFindings, "restart", "isolate"},
		{"Debian, kernel fixed and running", debian12, image("6.1.0-51", "6.1.197-1"), "6.1.0-51-amd64", debianDB, "CVE-2026-90001", ExitOK, "not affected", ""},
		{"Debian, kernel fixed, another one runs", debian12, image("6.1.0-51", "6.1.197-1"), "6.1.0-50-amd64", debianDB, "CVE-2026-90001", ExitUnknown, "6.1.0-50-amd64", "not affected"},
		{"Debian, kernel fixed, the one that runs is not known", debian12, image("6.1.0-51", "6.1.197-1"), "", debianDB, "CVE-2026-90001", ExitUnknown, "uname -r", "not affected"},
		{"Debian, glibc fixed", debian12, newLibc, wsl, debianDB, glibcCVE, ExitOK, "DEBIAN-CVE-2026-136270", "uname"},
		{"Debian, glibc to update", debian12, oldLibc, wsl, debianDB, glibcCVE, ExitFindings, "2.36-9+deb12u15", ""},
		{"Debian, the record says that this release is not affected", debian12, oldLibc, wsl, debianDB, "CVE-2026-90003", ExitOK, "DEBIAN-CVE-2026-90003", ""},
		{"Debian, the package is not installed", debian12, newLibc, wsl, debianDB, "CVE-2026-90002", ExitOK, "php8.2", ""},
		{"Debian, the package comes from elsewhere", debian12, newLibc + deb("php8.3-cli", "php8.3", "8.3.9-1+0~20240706.14+debian12~1.gbpa1"), wsl, debianDB, "CVE-2026-90002", ExitUnknown, "php8.3-cli", "not affected"},
		{"Debian, invented number", debian12, newLibc, wsl, debianDB, inventedCVE, ExitUnknown, trackerDebian + inventedCVE, "not affected"},

		{"Ubuntu, container", noble, deb("libc6", "glibc", "2.39-0ubuntu8.13"), wsl, ubuntuDB, kernelCVE, ExitUnknown, "uname -r", "not affected"},
		{"Ubuntu, kernel without a fix", noble, deb("linux-image-6.8.0-163-generic", "linux-signed", "6.8.0-163.163"), "6.8.0-163-generic", ubuntuDB, kernelCVE, ExitFindings, "AFFECTED", "isolate"},
		{"Ubuntu, glibc fixed", noble, deb("libc6", "glibc", "2.39-0ubuntu8.13"), wsl, ubuntuDB, glibcCVE, ExitOK, "UBUNTU-CVE-2026-136270", ""},
		{"Ubuntu, invented number", noble, deb("libc6", "glibc", "2.39-0ubuntu8.13"), wsl, ubuntuDB, inventedCVE, ExitUnknown, trackerUbuntu + inventedCVE, "not affected"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := rootWith(t, c.release, c.packages, c.running)
			code, out, errs := runT(t, testEnv(), "affected", c.cve, "--sysroot", root, "--db", c.db)
			if code != c.code || !strings.Contains(out, c.want) || c.not != "" && strings.Contains(out, c.not) {
				t.Errorf("exit %d, want %d, with %q, without %q\n%s%s", code, c.code, c.want, c.not, out, errs)
			}
			_, fr, _ := runT(t, testEnv(), "affected", c.cve, "--sysroot", root, "--db", c.db, "--lang", "fr")
			if head := map[int]string{ExitOK: "non concerné", ExitFindings: "CONCERNÉ", ExitUnknown: "inconnu"}[c.code]; !strings.Contains(strings.SplitN(fr, "\n", 2)[0], head) {
				t.Errorf("French, want %q:\n%s", head, fr)
			}
			_, js, _ := runT(t, testEnv(), "affected", c.cve, "--sysroot", root, "--db", c.db, "--json")
			var r struct {
				Status  string
				Reasons []struct{ Reason, Message, URL string }
				Sources []struct{ Records []string }
			}
			if err := json.Unmarshal([]byte(js), &r); err != nil {
				t.Fatal(err)
			}
			if want := map[int]string{ExitOK: "not_affected", ExitFindings: "affected", ExitUnknown: "unknown"}[c.code]; r.Status != want ||
				(want == "unknown") != (len(r.Reasons) > 0) || (want == "not_affected") != (len(r.Sources) > 0) {
				t.Errorf("%s: %+v\n%s", want, r, js)
			}
			for _, x := range r.Reasons {
				if x.Reason == "" || x.Message == "" || !strings.Contains(x.URL, c.cve) {
					t.Errorf("%+v", x)
				}
			}
		})
	}
}

// PHP compiled in /usr/local (the official Docker images): no package says its
// version.
func TestAffectedRuntimeWithoutPackage(t *testing.T) {
	db := distroDB(t, "Debian", "Debian-2026", fixedKernel)
	e := testEnv()
	e.exec = func(name string, _ ...string) (string, error) {
		if name == "php" {
			return "PHP 8.2.1 (cli)", nil
		}
		return "", os.ErrNotExist
	}
	root := rootWith(t, debian12, deb("libc6", "glibc", "2.36-9+deb12u15"), "")
	code, out, _ := runT(t, e, "affected", "CVE-2026-90002", "--sysroot", root, "--db", db)
	if code != ExitUnknown || !strings.Contains(out, "PHP 8.2.1") {
		t.Errorf("exit %d\n%s", code, out)
	}
	// with its package, the version is known
	root = rootWith(t, debian12, deb("php8.2-cli", "php8.2", "8.2.40-1"), "")
	if code, out, _ = runT(t, e, "affected", "CVE-2026-90002", "--sysroot", root, "--db", db); code != ExitOK {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// WordPress downloaded from wordpress.org: Debian has a record for its own
// package, which is not the one of the site.
func TestAffectedCMSWithoutPackage(t *testing.T) {
	db := distroDB(t, "Debian", "Debian-2026", map[string]string{"DEBIAN-CVE-2026-90004.json": `{"id":"DEBIAN-CVE-2026-90004","modified":"2026-12-29T00:00:00Z","published":"2026-12-29T00:00:00Z","upstream":["CVE-2026-90004"],"affected":[{"package":{"name":"wordpress","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.1+dfsg1-1"}]}]}]}`})
	libc := deb("libc6", "glibc", "2.36-9+deb12u15")
	site := func(version string) string {
		return tree(t, map[string]string{"wp-includes/version.php": "<?php\n$wp_version = '" + version + "';\n"})
	}
	pkg := libc + deb("wordpress", "wordpress", "6.1.6+dfsg1-0+deb12u1")
	for name, c := range map[string]struct {
		packages, root string
		want           int
	}{
		"downloaded":     {libc, site("5.8"), ExitUnknown},
		"package":        {pkg, site("6.1.6"), ExitOK},
		"both":           {pkg, site("5.8"), ExitUnknown},
		"both, 6.1":      {pkg, site("6.1"), ExitUnknown}, // not the 6.1.6 of the package
		"in a directory": {libc, tree(t, map[string]string{"index.php": "", "blog/wp-includes/version.php": "<?php\n$wp_version = '5.8';\n"}), ExitUnknown},
		"no WordPress":   {libc, tree(t, map[string]string{"index.php": "<?php"}), ExitOK},
	} {
		code, out, _ := runT(t, testEnv(), "affected", "CVE-2026-90004", "--sysroot", rootWith(t, debian12, c.packages, ""), "--db", db, "--root", c.root)
		if code != c.want || code == ExitUnknown && !strings.Contains(out, "WordPress 5.8") && !strings.Contains(out, "WordPress 6.1") {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, c.want, out)
		}
	}
	// no web root: nothing says that there is no WordPress
	if code, out, _ := runT(t, testEnv(), "affected", "CVE-2026-90004", "--sysroot", rootWith(t, debian12, libc, ""), "--db", db); code != ExitUnknown || !strings.Contains(out, "--root") {
		t.Errorf("exit %d\n%s", code, out)
	}
	// named with --project, or the second site of the server
	code, out, _ := runT(t, testEnv(), "affected", "CVE-2026-90004", "--sysroot", rootWith(t, debian12, libc, ""), "--db", db, "--project", site("5.8"))
	if code != ExitUnknown || !strings.Contains(out, "WordPress 5.8") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestAffectedInProjects(t *testing.T) {
	db := localDB(t)
	proj := npmOnly(t)
	code, out, _ := runT(t, testEnv(), "affected", inventedCVE, "--project", proj, "--db", db)
	if code != ExitUnknown || strings.Contains(out, "not affected") || !strings.Contains(out, "https://osv.dev/list?q="+inventedCVE) {
		t.Errorf("no record: exit %d\n%s", code, out)
	}
	lock := filepath.Join(proj, "package-lock.json")
	data, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte(strings.ReplaceAll(string(data), "4.17.20", "4.17.21")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"} {
		code, out, _ = runT(t, testEnv(), "affected", id, "--project", proj, "--db", db)
		if code != ExitOK || !strings.Contains(out, "GHSA-35jh-r3h4-6jhm") || !strings.Contains(out, "lodash") {
			t.Errorf("fixed version: exit %d\n%s", code, out)
		}
	}
}

// On a distribution that is not covered, "db update" would change nothing.
func TestAffectedOnAnotherDistribution(t *testing.T) {
	root := rootWith(t, "ID=linuxmint\nVERSION_ID=22\nPRETTY_NAME=\"Linux Mint 22\"\n", deb("libc6", "glibc", "2.39-0ubuntu8.13"), "")
	code, out, _ := runT(t, testEnv(), "affected", glibcCVE, "--sysroot", root, "--db", t.TempDir())
	if code != ExitUnknown || strings.Contains(out, "db update") || !strings.Contains(out, "not covered") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// The reports of "scan" follow the same rule, in one line.
func TestScanSaysThatTheKernelIsNotChecked(t *testing.T) {
	db := distroDB(t, "Debian", "Debian-2026", fixedKernel)
	libc := deb("libc6", "glibc", "2.36-9+deb12u15")
	image := func(abi, version string) string {
		return deb("linux-image-"+abi+"-amd64", "linux-signed-amd64", version)
	}
	cases := []struct{ name, packages, running, reason, en, fr string }{
		{"container", libc, wsl, "no_kernel_package", "no kernel package", "aucun paquet du noyau"},
		{"kernel from elsewhere", libc + image("6.1.0-51", "6.1.197-1"), wsl, "other_kernel", wsl, wsl},
		{"not restarted", libc + image("6.1.0-50", "6.1.195-1") + image("6.1.0-51", "6.1.197-1"), "6.1.0-50-amd64", "kernel_restart", "restart", "redémarrez"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := rootWith(t, debian12, c.packages, c.running)
			for _, format := range []string{"text", "json", "sarif", "markdown"} {
				for lang, want := range map[string]string{"en": c.en, "fr": c.fr} {
					_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--format", format, "--lang", lang, "--sysroot", root, "--db", db)
					if !strings.Contains(out, want) || !strings.Contains(out, "uname -r") && c.reason != "kernel_restart" {
						t.Errorf("%s, %s: missing %q\n%s", format, lang, want, out)
					}
					if format == "json" && !strings.Contains(out, `"reason": "`+c.reason+`"`) {
						t.Errorf("reason %s missing", c.reason)
					}
				}
			}
		})
	}
	// the newest kernel runs, or nothing says which one: nothing to add
	for _, running := range []string{"6.1.0-51-amd64", ""} {
		_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--sysroot", rootWith(t, debian12, libc+image("6.1.0-51", "6.1.197-1"), running), "--db", db)
		if strings.Contains(out, "uname -r") {
			t.Errorf("%q\n%s", running, out)
		}
	}
	// a distribution that publishes fixed CVEs only: never "pass"
	r := scanJSON(t, rootWith(t, alpine, apk("musl", "musl", "1.2.5-r99"), ""), distroDB(t, "Alpine", "Alpine-2026", nil))
	if st, note := r.cveCheck(t); st == "pass" || !strings.Contains(note, "once it is fixed") || r.status("musl") != "partial" {
		t.Errorf("Alpine: %s, %q, %s", st, note, r.status("musl"))
	}
}

func TestKernelNames(t *testing.T) {
	for name, want := range map[string]bool{"linux-image-6.1.0-50-amd64": true, "linux-image-unsigned-6.8.0-163-generic": true, "kernel-core": true, "kernel": true,
		"linux-lts": true, "linux-virt": true, "kernel-headers": false, "linux-headers-6.1.0-50-amd64": false, "linux-libc-dev": false, "linux-pam": false,
		"linux-firmware": false, "linux-headers": false, "linux-base": false, "kernel-rt-core": true, "linux-image-amd64": false} {
		if got := inventory.IsKernelImage(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
