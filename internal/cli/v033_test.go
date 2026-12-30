package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The defect of 0.3.2: in a minimal system (debian:12-slim, ubuntu:24.04),
// without ca-certificates, "db update" failed and "affected" answered
// "unknown", without a word on what to install.

func osRoot(t *testing.T, release string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"var/lib/dpkg/status": "Package: hostname\nStatus: install ok installed\nMaintainer: Debian <x@lists.debian.org>\nArchitecture: amd64\nVersion: 3.23\nDescription: x\n\n",
	}
	if release != "" {
		files["etc/os-release"] = release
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

const aptCerts = "apt-get update && apt-get install -y ca-certificates"

var certCommands = map[string]struct{ release, want string }{
	"debian":  {"ID=debian\nVERSION_ID=\"12\"\n", aptCerts},
	"ubuntu":  {"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n", aptCerts},
	"mint":    {"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\n", aptCerts},
	"alpine":  {"ID=alpine\nVERSION_ID=3.20.3\n", "apk add ca-certificates"},
	"rocky":   {"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n", "dnf install -y ca-certificates"},
	"fedora":  {"ID=fedora\nVERSION_ID=43\n", "dnf install -y ca-certificates"},
	"suse":    {"ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n", "zypper install -y ca-certificates-mozilla"},
	"arch":    {"ID=arch\n", "pacman -S ca-certificates"},
	"unknown": {"ID=other\n", "SSL_CERT_FILE"},
	"none":    {"", "SSL_CERT_FILE"},
}

func TestDBUpdateWithoutRootCertificates(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	old, oldKEV, oldEOL, oldEPSS := archiveHost, kevURL, eolBase, epssURL
	archiveHost, kevURL, eolBase, epssURL = srv.URL, srv.URL+"/kev", srv.URL+"/eol", srv.URL+"/epss"
	defer func() { archiveHost, kevURL, eolBase, epssURL = old, oldKEV, oldEOL, oldEPSS }()
	for name, c := range certCommands {
		t.Run(name, func(t *testing.T) {
			e := testEnv()
			e.sysroot = osRoot(t, c.release)
			e.noRoots = func() bool { return true }
			code, _, errs := runT(t, e, "db", "update", "--db", t.TempDir(), "--ecosystems", "npm")
			if code != ExitFindings {
				t.Errorf("the exit code must stay 1: %d", code)
			}
			lines := strings.Split(strings.TrimSpace(errs), "\n")
			last := lines[len(lines)-1]
			if !strings.Contains(last, "no root certificates") || !strings.Contains(last, c.want) {
				t.Errorf("last line: %s", last)
			}
			if strings.Count(errs, "no root certificates") != 1 {
				t.Errorf("the advice must be given once:\n%s", errs)
			}
		})
	}
	// the certificates are there: a proxy, not a missing package
	e := testEnv()
	e.noRoots = func() bool { return false }
	_, _, errs := runT(t, e, "db", "update", "--db", t.TempDir(), "--ecosystems", "npm")
	if !strings.Contains(errs, "proxy") || strings.Contains(errs, "apt-get") {
		t.Errorf("unknown authority with root certificates:\n%s", errs)
	}
}

// Another failure is not explained by the certificates.
func TestDBUpdateOtherFailure(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	old, oldKEV, oldEOL, oldEPSS := archiveHost, kevURL, eolBase, epssURL
	archiveHost, kevURL, eolBase, epssURL = srv.URL, srv.URL+"/kev", srv.URL+"/eol", srv.URL+"/epss"
	defer func() { archiveHost, kevURL, eolBase, epssURL = old, oldKEV, oldEOL, oldEPSS }()
	e := testEnv()
	e.noRoots = func() bool { return true }
	code, _, errs := runT(t, e, "db", "update", "--db", t.TempDir(), "--ecosystems", "npm")
	if code != ExitFindings || strings.Contains(errs, "certificate") {
		t.Errorf("%d\n%s", code, errs)
	}
}

func TestAffectedWithoutRootCertificates(t *testing.T) {
	c := certCommands["debian"]
	e := testEnv()
	e.sysroot = osRoot(t, c.release)
	e.noRoots = func() bool { return true }
	args := []string{"affected", "CVE-2026-136270", "--db", t.TempDir()}
	code, out, _ := runT(t, e, args...)
	if code != ExitUnknown || !strings.Contains(out, "no root certificates") || !strings.Contains(out, c.want) {
		t.Errorf("exit %d\n%s", code, out)
	}
	code, out, _ = runT(t, e, append(args, "--lang", "fr")...)
	if code != ExitUnknown || !strings.Contains(out, "certificats racine") || !strings.Contains(out, c.want) {
		t.Errorf("exit %d\n%s", code, out)
	}
	code, out, _ = runT(t, e, append(args, "--json")...)
	var r struct{ Status, Hint string }
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != ExitUnknown || r.Status != "unknown" || !strings.Contains(r.Hint, c.want) {
		t.Errorf("exit %d, %v\n%s", code, err, out)
	}
	e.noRoots = func() bool { return false }
	if _, out, _ = runT(t, e, args...); strings.Contains(out, "root certificates") {
		t.Errorf("the certificates are installed:\n%s", out)
	}
	// complete data: nothing to download, nothing to say
	e.noRoots = func() bool { return true }
	code, out, _ = runT(t, e, "affected", glibcCVE, "--sysroot", rootWith(t, noble, deb("libc6", "glibc", "2.39-0ubuntu8.13"), ""), "--db", distroDB(t, "Ubuntu", "Ubuntu-2026", nil))
	if code != ExitOK || strings.Contains(out, "root certificates") {
		t.Errorf("exit %d\n%s", code, out)
	}
}
