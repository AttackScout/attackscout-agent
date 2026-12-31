package inventory

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pierrec/lz4/v4"
)

// The defect of 0.3.3: a package of Debian whose maintainer has a private
// address passed for a package from another source.

func writeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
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

func packed(t *testing.T, w interface {
	io.WriteCloser
	Reset(io.Writer)
}, s string) string {
	t.Helper()
	var b bytes.Buffer
	w.Reset(&b)
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func debPkg(name, version, maintainer string) string {
	return "Package: " + name + "\nStatus: install ok installed\nMaintainer: " + maintainer + "\nArchitecture: amd64\nVersion: " + version + "\nDescription: x\n\n"
}

func offered(pairs ...string) string {
	out := ""
	for i := 0; i < len(pairs); i += 2 {
		out += "Package: " + pairs[i] + "\nArchitecture: amd64\nVersion: " + pairs[i+1] + "\nDescription: x\n\n"
	}
	return out
}

func releaseFile(origin, suite, codename string) string {
	return "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: " + origin + "\nSuite: " + suite + "\nCodename: " + codename + "\nSHA256:\n Origin: no\n"
}

const (
	bookworm      = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
	trixieRelease = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"
	noble         = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"
	person        = "Sebastian <sebastian@breakpoint.cc>"
	team          = "Team <x@lists.debian.org>"
	ubuntu        = "Ubuntu Developers <x@lists.ubuntu.com>"
)

// states runs the inventory: "" for a package of the distribution, else
// foreign, unsure or personal.
func states(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	comps, complete := SystemPackages(writeRoot(t, files), nil)
	if !complete || len(comps) == 0 {
		t.Fatalf("%d packages, complete: %v", len(comps), complete)
	}
	out := map[string]string{}
	for _, c := range comps {
		s := ""
		if c.Foreign {
			s += "foreign "
		}
		if c.Unsure {
			s += "unsure "
		}
		if c.Personal {
			s += "personal"
		}
		out[c.Name] = strings.TrimSpace(s)
	}
	return out
}

func compare(t *testing.T, got, want map[string]string) {
	t.Helper()
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
}

// Without the lists (a container image), only the version speaks.
func TestOriginWithoutLists(t *testing.T) {
	got := states(t, map[string]string{"etc/os-release": bookworm, dpkgStatus: debPkg("liblzma5", "5.4.1-1+deb12u2", person) +
		debPkg("rebuilt", "1.0-1+deb12u1+b3", person) + debPkg("new-upstream", "1:140.9.0esr-1~deb12u1", person) + debPkg("logsave", "1.47.0-2+b2", person) +
		debPkg("vendor", "1.0", "x@example.org") + debPkg("trixie", "2.41-12+deb13u6", team) + debPkg("trixie-person", "5.8.1-1+deb13u1", person) +
		debPkg("bullseye", "1.0-1+deb11u1", team) + debPkg("typo", "13.0.1-1+deb131u3", team) + debPkg("bash", "5.2.15-2", team) +
		debPkg("nginx", "1.28.0-1~bookworm", "nginx <x@nginx.com>")})
	compare(t, got, map[string]string{"liblzma5": "personal", "rebuilt": "personal", "new-upstream": "personal", "logsave": "unsure", "vendor": "unsure",
		"trixie": "foreign", "trixie-person": "foreign unsure", "bullseye": "", "typo": "", "bash": "", "nginx": "foreign unsure"})
}

func TestOriginFromLists(t *testing.T) {
	const main, sec, sid, docker = "deb.debian.org_debian_dists_bookworm", "deb.debian.org_debian-security_dists_bookworm-security", "deb.debian.org_debian_dists_sid", "download.docker.com_linux_debian_dists_bookworm"
	status := debPkg("liblzma5", "5.4.1-1+deb12u2", person) + debPkg("logsave", "1.47.0-2", person) + debPkg("outdated", "2.0-1", person) + debPkg("outdated-team", "2.0-1", team) +
		debPkg("local", "2.0-1+acme1", person) + debPkg("backdoor", "5.6.1-1", person) + debPkg("backdoor-team", "5.6.1-1", team) + debPkg("pinned", "2.43-5", team) +
		debPkg("containerd.io", "1.7-1", "x <x@docker.com>") + debPkg("dropped", "1.0-1", person) + debPkg("newer-revision", "3.0-9", team) + debPkg("broken", "not a version", person)
	base := map[string]string{
		"etc/os-release": bookworm, dpkgStatus: status,
		aptDir + "/lock":                 "",
		aptDir + "/" + main + "_Release": releaseFile("Debian", "oldstable", "bookworm"),
		aptDir + "/" + main + "_main_binary-amd64_Packages": offered("logsave", "1.47.0-2", "outdated", "2.0-3", "outdated-team", "2.0-3", "local", "2.0-3",
			"backdoor", "5.4.1-1", "backdoor-team", "5.4.1-1", "pinned", "2.36-9", "newer-revision", "3.0-2", "broken", "1.0-1"),
		aptDir + "/" + sec + "_InRelease":                       releaseFile("Debian", "oldstable-security", "bookworm-security"),
		aptDir + "/" + sec + "_main_binary-amd64_Packages":      offered("liblzma5", "5.4.1-1+deb12u2"),
		aptDir + "/" + sid + "_InRelease":                       releaseFile("Debian", "unstable", "sid"),
		aptDir + "/" + sid + "_main_binary-amd64_Packages":      offered("pinned", "2.43-5", "outdated-team", "2.0-1"),
		aptDir + "/" + docker + "_InRelease":                    releaseFile("Docker", "bookworm", "bookworm"),
		aptDir + "/" + docker + "_stable_binary-amd64_Packages": offered("containerd.io", "1.7-1"),
		aptDir + "/no-release_Packages":                         offered("dropped", "1.0-1"),
	}
	want := map[string]string{"liblzma5": "personal", "logsave": "personal", "outdated": "personal", "outdated-team": "", "local": "unsure", "newer-revision": "",
		// taken by hand from the next release: this one says nothing of it
		"backdoor": "foreign unsure", "backdoor-team": "foreign", "pinned": "foreign", "containerd.io": "unsure", "dropped": "unsure", "broken": "foreign unsure"}
	t.Run("plain", func(t *testing.T) { compare(t, states(t, base), want) })
	for ext, pack := range map[string]func(string) string{
		".lz4": func(s string) string { return packed(t, lz4.NewWriter(nil), s) },
		".gz":  func(s string) string { return packed(t, gzip.NewWriter(nil), s) },
	} {
		t.Run(ext, func(t *testing.T) {
			files := map[string]string{}
			for p, s := range base {
				if strings.HasSuffix(p, "_Packages") {
					p, s = p+ext, pack(s)
				}
				files[p] = s
			}
			compare(t, states(t, files), want)
		})
	}
	// lists that cannot be read prove nothing
	t.Run("damaged", func(t *testing.T) {
		files := map[string]string{}
		for p, s := range base {
			if strings.HasSuffix(p, "_Packages") {
				files[p+".gz"], files[p+".xz"] = "damaged", s
				continue
			}
			files[p] = s
		}
		compare(t, states(t, files), map[string]string{"liblzma5": "personal", "logsave": "unsure", "outdated": "unsure", "pinned": ""})
	})
}

// After an upgrade that is not finished, most packages are the ones of the
// previous release: they are the ones to update, and must stay checked.
func TestOriginAfterAnUpgrade(t *testing.T) {
	const old, trixie = "deb.debian.org_debian_dists_bookworm", "deb.debian.org_debian_dists_trixie"
	files := map[string]string{
		"etc/os-release":                  trixieRelease,
		dpkgStatus:                        debPkg("bash", "5.2.15-2", team) + debPkg("marked", "1.0-1+deb12u3", team) + debPkg("new", "3.5-1", team),
		aptDir + "/" + old + "_InRelease": releaseFile("Debian", "oldstable", "bookworm"),
		aptDir + "/" + old + "_main_binary-amd64_Packages": offered("bash", "5.2.15-2", "marked", "1.0-1+deb12u3"),
	}
	want := map[string]string{"bash": "", "marked": "", "new": ""}
	compare(t, states(t, files), want) // the sources of apt still name the old release only
	files[aptDir+"/"+trixie+"_InRelease"] = releaseFile("Debian", "stable", "trixie")
	files[aptDir+"/"+trixie+"_main_binary-amd64_Packages"] = offered("bash", "5.2.37-2", "marked", "1.2-1", "new", "3.5-1")
	compare(t, states(t, files), want)
}

func TestOriginUbuntu(t *testing.T) {
	const main, ppa, esm, back = "archive.ubuntu.com_ubuntu_dists_noble-updates", "ppa.launchpadcontent.net_x_y_ubuntu_dists_noble", "esm.ubuntu.com_apps_ubuntu_dists_noble-apps-security", "archive.ubuntu.com_ubuntu_dists_noble-backports"
	files := map[string]string{"etc/os-release": noble, dpkgStatus: debPkg("cargo", "1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.24.04.1", ubuntu) + debPkg("tasksel", "3.68", "Eddy <eddy@example.org>") +
		debPkg("driver", "550.1-0ubuntu0~gpu24.04.1", ubuntu) + debPkg("esm", "1.0-1ubuntu0.1~esm1", ubuntu) + debPkg("backport", "9.0-1ubuntu1", ubuntu) + debPkg("next", "2.0-1ubuntu0.26.04.1", ubuntu) +
		debPkg("older", "0.2.0-3ubuntu0.20.04.3", ubuntu) + debPkg("vendor", "1.0-1", "x <x@example.org>")}
	compare(t, states(t, files), map[string]string{"cargo": "", "tasksel": "foreign", "driver": "", "esm": "", "next": "foreign", "older": "", "vendor": "foreign"})
	for p, s := range map[string]string{
		main + "_InRelease": releaseFile("Ubuntu", "noble-updates", "noble"), main + "_main_binary-amd64_Packages": offered("tasksel", "3.68", "driver", "535.1-0ubuntu1"),
		ppa + "_InRelease": releaseFile("LP-PPA-x-y", "noble", "noble"), ppa + "_main_binary-amd64_Packages": offered("driver", "550.1-0ubuntu0~gpu24.04.1"),
		esm + "_InRelease": releaseFile("UbuntuESMApps", "noble-apps-security", "noble"), esm + "_main_binary-amd64_Packages": offered("esm", "1.0-1ubuntu0.1~esm1"),
		back + "_InRelease": releaseFile("Ubuntu", "noble-backports", "noble"), back + "_main_binary-amd64_Packages": offered("backport", "9.0-1ubuntu1"),
	} {
		files[aptDir+"/"+p] = s
	}
	compare(t, states(t, files), map[string]string{"cargo": "", "tasksel": "", "driver": "foreign", "esm": "", "backport": "foreign", "vendor": "foreign"})
}

func TestVersionsThatLookForeign(t *testing.T) {
	for v, want := range map[string]bool{"5.5.0+debpgdg-1": false, "3+0~20260321+0b77e1b-1": false, "16.3-1.pgdg120+1": true, "8.3.9-1+0~20240706.14+debian12~1.gbpa1": true, "1.0-1~bpo12+1": true} {
		if got := reThirdParty.MatchString(v); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
}

func TestKernelHeaders(t *testing.T) {
	for name, want := range map[string]bool{"linux-libc-dev": true, "linux-libc-dev-arm64-cross": true, "linux-headers-6.1.0-50-amd64": true, "linux-headers-amd64": true, "linux-headers-6.1.0-50-common": true,
		"linux-hwe-6.8-headers-6.8.0-50": true, "linux-kbuild-6.1": true, "linux-headers": true, "linux-lts-dev": true, "kernel-headers": true, "kernel-devel": true, "kernel-devel-matched": true, "kernel-rt-64k-devel": true,
		"linux-image-6.1.0-50-amd64": false, "linux-modules-6.8.0-50-generic": false, "kernel": false, "kernel-core": false, "kernel-modules": false, "kernel-tools": false, "linux-perf": false, "linux-lts": false,
		"linux-libc": false, "linux-firmware": false, "libc6-dev": false} {
		if got := (Component{Kind: KindSystemPackage, Name: name}).KernelHeaders(); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if (Component{Kind: KindDependency, Name: "linux-headers"}).KernelHeaders() {
		t.Error("a library")
	}
}
