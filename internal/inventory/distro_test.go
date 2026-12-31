package inventory

import (
	"os"
	"path/filepath"
	"testing"

	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
)

func TestOSRelease(t *testing.T) {
	for _, c := range []struct{ id, version, eco, release string }{
		{"ubuntu", "24.04", "Ubuntu", "24.04"},
		{"debian", "12", "Debian", "12"},
		{"debian", "", "Debian", ""}, // testing and unstable have no number
		{"alpine", "3.20.3", "Alpine", "v3.20"},
		{"alpine", "3.21.0_alpha20240807", "Alpine", "edge"},
		{"rhel", "9.4", "Red Hat", "9"},
		{"rocky", "8.10", "Rocky Linux", "8"},
		{"almalinux", "10.0", "AlmaLinux", "10"},
		// not covered: the report must say so
		{"fedora", "41", "", ""}, {"sles", "15.5", "", ""}, {"opensuse-leap", "15.6", "", ""},
		{"linuxmint", "22", "", ""}, {"amzn", "2023", "", ""}, {"ol", "9.4", "", ""}, {"", "", "", ""},
	} {
		if eco, rel := (OSRelease{ID: c.id, Version: c.version}).Ecosystem(); eco != c.eco || rel != c.release {
			t.Errorf("%s %s: %q %q", c.id, c.version, eco, rel)
		}
	}
	dir := t.TempDir()
	if o := ReadOSRelease(dir); o != (OSRelease{}) {
		t.Errorf("%+v", o)
	}
	p := filepath.Join(dir, "usr", "lib", "os-release")
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("ID=arch\nBUILD_ID=rolling\nnot a pair\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := ReadOSRelease(dir); o.ID != "arch" || o.Name != "arch" {
		t.Errorf("%+v", o)
	}
}

func TestTrackedAs(t *testing.T) {
	for _, c := range []struct {
		eco, name, version string
		meta               any
		pkg, tracked       string
		source, srcVersion string
	}{
		// the epoch of bsdutils is not the one of util-linux
		{"Ubuntu", "bsdutils", "1:2.39.3-9ubuntu6", &dpkgmeta.Metadata{SourceName: "util-linux", SourceVersion: "2.39.3-9ubuntu6"}, "util-linux", "2.39.3-9ubuntu6", "util-linux", "2.39.3-9ubuntu6"},
		{"Debian", "openssl", "3.0.11-1", &dpkgmeta.Metadata{}, "openssl", "3.0.11-1", "openssl", "3.0.11-1"},
		{"Ubuntu", "linux-image-6.11.0-19-generic", "6.11.0-19.19~24.04.1", &dpkgmeta.Metadata{SourceName: "linux-signed-hwe-6.11"}, "linux-hwe-6.11", "6.11.0-19.19~24.04.1", "linux-hwe-6.11", "6.11.0-19.19~24.04.1"},
		{"Debian", "linux-image-6.1.0-21-amd64", "6.1.90-1", &dpkgmeta.Metadata{SourceName: "linux-signed-amd64", SourceVersion: "6.1.90+1"}, "linux", "6.1.90-1", "linux", "6.1.90-1"},
		{"Alpine", "libssl3", "3.3.0-r2", &apkmeta.Metadata{OriginName: "openssl"}, "openssl", "3.3.0-r2", "openssl", "3.3.0-r2"},
		{"Rocky Linux", "bzip2-libs", "1.0.8-8.el9", &rpmmeta.Metadata{SourceRPM: "bzip2-1.0.8-8.el9.src.rpm"}, "bzip2-libs", "0:1.0.8-8.el9", "bzip2", "0:1.0.8-8.el9"},
		{"Rocky Linux", "perl-Errno", "1.30-481.el9", &rpmmeta.Metadata{SourceRPM: "perl-5.32.1-481.el9.src.rpm", Epoch: 4}, "perl-Errno", "4:1.30-481.el9", "perl", "4:5.32.1-481.el9"},
		{"Rocky Linux", "x", "1-1", &rpmmeta.Metadata{SourceRPM: "(none)"}, "x", "0:1-1", "x", "0:1-1"},
		{"Rocky Linux", "x", "1-1", &rpmmeta.Metadata{SourceRPM: "a-b"}, "x", "0:1-1", "x", "0:1-1"},
	} {
		pkg, tracked := trackedAs(c.eco, c.name, c.version, c.meta)
		src, srcVersion := builtFrom(pkg, tracked, c.meta)
		if pkg != c.pkg || tracked != c.tracked || src != c.source || srcVersion != c.srcVersion {
			t.Errorf("%s: %s %s, from %s %s", c.name, pkg, tracked, src, srcVersion)
		}
	}
	if got := (Component{Package: "a"}).SourceName(); got != "a" {
		t.Error(got)
	}
}

func TestForeign(t *testing.T) {
	ubuntu := "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"
	for _, c := range []struct {
		eco  string
		meta any
		want bool
	}{
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: ubuntu, PackageVersion: "3.0.13-0ubuntu3.5"}, false},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "Canonical Kernel Team <kernel-team@canonical.com>", PackageVersion: "6.8.0-31.31"}, false},
		// apt of an up-to-date 24.04, maintained in Debian and built by Ubuntu
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "APT Development Team <deity@lists.debian.org>", PackageVersion: "2.8.4ubuntu0.1"}, false},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "NemOS Team <nemos-team@lists.launchpad.net>", PackageVersion: "1.0"}, false},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "Debian PHP Maintainers <team+pkg-php@tracker.debian.org>", PackageVersion: "8.3.9-1+ubuntu24.04.1+deb.sury.org+1"}, true},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", PackageVersion: "16.3-1.pgdg24.04+1"}, true},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "GitHub", PackageVersion: "2.60.0"}, true},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: "Docker <support@docker.com>", PackageVersion: "5:26.1.0-1~ubuntu.24.04~noble"}, true},
		{"Ubuntu", &dpkgmeta.Metadata{Maintainer: ubuntu, PackageVersion: "1.2-0ubuntu1~ppa1"}, true},
		{"Debian", &dpkgmeta.Metadata{Maintainer: "Debian PHP Maintainers <team+pkg-php@tracker.debian.org>", PackageVersion: "8.3.9-1+0~20240706.14+debian12~1.gbpa1"}, true},
		{"Debian", &dpkgmeta.Metadata{Maintainer: "Debian PostgreSQL Maintainers <team+postgresql@tracker.debian.org>", PackageVersion: "16.3-1.pgdg120+1"}, true},
		{"Debian", &dpkgmeta.Metadata{Maintainer: "x", PackageVersion: "20.15.0-1nodesource1"}, true},
		{"Debian", &dpkgmeta.Metadata{Maintainer: "x", PackageVersion: "1.26.1-1~bookworm"}, true},
		{"Debian", &dpkgmeta.Metadata{Maintainer: "x@example.org", PackageVersion: "2.4.59-1~deb12u1"}, false},
		{"Rocky Linux", &rpmmeta.Metadata{Vendor: "Rocky Enterprise Software Foundation"}, false},
		{"Rocky Linux", &rpmmeta.Metadata{Vendor: "Fedora Project"}, true},
		{"Red Hat", &rpmmeta.Metadata{Vendor: "Red Hat, Inc."}, false},
		{"AlmaLinux", &rpmmeta.Metadata{}, false},
		{"Alpine", &apkmeta.Metadata{}, false},
	} {
		if got := foreign(c.eco, c.meta); got != c.want {
			t.Errorf("%s %+v: %v", c.eco, c.meta, got)
		}
	}
	if !unsure("Debian", &dpkgmeta.Metadata{Maintainer: "x@example.org"}) || unsure("Debian", &dpkgmeta.Metadata{Maintainer: "X <x@debian.org>"}) || unsure("Ubuntu", &dpkgmeta.Metadata{}) {
		t.Error("unsure")
	}
}

func TestIsKernelAndPro(t *testing.T) {
	for name, want := range map[string]bool{
		"linux-image-6.8.0-31-generic": true, "linux-modules-extra-6.8.0-31-generic": true, "linux-headers-6.8.0-31": true,
		"linux-image-6.1.0-21-amd64": true, "kernel": true, "kernel-core": true, "kernel-modules-extra": true,
		"linux-image-generic": false, "linux-libc-dev": false, "linux-firmware": false, "kernel-srpm-macros": false, "openssl": false,
	} {
		if got := IsKernel(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	dir := t.TempDir()
	if ubuntuPro(dir) {
		t.Error("no source")
	}
	p := filepath.Join(dir, "etc", "apt", "sources.list.d", "ubuntu-esm-infra.sources")
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !ubuntuPro(dir) {
		t.Error("ubuntu-esm-infra.sources")
	}
}

func TestRunningKernel(t *testing.T) {
	for _, c := range []struct {
		name, version, running string
		want                   bool
	}{
		{"linux-image-6.1.0-50-amd64", "6.1.195-1", "6.1.0-50-amd64", true},
		{"linux-image-unsigned-6.8.0-163-generic", "6.8.0-163.163", "6.8.0-163-generic", true},
		{"linux-image-6.1.0-51-amd64", "6.1.197-1", "6.1.0-50-amd64", false},
		{"kernel-core", "5.14.0-687.el9", "5.14.0-687.el9.x86_64", true},
		{"kernel-rt-core", "5.14.0-687.el9", "5.14.0-687.el9.x86_64+rt", true},
		{"kernel-core", "5.14.0-687.1.el9", "5.14.0-687.el9.x86_64", false},
		{"linux-lts", "6.12.123-r0", "6.12.123-0-lts", true},
		{"linux-virt", "6.12.123-r0", "6.12.123-0-lts", false},
		{"kernel-headers", "5.14.0-687.el9", "5.14.0-687.el9.x86_64", false},
		{"kernel-core", "5.14.0-687.el9", "", false},
	} {
		if got := (Component{Name: c.name, Version: c.version}).Runs(c.running); got != c.want {
			t.Errorf("%s %s, %s: %v", c.name, c.version, c.running, got)
		}
	}
	if RunningKernel("") != "" || RunningKernel(t.TempDir()) != "" {
		t.Error("not known")
	}
}
