package inventory

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// OSRelease is what etc/os-release says of the system.
type OSRelease struct {
	ID      string // "ubuntu"
	Like    string // ID_LIKE, "debian"
	Version string // VERSION_ID, "24.04"
	Name    string // PRETTY_NAME, or ID and VERSION_ID
	// Codename is VERSION_CODENAME, "noble".
	Codename string
}

// ReadOSRelease reads etc/os-release (or usr/lib/os-release) under sysroot.
func ReadOSRelease(sysroot string) OSRelease { return readOSRelease(sysroot, nil) }

func readOSRelease(sysroot string, log *disk.Log) OSRelease {
	var o OSRelease
	if sysroot == "" {
		return o
	}
	var data []byte
	for _, dir := range []string{"etc", filepath.Join("usr", "lib")} {
		p := filepath.Join(sysroot, dir, "os-release")
		var err error
		if data, err = disk.ReadSmall(p); err == nil {
			break
		}
		log.Err(p, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = v
		case "ID_LIKE":
			o.Like = v
		case "VERSION_ID":
			o.Version = v
		case "PRETTY_NAME":
			o.Name = v
		case "VERSION_CODENAME":
			o.Codename = v
		}
	}
	if o.Name == "" {
		o.Name = strings.TrimSpace(o.ID + " " + o.Version)
	}
	return o
}

// Ecosystem returns the OSV ecosystem of the distribution and the release as
// this tool names it ("24.04", "12", "v3.20", "9"). The ecosystem is empty for
// a distribution whose data is not covered: its packages are listed, and the
// report says that their CVEs are not checked.
func (o OSRelease) Ecosystem() (eco, release string) {
	major, _, _ := strings.Cut(o.Version, ".")
	switch o.ID {
	case "ubuntu":
		return "Ubuntu", o.Version
	case "debian":
		return "Debian", major
	case "alpine":
		p := strings.Split(o.Version, ".")
		if len(p) < 2 || strings.Contains(o.Version, "_alpha") {
			return "Alpine", "edge"
		}
		return "Alpine", "v" + p[0] + "." + p[1]
	case "rhel":
		return "Red Hat", major
	case "rocky":
		return "Rocky Linux", major
	case "almalinux":
		return "AlmaLinux", major
	}
	return "", ""
}

// OSEcosystem returns the OSV ecosystem of the system under sysroot, from
// etc/os-release ("" when unknown or not covered).
func OSEcosystem(sysroot string) string {
	eco, _ := ReadOSRelease(sysroot).Ecosystem()
	return eco
}

// InstallCertificates returns the command that installs the root certificates
// ("" when the distribution is not known).
func (o OSRelease) InstallCertificates() string {
	for _, id := range append([]string{o.ID}, strings.Fields(o.Like)...) {
		switch id {
		case "debian", "ubuntu":
			return "apt-get update && apt-get install -y ca-certificates"
		case "alpine":
			return "apk add ca-certificates"
		case "rhel", "fedora", "centos", "rocky", "almalinux":
			return "dnf install -y ca-certificates"
		case "suse", "opensuse", "sles":
			return "zypper install -y ca-certificates-mozilla"
		case "arch":
			return "pacman -S ca-certificates"
		}
	}
	return ""
}

// reThirdParty recognizes the version suffixes of the usual third-party
// repositories of Debian and Ubuntu (PostgreSQL, PHP by Ondřej Surý, NodeSource,
// Docker, nginx.org, MariaDB, Launchpad PPAs) and of the backports: these
// versions are not the ones the security tracker of the distribution follows.
// Debian has packages whose version looks like them: 5.5.0+debpgdg-1, and
// 3+0~20260321+0b77e1b-1.
var reThirdParty = regexp.MustCompile(`(^|[^a-z])pgdg|nodesource|[+-]dmo|\+0~20\d{6}[^-]*$|\+maria~|ppa|~bpo|~(debian|ubuntu)\.\d|~(focal|jammy|noble|resolute|bullseye|bookworm|trixie|forky)(-\d|$)|\+(deb\.sury\.org|ubuntu\d\d\.\d\d\.\d\+deb)`)

// reUbuntuRevision ends the versions that Ubuntu gives. The compilers that it
// brings to an older release look like a backport: cargo
// 1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1.
var reUbuntuRevision = regexp.MustCompile(`-\d+ubuntu\d[0-9.]*$`)

var reUbuntuMaintainer = regexp.MustCompile(`ubuntu\.com|canonical\.com|debian\.(org|net)|lists\.launchpad\.net`)

// foreign tells whether a package was not built by the distribution: its
// CVEs are not in the database of the distribution.
func foreign(eco string, meta any) bool {
	switch m := meta.(type) {
	case *dpkgmeta.Metadata:
		if reThirdParty.MatchString(m.PackageVersion) && (eco != "Ubuntu" || !reUbuntuRevision.MatchString(m.PackageVersion)) {
			return true
		}
		// Ubuntu rewrites the maintainer of the packages it builds, except when they
		// are maintained in Debian (apt) or on Launchpad
		return eco == "Ubuntu" && m.Maintainer != "" && !reUbuntuMaintainer.MatchString(m.Maintainer)
	case *rpmmeta.Metadata:
		want := map[string]string{"Red Hat": "Red Hat", "Rocky Linux": "Rocky", "AlmaLinux": "AlmaLinux"}[eco]
		return want != "" && m.Vendor != "" && !strings.Contains(m.Vendor, want)
	}
	return false
}

// unsure tells whether the maintainer of a Debian package is not a Debian
// address: a member of the project, or another repository.
func unsure(eco string, meta any) bool {
	m, ok := meta.(*dpkgmeta.Metadata)
	return ok && eco == "Debian" && !strings.Contains(strings.ToLower(m.Maintainer), "debian")
}

func maintainer(meta any) string {
	if m, ok := meta.(*dpkgmeta.Metadata); ok {
		return m.Maintainer
	}
	return ""
}

// trackedAs returns the package name and version that the security data of
// the distribution uses: the source package for Debian, Ubuntu and Alpine, the
// binary package with its epoch for the rpm distributions.
func trackedAs(eco, name, version string, meta any) (string, string) {
	switch m := meta.(type) {
	case *dpkgmeta.Metadata:
		if m.SourceName != "" {
			name = m.SourceName
		}
		// the signed kernel images are built from "linux", with its version
		if rest, ok := strings.CutPrefix(name, "linux-signed"); ok {
			if eco == "Debian" {
				rest = ""
			}
			return "linux" + rest, version
		}
		if m.SourceVersion != "" {
			version = m.SourceVersion
		}
	case *apkmeta.Metadata:
		if m.OriginName != "" {
			name = m.OriginName
		}
	case *rpmmeta.Metadata:
		version = strconv.Itoa(m.Epoch) + ":" + version
	}
	return name, version
}

// builtFrom returns the source package and its version. For rpm they come from
// the name of the source rpm ("bzip2-1.0.8-8.el9.src.rpm"), with the epoch of
// the package.
func builtFrom(name, version string, meta any) (string, string) {
	m, ok := meta.(*rpmmeta.Metadata)
	if !ok {
		return name, version
	}
	s := strings.TrimSuffix(strings.TrimSuffix(m.SourceRPM, ".rpm"), ".src")
	r := strings.LastIndexByte(s, '-')
	if r <= 0 {
		return name, version
	}
	v := strings.LastIndexByte(s[:r], '-')
	if v <= 0 {
		return name, version
	}
	return s[:v], strconv.Itoa(m.Epoch) + ":" + s[v+1:]
}

// reKernel recognizes the packages of one kernel build: several stay installed
// side by side, only the newest one can be up to date.
var reKernel = regexp.MustCompile(`^linux-(image|modules|headers|tools|cloud-tools|buildinfo|support|kbuild)-.*\d+\.\d+|^linux-[a-z0-9.-]*headers-\d+\.\d+|^kernel(-core|-devel|-headers|-modules|-modules-core|-modules-extra)?$`)

// IsKernel tells whether a system package belongs to one kernel build.
func IsKernel(name string) bool { return reKernel.MatchString(name) }
