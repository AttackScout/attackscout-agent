package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/os/apk"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	"github.com/google/osv-scalibr/extractor/filesystem/os/rpm"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// KindSystemPackage is a package of the operating system (dpkg, rpm, apk).
const KindSystemPackage = "system-package"

// KindWebServer is nginx, Apache httpd or IIS.
const KindWebServer = "web-server"

const dpkgStatus = "var/lib/dpkg/status"

// systemDBs are the package databases read under the system root, with the
// extractor that parses them and, for the text ones, what the last package
// must say. Nothing is executed: the files are read.
var systemDBs = []struct {
	path string
	last *regexp.Regexp
	new  func(*cpb.PluginConfig) (filesystem.Extractor, error)
}{
	{dpkgStatus, regexp.MustCompile(`(?m)^(Version:|Status: .* (not-installed|config-files)$)`), dpkg.New},
	{"lib/apk/db/installed", regexp.MustCompile(`(?m)^V:`), apk.New},
	{"var/lib/rpm/rpmdb.sqlite", nil, rpm.New},
	{"var/lib/rpm/Packages.db", nil, rpm.New},
	{"var/lib/rpm/Packages", nil, rpm.New},
	{"usr/lib/sysimage/rpm/rpmdb.sqlite", nil, rpm.New},
}

// systemTime is the time left to read one package database.
const systemTime = 5 * time.Minute

// cutDB tells whether a text database misses its end: dpkg and apk write an
// empty line after each package.
func cutDB(f *os.File, size int64, last *regexp.Regexp) error {
	tail, err := disk.Tail(f, size)
	if err != nil || len(tail) == 0 {
		return err
	}
	if err := disk.Cut(tail); err != nil {
		return err
	}
	stanzas := strings.Split(strings.TrimRight(string(tail), "\n"), "\n\n")
	seen := len(stanzas) > 1 || int64(len(tail)) == size // the last one, from its start
	if seen && !last.MatchString(stanzas[len(stanzas)-1]) {
		return errors.New("the last package is not complete")
	}
	return nil
}

// SystemPackages reads the dpkg, apk and rpm databases under sysroot ("/"
// on a server). The OSV ecosystem and the release come from etc/os-release; a
// distribution that is not covered leaves the ecosystem empty. complete is
// false when a database is there and was not read to its end: log says why.
func SystemPackages(sysroot string, log *disk.Log) (out []Component, complete bool) {
	if sysroot == "" {
		return nil, true
	}
	sfs, err := disk.OpenFS(sysroot, 0)
	if err != nil {
		log.Add(disk.Why(sysroot, err))
		return nil, false
	}
	defer func() { _ = sfs.Close() }()
	rel := readOSRelease(sysroot, log)
	eco, release := rel.Ecosystem()
	pro := ubuntuPro(sysroot)
	complete = true
	for _, db := range systemDBs {
		full := filepath.Join(sysroot, filepath.FromSlash(db.path))
		f, info, err := disk.Open(full)
		if disk.IsAbsent(err) {
			continue
		}
		bad := func(u disk.Unread) {
			complete = false
			log.Add(u)
		}
		if err != nil {
			bad(disk.Why(full, err))
			continue
		}
		if db.last != nil {
			if err := cutDB(f, info.Size(), db.last); err != nil {
				bad(disk.Unread{Path: full, Code: disk.Damaged, Detail: err.Error()})
			}
		}
		e, err := db.new(&cpb.PluginConfig{})
		var pkgs []*extractor.Package
		var said []string
		if err == nil {
			pkgs, said, err = extract(e, &filesystem.ScanInput{FS: sfs, Path: db.path, Root: sysroot, Info: info, Reader: f}, systemTime)
		}
		_ = f.Close()
		if err != nil {
			bad(disk.Unread{Path: full, Code: disk.Damaged, Detail: firstLine(err.Error())})
		}
		for _, s := range said {
			// a package without a version; etc/os-release was read above
			if !strings.HasPrefix(s, "osrelease.") {
				bad(disk.Unread{Path: full, Code: disk.Damaged, Detail: firstLine(s)})
			}
		}
		var lists aptLists
		if db.path == dpkgStatus && (eco == "Debian" || eco == "Ubuntu") {
			wanted := map[string]bool{}
			for _, p := range pkgs {
				wanted[p.Name] = true
			}
			lists = readAptLists(sfs, eco, rel.Codename, wanted)
		}
		for _, p := range pkgs {
			// gpg-pubkey entries are the keys of the rpm repositories
			if p.Version == "" || p.Name == "gpg-pubkey" {
				continue
			}
			name, version := trackedAs(eco, p.Name, p.Version, p.Metadata)
			source, sourceVersion := builtFrom(name, version, p.Metadata)
			isForeign, isUnsure, personal := foreign(eco, p.Metadata), unsure(eco, p.Metadata), false
			if db.path == dpkgStatus && (eco == "Debian" || eco == "Ubuntu") {
				isForeign, isUnsure, personal = lists.origin(eco, release, p.Name, p.Version, maintainer(p.Metadata), isForeign, isUnsure)
			}
			out = append(out, Component{Kind: KindSystemPackage, Name: p.Name, Version: p.Version, Ecosystem: eco,
				Package: name, Source: full, Exact: true, Raw: p, Release: release, Distro: rel.Name,
				TrackedVersion: version, SourcePackage: source, SourceVersion: sourceVersion, Foreign: isForeign, Unsure: isUnsure, Personal: personal, Pro: pro})
		}
	}
	return out, complete
}

// UbuntuPro tells whether the system under sysroot has a subscription.
func UbuntuPro(sysroot string) bool { return ubuntuPro(sysroot) }

// ubuntuPro tells whether the Ubuntu Pro (ESM) repositories are enabled: the
// fixes reserved to subscribers can then be installed.
func ubuntuPro(sysroot string) bool {
	for _, f := range []string{"ubuntu-esm-infra", "ubuntu-esm-apps"} {
		for _, ext := range []string{".list", ".sources"} {
			if _, err := os.Stat(filepath.Join(sysroot, "etc", "apt", "sources.list.d", f+ext)); err == nil {
				return true
			}
		}
	}
	return false
}

var (
	reNginxV  = regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`)
	reApacheV = regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)
	reIISV    = regexp.MustCompile(`VersionString\s+REG_SZ\s+Version\s+(\d+\.\d+)`)
)

// WebServers asks nginx, Apache httpd and IIS for their version. The
// commands only print a version; they never touch the network.
func WebServers(run Exec) []Component {
	var out []Component
	if s, err := run("nginx", "-v"); s != "" || err == nil {
		if m := reNginxV.FindStringSubmatch(s); m != nil {
			out = append(out, Component{Kind: KindWebServer, Product: "nginx", Name: "nginx", Version: m[1], Source: "nginx -v", Exact: true})
		}
	}
	for _, bin := range []string{"apache2", "httpd"} {
		if s, _ := run(bin, "-v"); s != "" {
			if m := reApacheV.FindStringSubmatch(s); m != nil {
				out = append(out, Component{Kind: KindWebServer, Product: "apache", Name: "Apache httpd", Version: m[1], Source: bin + " -v", Exact: true})
				break
			}
		}
	}
	if s, _ := run("reg", "query", `HKLM\SOFTWARE\Microsoft\InetStp`, "/v", "VersionString"); s != "" {
		if m := reIISV.FindStringSubmatch(s); m != nil {
			out = append(out, Component{Kind: KindWebServer, Product: "iis", Name: "IIS", Version: m[1], Source: "registry InetStp", Exact: true})
		}
	}
	return out
}
