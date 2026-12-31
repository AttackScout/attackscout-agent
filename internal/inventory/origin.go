package inventory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/semantic"
	"github.com/pierrec/lz4/v4"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// dpkg does not write where a package comes from. The address of its maintainer
// is a poor clue: one package of Debian out of twelve is maintained by a person
// with a private address (xz-utils, e2fsprogs, freetype...). Two things tell
// it: the lists that apt downloaded, and the version, which carries the mark of
// the updates of a stable release (+deb12u2).

// aptDir is where apt keeps the lists of the packages of each source.
const aptDir = "var/lib/apt/lists"

// maxList caps one list of packages, once decompressed (Ubuntu universe is 80 MB).
const maxList = 1 << 30

// aptLists are the versions of the installed packages that the lists of apt
// offer, by package.
type aptLists struct {
	// own: the distribution, for this release.
	own map[string][]string
	// mirror: a copy of the distribution under another name (aptly, Artifactory).
	// It may hold the packages of other sources too.
	mirror map[string][]string
	// next: another release of the distribution. The security data of this
	// release says nothing of it.
	next map[string][]string
	// other: any other source, a Launchpad PPA, or the backports.
	other map[string][]string
}

// readAptLists reads the lists for the wanted packages. What cannot be read
// is ignored: without a proof, the version and the maintainer decide.
func readAptLists(sfs *disk.FS, eco, codename string, wanted map[string]bool) aptLists {
	l := aptLists{own: map[string][]string{}, mirror: map[string][]string{}, next: map[string][]string{}, other: map[string][]string{}}
	es, err := sfs.ReadDir(aptDir)
	if err != nil || codename == "" {
		return l
	}
	fields := map[string]map[string]string{} // of the Release files, by the beginning of the file name
	for _, e := range es {
		base, ok := strings.CutSuffix(e.Name(), "_InRelease")
		if !ok {
			if base, ok = strings.CutSuffix(e.Name(), "_Release"); !ok {
				continue
			}
		}
		fields[base] = releaseFields(sfs, path.Join(aptDir, e.Name()))
	}
	offers := map[string]map[string][]string{} // by source, then by package
	for _, e := range es {
		i := strings.LastIndex(e.Name(), "_Packages")
		if i < 0 {
			continue
		}
		name, ext, source := e.Name()[:i], e.Name()[i+len("_Packages"):], ""
		for base := range fields {
			if len(base) > len(source) && (name == base || strings.HasPrefix(name, base+"_")) {
				source = base
			}
		}
		if offers[source] == nil {
			offers[source] = map[string][]string{}
		}
		into := offers[source]
		readPackages(sfs, path.Join(aptDir, e.Name()), ext, func(pkg, version string) {
			if wanted[pkg] && !slices.Contains(into[pkg], version) {
				into[pkg] = append(into[pkg], version)
			}
		})
	}
	for source, pkgs := range offers {
		into := l.kind(eco, codename, fields[source], pkgs)
		for pkg, versions := range pkgs {
			into[pkg] = append(into[pkg], versions...)
		}
	}
	return l
}

// kind sorts a source by what its Release file says.
func (l aptLists) kind(eco, codename string, f map[string]string, pkgs map[string][]string) map[string][]string {
	pocket, same := strings.CutPrefix(f["Codename"], codename)
	switch pocket {
	case "", "-security", "-updates", "-proposed-updates":
	default:
		same = false
	}
	backports := strings.HasSuffix(f["Suite"], "-backports") || strings.HasSuffix(f["Codename"], "-backports")
	switch origin := f["Origin"]; {
	case backports:
		return l.other
	case origin == eco || eco == "Ubuntu" && strings.HasPrefix(origin, "UbuntuESM"):
		if same {
			return l.own
		}
		if f["Label"] == "Fasttrack" {
			return l.other // packages for a stable release, outside of it
		}
		return l.next
	case same && len(pkgs["base-files"]) > 0:
		return l.mirror // only a whole distribution has this package
	}
	return l.other
}

// releaseFields reads the first lines of a Release file.
func releaseFields(sfs *disk.FS, name string) map[string]string {
	out := map[string]string{}
	f, _, err := sfs.OpenFile(name)
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(io.LimitReader(f, 1<<16))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ": ")
		if ok && out[k] == "" {
			out[k] = strings.TrimSpace(v)
		}
		if strings.HasPrefix(sc.Text(), "MD5Sum:") || strings.HasPrefix(sc.Text(), "SHA256:") {
			break // the list of the files
		}
	}
	return out
}

// readPackages gives the name and the version of each package of a list. apt
// keeps it as is, or compressed (the container images do).
func readPackages(sfs *disk.FS, name, ext string, add func(pkg, version string)) {
	f, _, err := sfs.OpenFile(name)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	switch ext {
	case "":
	case ".lz4":
		r = lz4.NewReader(f)
	case ".gz":
		if r, err = gzip.NewReader(f); err != nil {
			return
		}
	default:
		return
	}
	sc := bufio.NewScanner(io.LimitReader(r, maxList))
	sc.Buffer(make([]byte, 0, 1<<16), 1<<22)
	pkg := ""
	for sc.Scan() {
		if v, ok := bytes.CutPrefix(sc.Bytes(), []byte("Package: ")); ok {
			pkg = string(bytes.TrimSpace(v))
		} else if v, ok := bytes.CutPrefix(sc.Bytes(), []byte("Version: ")); ok && pkg != "" {
			add(pkg, string(bytes.TrimSpace(v)))
			pkg = ""
		}
	}
}

var (
	// reStable is the mark of an update of a stable release, at the end of a
	// version: +deb12u2, ~deb12u1, with the number of a rebuild.
	reStable = regexp.MustCompile(`[+~]deb(\d+)u\d+(?:\+b\d+)?$`)
	// reLTS is the same for Ubuntu: ubuntu0.24.04.1.
	reLTS = regexp.MustCompile(`ubuntu0?\.(\d\d\.\d\d)\.\d+$`)
	// rePlain is a version without any mark: 1.47.0-2, 1.47.0-2+b2.
	rePlain = regexp.MustCompile(`-[0-9.]+(\+b\d+)?$`)
)

// marked tells for which release a version was made: this one, a later one of
// the distribution, or neither.
func marked(eco, release, version string) (here, later bool) {
	if eco == "Ubuntu" {
		m := reLTS.FindStringSubmatch(version)
		return m != nil && m[1] == release, m != nil && m[1] > release
	}
	m := reStable.FindStringSubmatch(version)
	if m == nil {
		return false, false
	}
	n, _ := strconv.Atoi(m[1])
	r, err := strconv.Atoi(release)
	// a package of Debian 13 is marked deb131u3, by mistake
	return m[1] == release, err == nil && n > r && n < r+10
}

// upstream returns the version without its epoch and its revision.
func upstream(version string) string {
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	if i := strings.LastIndexByte(version, '-'); i >= 0 {
		version = version[:i]
	}
	return version
}

// marks are the letters found in the revisions of the official packages: b
// for a rebuild, nmu, deb12u1... Measured on every package of Debian 12 and 13,
// and, for Ubuntu, on the ones that it keeps under the name of a maintainer of Debian. The
// other repositories add theirs: debsuryorg, tpo, rpt, dmo, pgdg, nd...
var marks = map[string]map[string]bool{
	"Debian": set("b", "deb", "u", "cross", "nmu", "bzr", "brz", "dfsg", "ds", "num", "really", "libsecret", "transitional", "a", "c", "e", "f"),
	"Ubuntu": set("ubuntu", "build"),
	// the packages that Ubuntu maintains: the PPAs add ~gpu, .sav0, ~lo1, ~mt1, ~ppa2...
	ownUbuntu: set("ubuntu", "build", "cross", "nmu", "u", "deb", "exp", "r", "fakesync", "maysync", "willsync", "syncable", "fakesyncbuild", "dfsgbuild",
		"brz", "bzr", "git", "svn", "dfsg", "ds", "really", "num", "libsecret", "transitional", "snap", "cuda", "rocm", "dmo", "debian", "pre", "beta", "full", "keepassxc",
		"a", "b", "d", "e", "f", "g", "ca", "cb", "ed", "ss", "ti", "dab", "dabuild", "aubuntu",
		"esm", "cvm", "gcc", "experimental", "signed", "test", "gbp", "bbuild"),
}

const ownUbuntu = "Ubuntu, its own"

func set(words ...string) map[string]bool {
	out := map[string]bool{}
	for _, w := range words {
		out[w] = true
	}
	return out
}

var reLetters = regexp.MustCompile(`[A-Za-z]+`)

// official tells whether the revision of a version has nothing but the marks of
// the distribution. For a package without a revision, it is all that follows
// the number.
func official(eco, version string) bool {
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	revision := strings.TrimLeft(version, "0123456789.")
	if i := strings.LastIndexByte(version, '-'); i >= 0 {
		revision = version[i+1:]
	}
	return !slices.ContainsFunc(reLetters.FindAllString(revision, -1), func(w string) bool { return !marks[eco][w] })
}

// origin decides for one package of dpkg. unsure: its maintainer has no address
// of Debian. An address of Debian proves little: many other
// repositories keep the one of Debian. foreign is what the version and the
// maintainer say. personal tells that the package is the one of the
// distribution, although its maintainer does not say so.
func (l aptLists) origin(eco, release, name, version, maintainer string, foreign, unsure bool) (isForeign, isUnsure, personal bool) {
	here, later := marked(eco, release, version)
	offered := append(slices.Clone(l.own[name]), l.mirror[name]...)
	lists := len(l.own)+len(l.mirror) > 0 // the ones of the distribution are there
	switch {
	case slices.Contains(l.own[name], version), !foreign && official(eco, version) && slices.Contains(l.mirror[name], version):
		return false, false, unsure
	case slices.Contains(l.other[name], version), lists && len(offered) == 0 && len(l.other[name]) > 0:
		return true, unsure, false // another source offers it, and the distribution does not
	case !foreign && outdated(eco, version, offered):
		return false, false, unsure
	case later, lists && slices.Contains(l.next[name], version) && above(eco, version, offered, false), len(offered) > 0 && above(eco, version, offered, true):
		return true, unsure, false
	case foreign:
		return true, unsure, false
	case unsure:
		return false, !here || !official(eco, version), here && official(eco, version)
	case strings.Contains(strings.ToLower(maintainer), "debian") && !official(eco, version),
		eco == "Ubuntu" && !official(ownUbuntu, version):
		return true, false, false
	}
	return false, false, false
}

// above tells whether the version is above all the ones that the distribution
// offers for this release (with another upstream version, when asked): a
// package of the next release. One left by the previous release, after an
// upgrade, is below: the data of this release tells what it misses.
func above(eco, version string, offered []string, upstreams bool) bool {
	v, err := semantic.Parse(version, eco)
	return err == nil && !slices.ContainsFunc(offered, func(o string) bool {
		n, err := v.CompareStr(o)
		return err != nil || n <= 0 || upstreams && upstream(version) == upstream(o)
	})
}

// outdated tells whether the version is an older one of the package offered by
// the distribution: a stable release keeps the upstream version.
func outdated(eco, version string, offered []string) bool {
	v, err := semantic.Parse(version, eco)
	if err != nil || !rePlain.MatchString(version) {
		return false
	}
	return slices.ContainsFunc(offered, func(o string) bool {
		n, err := v.CompareStr(o)
		return err == nil && n < 0 && upstream(version) == upstream(o)
	})
}
