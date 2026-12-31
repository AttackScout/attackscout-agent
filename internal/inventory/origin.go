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
	// strange: another release of the distribution, its backports, or a
	// Launchpad PPA. The security data of this release says nothing of them.
	strange map[string][]string
	// other: any other source.
	other map[string][]string
}

// readAptLists reads the lists for the wanted packages. What cannot be read
// is ignored: without a proof, a package stays of unknown origin.
func readAptLists(sfs *disk.FS, eco, codename string, wanted map[string]bool) aptLists {
	l := aptLists{own: map[string][]string{}, strange: map[string][]string{}, other: map[string][]string{}}
	if codename == "" {
		return l
	}
	es, err := sfs.ReadDir(aptDir)
	if err != nil {
		return l
	}
	kinds := map[string]map[string][]string{} // by the beginning of the file name
	for _, e := range es {
		base, ok := strings.CutSuffix(e.Name(), "_InRelease")
		if !ok {
			if base, ok = strings.CutSuffix(e.Name(), "_Release"); !ok {
				continue
			}
		}
		kinds[base] = l.kind(eco, codename, releaseFields(sfs, path.Join(aptDir, e.Name())))
	}
	for _, e := range es {
		name, ext := e.Name(), ""
		if i := strings.LastIndex(name, "_Packages"); i >= 0 {
			name, ext = name[:i], name[i+len("_Packages"):]
		} else {
			continue
		}
		into, longest := l.other, 0
		for base, kind := range kinds {
			if len(base) > longest && (name == base || strings.HasPrefix(name, base+"_")) {
				into, longest = kind, len(base)
			}
		}
		readPackages(sfs, path.Join(aptDir, e.Name()), ext, func(pkg, version string) {
			if wanted[pkg] && !slices.Contains(into[pkg], version) {
				into[pkg] = append(into[pkg], version)
			}
		})
	}
	return l
}

// kind sorts a source by what its Release file says.
func (l aptLists) kind(eco, codename string, f map[string]string) map[string][]string {
	origin := f["Origin"]
	switch {
	case strings.HasPrefix(origin, "LP-PPA-"):
		return l.strange
	case origin != eco && (eco != "Ubuntu" || !strings.HasPrefix(origin, "UbuntuESM")):
		return l.other
	}
	pocket, ok := strings.CutPrefix(f["Codename"], codename)
	if ok && !strings.HasSuffix(f["Suite"], "-backports") {
		switch pocket {
		case "", "-security", "-updates", "-proposed-updates":
			return l.own
		}
	}
	return l.strange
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

// origin corrects, for one package of dpkg, what its version and its
// maintainer let think. An exact line of the lists is a proof. personal tells
// that the package is the one of the distribution, although nothing in its
// description says so.
func (l aptLists) origin(eco, release, name, version string, foreign, unsure bool) (isForeign, isUnsure, personal bool) {
	here, later := marked(eco, release, version)
	elsewhere := slices.Contains(l.other[name], version)
	switch {
	case slices.Contains(l.own[name], version), !elsewhere && l.outdated(eco, name, version):
		return false, false, unsure
	case slices.Contains(l.strange[name], version) && l.above(eco, name, version, false), later, !elsewhere && !here && len(l.own[name]) > 0 && l.above(eco, name, version, true):
		return true, unsure, false
	case foreign || !unsure:
		return foreign, unsure, false
	case here && !elsewhere:
		return false, false, true
	}
	return false, true, false
}

// above tells whether the version is above all the ones that the distribution
// offers for this release (with another upstream version, when asked): a
// package of the next release. One left by the previous release, after an
// upgrade, is below: the data of this release tells what it misses.
func (l aptLists) above(eco, name, version string, upstreams bool) bool {
	v, err := semantic.Parse(version, eco)
	return err == nil && len(l.own) > 0 && !slices.ContainsFunc(l.own[name], func(offered string) bool {
		n, err := v.CompareStr(offered)
		return err != nil || n <= 0 || upstreams && upstream(version) == upstream(offered)
	})
}

// outdated tells whether the version is an older one of the package offered by
// the distribution: a stable release keeps the upstream version.
func (l aptLists) outdated(eco, name, version string) bool {
	v, err := semantic.Parse(version, eco)
	if err != nil || !rePlain.MatchString(version) {
		return false
	}
	return slices.ContainsFunc(l.own[name], func(offered string) bool {
		n, err := v.CompareStr(offered)
		return err == nil && n < 0 && upstream(version) == upstream(offered)
	})
}
