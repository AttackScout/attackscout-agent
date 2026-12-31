package vulns

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attackscout/attackscout-agent/internal/inventory"
)

// osvDir holds real OSV records, shortened.
const osvDir = "../../testdata/osv"

// distroDB writes the archive of an ecosystem from the records of testdata
// and extra ones (file name → JSON).
func distroDB(t *testing.T, eco string, extra map[string]string) string {
	t.Helper()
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
	files, _ := filepath.Glob(filepath.Join(osvDir, strings.ReplaceAll(eco, " ", "-"), "*.json"))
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
	dir := t.TempDir()
	p := ArchivePath(dir, eco)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// sys is an installed package: name of the binary, name and version followed
// by the distribution.
func sys(eco, release, name, pkg, version string) inventory.Component {
	return inventory.Component{Kind: inventory.KindSystemPackage, Name: name, Version: version, Ecosystem: eco, Release: release,
		Package: pkg, TrackedVersion: version, Distro: eco + " " + release, Exact: true}
}

func cves(vs []Vuln) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.CVE())
	}
	return out
}

func codes(r Result) []string {
	var out []string
	for _, g := range r.Gaps {
		out = append(out, g.Code)
	}
	return out
}

// recordNow is a date just after the last change of the records of testdata.
var recordNow = time.Now()

func TestReleaseOf(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"Ubuntu", "24.04:LTS"}:                             "24.04",
		{"Ubuntu", "25.10"}:                                 "25.10",
		{"Ubuntu", "Pro:24.04:LTS"}:                         "pro-24.04",
		{"Ubuntu", "Pro:FIPS-updates:24.04:LTS"}:            "",
		{"Ubuntu", "Pro:22.04:LTS:Realtime:Kernel"}:         "",
		{"Ubuntu", ""}:                                      "",
		{"Debian", "12"}:                                    "12",
		{"Alpine", "v3.20"}:                                 "v3.20",
		{"Rocky Linux", "9"}:                                "9",
		{"Red Hat", "enterprise_linux:9::baseos"}:           "9",
		{"Red Hat", "enterprise_linux:10.2"}:                "10",
		{"Red Hat", "enterprise_linux:8::fastdatapath"}:     "",
		{"Red Hat", "rhel_eus:9.4::baseos"}:                 "",
		{"Red Hat", "enterprise_linux_ai:3.0::el9"}:         "",
		{"Red Hat", "openshift:4.15::el9"}:                  "",
		{"Red Hat", "enterprise_linux:7::server"}:           "7",
		{"Red Hat", "enterprise_linux:9::resilientstorage"}: "9",
	} {
		if got := releaseOf(in[0], in[1]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

func TestDebianAndAlpine(t *testing.T) {
	deb := distroDB(t, "Debian", nil)
	r := Offline{Dir: deb, Now: recordNow}.Match(context.Background(), []inventory.Component{
		sys("Debian", "12", "openssh-server", "openssh", "1:9.2p1-2"),
		sys("Debian", "12", "openssh-client", "openssh", "1:9.2p1-2+deb12u3"),
		sys("Debian", "12", "apt", "apt", "2.6.1"),
		sys("Debian", "13", "openssh-client", "openssh", "1:9.7p1-7"),
	})
	if got := cves(r.Vulns[0]); !slices.Contains(got, "CVE-2024-6387") || len(got) != 1 {
		t.Errorf("one entry for the CVE and its advisory DSA-5724-1: %v", got)
	}
	if v := r.Vulns[0][0]; v.Fixed != "1:9.2p1-2+deb12u3" || v.ID != "DEBIAN-CVE-2024-6387" || v.Severity != "high" || v.Summary == "" {
		t.Errorf("%+v", v)
	}
	if len(r.Vulns[1]) != 0 || len(r.Vulns[3]) != 0 {
		t.Errorf("fixed versions: %v %v", r.Vulns[1], r.Vulns[3])
	}
	if v := r.Vulns[2]; len(v) != 1 || v[0].Fixed != "" || v[0].VendorSeverity != "unimportant" || v[0].Severity != "low" {
		t.Errorf("apt: %+v", v)
	}
	if !r.Checked["Debian"] || len(r.Gaps) != 0 {
		t.Errorf("%v %+v", r.Checked, r.Gaps)
	}

	alp := distroDB(t, "Alpine", nil)
	r = Offline{Dir: alp, Now: recordNow}.Match(context.Background(), []inventory.Component{
		sys("Alpine", "v3.20", "libssl3", "openssl", "3.3.0-r2"),
		sys("Alpine", "v3.20", "libcrypto3", "openssl", "3.3.0-r3"),
		sys("Alpine", "v3.18", "openssh-server", "openssh", "8.5_p1-r0"), // before the flaw
		sys("Alpine", "edge", "openssl", "openssl", "3.3.0-r2"),
	})
	if v := r.Vulns[0]; len(v) != 1 || v[0].Fixed != "3.3.0-r3" {
		t.Errorf("libssl3: %+v", v)
	}
	if len(r.Vulns[1])+len(r.Vulns[2])+len(r.Vulns[3]) != 0 {
		t.Errorf("%v", r.Vulns)
	}
	if r.StateOf(3, "Alpine") != StateNotChecked || !slices.Contains(codes(r), GapRelease) {
		t.Errorf("edge has no data: %+v", r.Gaps)
	}
	if r.StateOf(1, "Alpine") != StatePartial || !slices.Contains(codes(r), GapFixedOnly) {
		t.Errorf("Alpine lists fixed CVEs only: %+v", r.Gaps)
	}
}

func TestRPM(t *testing.T) {
	db := distroDB(t, "Red Hat", nil)
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{
		sys("Red Hat", "9", "openssh-server", "openssh-server", "0:8.7p1-34.el9_3.3"),
		sys("Red Hat", "9", "openssh-clients", "openssh-clients", "0:8.7p1-38.el9_4.1"),
		sys("Red Hat", "8", "openssh-server", "openssh-server", "0:8.0p1-19.el8_9.2"),
	})
	if v := r.Vulns[0]; len(v) != 1 || v[0].CVE() != "CVE-2024-6387" || v[0].ID != "RHSA-2024:4312" || v[0].Fixed != "0:8.7p1-38.el9_4.1" {
		t.Errorf("openssh-server: %+v", v)
	}
	if len(r.Vulns[1]) != 0 {
		t.Errorf("up to date: %+v", r.Vulns[1])
	}
	if r.StateOf(2, "Red Hat") != StateNotChecked {
		t.Error("no data for this release")
	}

	// module streams of Rocky Linux 8: nodejs:20 is not compared with nodejs:18
	db = distroDB(t, "Rocky Linux", nil)
	r = Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{
		sys("Rocky Linux", "8", "nodejs", "nodejs", "1:20.11.1-1.module+el8.9.0+1775+d2e5b4e4"),
		sys("Rocky Linux", "8", "nodejs", "nodejs", "1:18.19.1-1.module+el8.9.0+1767+ab4e2bca"),
		sys("Rocky Linux", "8", "nodejs", "nodejs", "1:20.11.1-1.el8"), // not modular
	})
	if len(r.Vulns[0]) == 0 || r.StateOf(0, "Rocky Linux") != StatePartial {
		t.Errorf("same branch: %v %s", r.Vulns[0], r.StateOf(0, "Rocky Linux"))
	}
	for _, v := range r.Vulns[0] {
		if v.Fixed != "1:20.16.0-1.module+el8.10.0+1856+4cdb8df5" {
			t.Errorf("%+v", v)
		}
	}
	if len(r.Vulns[1]) != 0 || len(r.Vulns[2]) != 0 {
		t.Errorf("another stream: %v %v", r.Vulns[1], r.Vulns[2])
	}
	if !slices.Contains(codes(r), GapModules) {
		t.Errorf("the report must say that streams are not known: %+v", r.Gaps)
	}
}

// USN-7604-1 names CVE-2025-32462 and CVE-2025-32463. When the record of the
// first one exists and does not list this release, Ubuntu is not affected by it.
func TestAdvisoryDoesNotOverrideTheRecord(t *testing.T) {
	comps := []inventory.Component{sys("Ubuntu", "24.04", "sudo", "sudo", "1.9.15p5-3ubuntu5")}
	r := Offline{Dir: distroDB(t, "Ubuntu", nil), Now: recordNow}.Match(context.Background(), comps)
	if got := cves(r.Vulns[0]); !slices.Equal(got, []string{"CVE-2025-32462", "CVE-2025-32463"}) {
		t.Errorf("without a record, the advisory counts: %v", got)
	}
	for name, rec := range map[string]string{
		"other release": `{"id":"UBUNTU-CVE-2025-32462","affected":[{"package":{"name":"sudo","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
		"withdrawn":     `{"id":"UBUNTU-CVE-2025-32462","withdrawn":"2025-07-01T00:00:00Z","affected":[{"package":{"name":"sudo","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
	} {
		db := distroDB(t, "Ubuntu", map[string]string{"UBUNTU-CVE-2025-32462.json": rec})
		r = Offline{Dir: db, Now: recordNow}.Match(context.Background(), comps)
		if got := cves(r.Vulns[0]); !slices.Equal(got, []string{"CVE-2025-32463"}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	// the record judges another package only (an update of kmod for a flaw of the
	// kernel): the advisory counts
	r = Offline{Dir: distroDB(t, "Ubuntu", map[string]string{
		"UBUNTU-CVE-2025-32462.json": `{"id":"UBUNTU-CVE-2025-32462","affected":[{"package":{"name":"linux-aws","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
	}), Now: recordNow}.Match(context.Background(), comps)
	if got := cves(r.Vulns[0]); len(got) != 2 {
		t.Errorf("another package: %v", got)
	}
	for in, want := range map[string]string{"php8.3": "php", "postgresql-16": "postgresql", "linux-hwe-6.11": "linux", "linux": "linux", "sudo": "sudo"} {
		if got := family(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	// a release followed by advisories only (Debian LTS): they count
	db := distroDB(t, "Debian", map[string]string{
		"DLA-1-1.json": `{"id":"DLA-1-1","published":"2026-12-01T00:00:00Z","upstream":["CVE-2024-6387"],"affected":[{"package":{"name":"openssh","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.4p1-5+deb11u9"}]}]}]}`,
	})
	r = Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{sys("Debian", "11", "ssh", "openssh", "1:8.4p1-5")})
	if got := cves(r.Vulns[0]); !slices.Equal(got, []string{"CVE-2024-6387"}) {
		t.Errorf("Debian LTS: %v", got)
	}
}

func TestUbuntuPro(t *testing.T) {
	db := distroDB(t, "Ubuntu", nil)
	c := sys("Ubuntu", "24.04", "libmagickcore-6.q16-7t64", "imagemagick", "8:6.9.12.98+dfsg1-5.2build2")
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{c})
	if v := r.Vulns[0]; len(v) != 1 || v[0].Fixed != "" || v[0].FixedPro != "8:6.9.12.98+dfsg1-5.2ubuntu0.1~esm5" {
		t.Errorf("without a subscription: %+v", v)
	}
	c.Pro = true
	r = Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{c})
	if v := r.Vulns[0]; len(v) != 1 || v[0].Fixed != "8:6.9.12.98+dfsg1-5.2ubuntu0.1~esm5" || v[0].FixedPro != "" {
		t.Errorf("with a subscription: %+v", v)
	}
}

func TestThirdPartyAndOldKernels(t *testing.T) {
	db := distroDB(t, "Debian", map[string]string{
		"DEBIAN-CVE-2025-1.json": `{"id":"DEBIAN-CVE-2025-1","published":"2026-12-01T00:00:00Z","upstream":["CVE-2025-10001"],"affected":[{"package":{"name":"linux","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.99-1"}]}]}]}`,
	})
	unsure := sys("Debian", "12", "acme-agent", "acme-agent", "1.0")
	unsure.Unsure = true
	personal := sys("Debian", "12", "openssh-server", "openssh", "1:9.2p1-2")
	personal.Unsure = true
	foreign := sys("Debian", "12", "php8.3", "php8.3", "8.3.9-1+0~20240706.14+debian12~1.gbpa1")
	foreign.Foreign = true
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{unsure, personal, foreign,
		sys("Debian", "12", "linux-image-6.1.0-9-amd64", "linux", "6.1.27-1"),
		sys("Debian", "12", "linux-image-6.1.0-21-amd64", "linux", "6.1.90-1"),
		sys("Debian", "12", "broken", "openssh", "not a version"),
	})
	if r.StateOf(0, "Debian") != StatePartial || r.StateOf(2, "Debian") != StateNotChecked || r.StateOf(1, "Debian") != StateChecked {
		t.Errorf("packages from elsewhere: %+v", r.Gaps)
	}
	if len(r.Vulns[1]) == 0 {
		t.Error("a package that Debian follows is checked, whoever maintains it")
	}
	if !r.OldKernels[3] || r.OldKernels[4] {
		t.Errorf("old kernels: %v", r.OldKernels)
	}
	for _, g := range r.Gaps {
		if g.Code == GapForeign && !slices.Equal(g.Names, []string{"php8.3"}) || g.Code == GapOrigin && !slices.Equal(g.Names, []string{"acme-agent"}) {
			t.Errorf("%+v", g)
		}
	}
}

func TestIndexKeepsWhatItCannotRead(t *testing.T) {
	db := distroDB(t, "Debian", map[string]string{
		"bad.json":       `{"id":"DEBIAN-CVE-2025-2","affected":[{`,
		"no-id.json":     `{"affected":[]}`,
		"README.txt":     `ignored`,
		"withdrawn.json": `{"id":"DEBIAN-CVE-2025-3","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"apt","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
		// no range: the list of versions counts, and must not be dropped
		"versions.json": `{"id":"DEBIAN-CVE-2025-10004","upstream":["CVE-2025-10004"],"severity":[{"type":"NEW_TYPE","score":"x","source":"y"}],"affected":[{"package":{"name":"apt","ecosystem":"Debian:12"},"versions":["2.6.1"],"ecosystem_specific":{"urgency":3}}]}`,
		// intervals: fixed, came back, last affected
		"events.json": `{"id":"DEBIAN-CVE-2025-5","affected":[{"package":{"name":"dpkg","ecosystem":"Debian:12"},"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]},{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.2"},{"introduced":"1.5"},{"last_affected":"1.7"},{"introduced":"2.0"},{"introduced":"3.0"}]}]}]}`,
	})
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{
		sys("Debian", "12", "apt", "apt", "2.6.1"), sys("Debian", "12", "apt", "apt", "2.6.2"),
		sys("Debian", "12", "dpkg", "dpkg", "0.9"), sys("Debian", "12", "dpkg", "dpkg", "1.1"), sys("Debian", "12", "dpkg", "dpkg", "1.3"),
		sys("Debian", "12", "dpkg", "dpkg", "1.7"), sys("Debian", "12", "dpkg", "dpkg", "1.8"), sys("Debian", "12", "dpkg", "dpkg", "2.5"),
	})
	if got, other := cves(r.Vulns[0]), cves(r.Vulns[1]); !slices.Equal(got, []string{"CVE-2011-3374", "CVE-2025-10004"}) || !slices.Equal(other, []string{"CVE-2011-3374"}) {
		t.Errorf("record with versions only: %v %v", got, other)
	}
	for i, want := range map[int]int{2: 0, 3: 1, 4: 0, 5: 1, 6: 0, 7: 1} {
		if len(r.Vulns[i]) != want {
			t.Errorf("dpkg case %d: %v", i, r.Vulns[i])
		}
	}
	if len(r.Gaps) != 1 || r.Gaps[0].Code != GapRecords || r.Gaps[0].Unreadable != 2 || r.StateOf(1, "Debian") != StatePartial {
		t.Errorf("%+v", r.Gaps)
	}
	// the index is reused, then made again for another archive
	x, ok := loadIndex(db, "Debian")
	if !ok || x.meta.Unreadable != 2 {
		t.Fatalf("%+v", x.meta)
	}
	if err := os.WriteFile(ArchivePath(db, "Debian"), []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadIndex(db, "Debian"); ok {
		t.Error("the index of another archive was used")
	}
}

func TestStaleDatabases(t *testing.T) {
	db := distroDB(t, "Debian", map[string]string{
		"DSA-1-1.json": `{"id":"DSA-1-1","published":"2022-06-30T00:00:00Z","upstream":["CVE-2024-10001"],"affected":[{"package":{"name":"apt","ecosystem":"Debian:10"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`,
	})
	comps := []inventory.Component{sys("Debian", "12", "apt", "apt", "3.0"), sys("Debian", "10", "apt", "apt", "3.0")}
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), comps)
	if r.StateOf(1, "Debian") != StatePartial || !slices.Contains(codes(r), GapEnded) || r.StateOf(0, "Debian") != StateChecked {
		t.Errorf("Debian 10 is no longer followed, Debian 12 is: %+v", r.Gaps)
	}
	r = Offline{Dir: db, Now: recordNow.AddDate(0, 0, staleDays+2)}.Match(context.Background(), comps[:1])
	if !slices.Contains(codes(r), GapOutdated) || r.StateOf(0, "Debian") != StatePartial {
		t.Errorf("old download: %+v", r.Gaps)
	}
	// a copy of an old database has a recent file date: the records tell
	now := recordNow.AddDate(1, 0, 0)
	if err := os.Chtimes(ArchivePath(db, "Debian"), now, now); err != nil {
		t.Fatal(err)
	}
	r = Offline{Dir: db, Now: now}.Match(context.Background(), comps[:1])
	if !slices.Contains(codes(r), GapOutdated) {
		t.Errorf("old records: %+v", r.Gaps)
	}
}

func TestReadOnlyDatabase(t *testing.T) {
	db := distroDB(t, "Alpine", nil)
	tempDir = func(string, string) (string, error) { return "", os.ErrPermission }
	x, clean, err := openIndex(db, "Alpine")
	tempDir = os.MkdirTemp
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := x.rows("v3.20", map[string]bool{"openssl": true}); err != nil || len(rows["openssl"]) != 1 {
		t.Errorf("%v %v", rows, err)
	}
	clean()
	if _, err := os.Stat(x.dir); !os.IsNotExist(err) {
		t.Errorf("the temporary index stays: %v", err)
	}
	// damaged index
	if x, _, err = openIndex(db, "Alpine"); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(indexDir(db, "Alpine")); len(entries) != 2 {
		t.Errorf("one directory and meta.json: %v", entries)
	}
	if err := os.WriteFile(filepath.Join(x.dir, partFile("v3.20")), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{sys("Alpine", "v3.20", "openssl", "openssl", "3.3.0-r2")})
	if r.Checked["Alpine"] || !slices.Contains(codes(r), GapDatabase) {
		t.Errorf("a damaged index must not count as checked: %+v", r.Gaps)
	}
}

func TestEmptyArrays(t *testing.T) {
	in := `{"details":"a \"versions\":[1] b","versions":["1","2"],"x":[{"binaries":[{"n":"a"}],"versions":[]}]}`
	want := `{"details":"a \"versions\":[1] b","versions":[],"x":[{"binaries":[],"versions":[]}]}`
	if got := string(emptyArrays([]byte(in), "versions", "binaries")); got != want {
		t.Error(got)
	}
	if got := string(emptyArrays([]byte(`{"versions":["1"`), "versions")); got != `{"versions":["1"` {
		t.Error(got)
	}
	// nested arrays: the shortened document is not valid, the original is read
	r, err := parseRecord([]byte(`{"id":"X","affected":[{"package":{"name":"p"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"binaries":[["a"],["b"]]}]}`), "binaries")
	if err != nil || len(r.Affected) != 1 {
		t.Errorf("%+v %v", r, err)
	}
}

// The main archive follows the CVE and has fixed it: the entry of Ubuntu Pro
// does not bring it back. Without a fix there, Pro gives one.
func TestMainAndProEntries(t *testing.T) {
	rec := func(id, main string) string {
		return `{"id":"UBUNTU-` + id + `","published":"2026-12-01T00:00:00Z","affected":[
{"package":{"name":"tar","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}` + main + `]}]},
{"package":{"name":"tar","ecosystem":"Ubuntu:Pro:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.35-9"}]}]}]}`
	}
	db := distroDB(t, "Ubuntu", map[string]string{"a.json": rec("CVE-2025-10001", `,{"fixed":"1.35-2"}`), "b.json": rec("CVE-2025-10002", "")})
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{sys("Ubuntu", "24.04", "tar", "tar", "1.35-3")})
	if v := r.Vulns[0]; len(v) != 1 || v[0].CVE() != "CVE-2025-10002" || v[0].FixedPro != "1.35-9" {
		t.Errorf("%+v", v)
	}
}

// Rocky Linux named the source packages before 2026, and cuts the epochs.
func TestRockySourceNames(t *testing.T) {
	db := distroDB(t, "Rocky Linux", map[string]string{
		"RLSA-2025_0925.json": `{"id":"RLSA-2025:0925","published":"2026-12-01T00:00:00Z","summary":"Moderate: bzip2 security update","upstream":["CVE-2019-12900"],"affected":[{"package":{"name":"bzip2","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:1.0.8-10.el9_5"}]}]}]}`,
		"RLSA-2025_1681.json": `{"id":"RLSA-2025:1681","published":"2026-12-01T00:00:00Z","upstream":["CVE-2024-11187"],"affected":[{"package":{"name":"bind","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:9.16.23-24.el9_5.3"}]}]}]}`,
		"RLSA-2026_1.json":    `{"id":"RLSA-2026:1","published":"2026-12-01T00:00:00Z","upstream":["CVE-2026-10001"],"affected":[{"package":{"name":"vim","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:9-1"}]}]},{"package":{"name":"vim-debuginfo","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:9-1"}]}]}]}`,
	})
	lib := sys("Rocky Linux", "9", "bzip2-libs", "bzip2-libs", "0:1.0.8-8.el9")
	lib.SourcePackage, lib.SourceVersion = "bzip2", "0:1.0.8-8.el9"
	bind := sys("Rocky Linux", "9", "bind-libs", "bind-libs", "32:9.16.23-14.el9")
	bind.SourcePackage, bind.SourceVersion = "bind", "32:9.16.23-14.el9"
	data := sys("Rocky Linux", "9", "vim-data", "vim-data", "2:8-1")
	data.SourcePackage, data.SourceVersion = "vim", "2:8-1"
	r := Offline{Dir: db, Now: recordNow}.Match(context.Background(), []inventory.Component{lib, bind, data})
	if v := r.Vulns[0]; len(v) != 1 || v[0].CVE() != "CVE-2019-12900" {
		t.Errorf("bzip2-libs is built from bzip2: %+v", v)
	}
	if v := r.Vulns[1]; len(v) != 1 || v[0].Fixed != "32:9.16.23-24.el9_5.3" {
		t.Errorf("epoch 32 written 2: %+v", v)
	}
	if v := r.Vulns[2]; len(v) != 0 {
		t.Errorf("a record that names the binary packages does not name vim-data: %+v", v)
	}
	if !slices.Contains(codes(r), GapIncomplete) || r.StateOf(0, "Rocky Linux") != StatePartial {
		t.Errorf("%+v", r.Gaps)
	}
	if got := apiEcosystems("Red Hat", "9"); got[0] != "Red Hat" {
		t.Error(got)
	}
	if got := apiEcosystems("Rocky Linux", "9"); got[0] != "Rocky Linux:9" {
		t.Error(got)
	}
}

func TestLatestFixAndSeverity(t *testing.T) {
	if got := LatestFix("Ubuntu", []string{"", "3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.10", "3.0.13-0ubuntu3.9", ""}); got != "3.0.13-0ubuntu3.10" {
		t.Error(got)
	}
	for in, want := range map[string]string{"critical": "critical", "important": "high", "negligible": "low", "moderate": "medium", "": "medium"} {
		if got := distroSeverity(Vuln{VendorSeverity: in}); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	r := osvRecord{ID: "RLSA-1", Summary: "Important: x security update", Upstream: []string{"CVE-2025-10001", "CVE-2025-10001", "RHSA-1"}}
	if m := r.distroMeta(); m.Priority != "important" || len(m.CVEs) != 1 {
		t.Errorf("%+v", m)
	}
	if got := shorten("one two  three four", 10); got != "one two..." {
		t.Error(got)
	}
	if got := shorten(strings.Repeat("a", 50), 10); len(got) != 13 {
		t.Error(got)
	}
}

// distroAPI answers like api.osv.dev for one Ubuntu release.
func distroAPI(t *testing.T, fail *string) *httptest.Server {
	t.Helper()
	records := map[string][]byte{}
	files, _ := filepath.Glob(filepath.Join(osvDir, "Ubuntu", "*.json"))
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		records[strings.TrimSuffix(filepath.Base(p), ".json")] = data
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *fail != "" && strings.Contains(r.URL.Path, *fail) {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
			if records[id] == nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(records[id])
			return
		}
		var q struct{ Queries []query }
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
		}
		type vuln struct {
			ID string `json:"id"`
		}
		type result struct {
			Vulns []vuln `json:"vulns,omitempty"`
			Next  string `json:"next_page_token,omitempty"`
		}
		out := struct {
			Results []result `json:"results"`
		}{}
		for _, x := range q.Queries {
			var res result
			if strings.HasSuffix(x.Package.Ecosystem, "24.04") || strings.HasSuffix(x.Package.Ecosystem, "24.04:LTS") {
				if x.Package.Name == "openssl" {
					res.Vulns = []vuln{{"UBUNTU-CVE-1"}}
				}
				for id, data := range records {
					if strings.Contains(string(data), `"name": "`+x.Package.Name+`"`) {
						// one identifier per page
						if x.Page == "" {
							res.Next = "2"
						}
						res.Vulns = append(res.Vulns, vuln{id})
					}
				}
			}
			out.Results = append(out.Results, res)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
}

func TestOnlineUbuntu(t *testing.T) {
	fail := ""
	srv := distroAPI(t, &fail)
	defer srv.Close()
	o := Online{BaseURL: srv.URL, Client: srv.Client()}
	comps := []inventory.Component{
		sys("Ubuntu", "24.04", "sudo", "sudo", "1.9.15p5-3ubuntu5"),
		sys("Ubuntu", "24.04", "coreutils", "coreutils", "9.4-3ubuntu6"),
		sys("Ubuntu", "24.04", "7zip", "7zip", "23.01+dfsg-11"),
		sys("Ubuntu", "99.10", "sudo", "sudo", "1.9.15p5-3ubuntu5"),
		{Kind: inventory.KindSystemPackage, Name: "x", Version: "1", Distro: "Linux Mint 22"},
	}
	r := o.Match(context.Background(), comps)
	if v := r.Vulns[0]; len(v) != 2 || v[1].CVE() != "CVE-2025-32463" || v[1].Fixed != "1.9.15p5-3ubuntu5.24.04.1" {
		t.Errorf("sudo: %+v %+v", v, r.Gaps)
	}
	if v := r.Vulns[1]; len(v) != 1 || v[0].Fixed != "" {
		t.Errorf("coreutils: %+v", v)
	}
	if v := r.Vulns[2]; len(v) != 1 {
		t.Errorf("a package of universe is in the Ubuntu Pro data: %+v", v)
	}
	if r.StateOf(3, "Ubuntu") != StateNotChecked || r.StateOf(4, "") != StateNotChecked || r.StateOf(0, "Ubuntu") != StateChecked {
		t.Errorf("%+v", r.Gaps)
	}
	for _, f := range []string{"querybatch", "vulns"} {
		fail = f
		r = o.Match(context.Background(), comps[:1])
		if r.StateOf(0, "Ubuntu") != StateNotChecked || !slices.Contains(codes(r), GapLookup) || len(r.Vulns[0]) != 0 {
			t.Errorf("%s fails: %+v", f, r)
		}
	}
}
