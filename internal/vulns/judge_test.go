package vulns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/inventory"
)

func reasonCodes(j Judgement) []string {
	out := []string{}
	for _, r := range j.Reasons {
		out = append(out, r.Code)
	}
	return out
}

// kernelAdvisory is an advisory for the kernel of an rpm distribution.
func kernelAdvisory(eco string) map[string]string {
	return map[string]string{"kernel.json": `{"id":"XXSA-2026:1","summary":"Important: kernel security update","published":"2026-12-01T00:00:00Z","related":[],"upstream":["CVE-2026-90001"],"affected":[
{"package":{"name":"kernel-core","ecosystem":"` + eco + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:5.14.0-700.el9"}]}]},
{"package":{"name":"bpftool","ecosystem":"` + eco + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:7.4.0-700.el9"}]}]}]}`}
}

func TestJudgeRPM(t *testing.T) {
	ctx := context.Background()
	kernel := func(eco, version string) inventory.Component {
		c := sys(eco, "9", "kernel-core", "kernel-core", "0:"+version)
		c.Version = version
		return c
	}
	for eco, suffix := range map[string]string{"Red Hat": "Red Hat:enterprise_linux:9::baseos", "AlmaLinux": "AlmaLinux:9", "Rocky Linux": "Rocky Linux:9"} {
		db := Offline{Dir: distroDB(t, eco, kernelAdvisory(suffix)), Now: recordNow}
		old, fixed := kernel(eco, "5.14.0-611.el9"), kernel(eco, "5.14.0-700.el9")
		bash := sys(eco, "9", "bash", "bash", "0:5.1.8-9.el9")
		for _, c := range []struct {
			name, cve, running string
			comps              []inventory.Component
			want               []string
		}{
			// the defect: the kernel is affected, the distribution has said nothing
			{"no advisory", "CVE-2026-157840", "5.14.0-611.el9.x86_64", []inventory.Component{old}, []string{ReasonNotPublished}},
			{"no advisory, container", "CVE-2026-157840", "6.6.87", []inventory.Component{bash}, []string{ReasonNotPublished}},
			{"fixed and running", "CVE-2026-90001", "5.14.0-700.el9.x86_64", []inventory.Component{fixed}, nil},
			{"fixed, not restarted", "CVE-2026-90001", "5.14.0-611.el9.x86_64", []inventory.Component{fixed}, []string{ReasonOtherKernel}},
			{"fixed, container", "CVE-2026-90001", "6.6.87", []inventory.Component{bash}, []string{ReasonHostKernel}},
			{"fixed, running kernel not known", "CVE-2026-90001", "", []inventory.Component{fixed}, []string{ReasonUnknownKernel}},
		} {
			j, err := db.Judge(ctx, c.cve, c.comps, c.running)
			if err != nil || !slices.Equal(reasonCodes(j), append([]string{}, c.want...)) || (len(j.Sources) == 1) != (c.want == nil) {
				t.Errorf("%s, %s: %v %+v", eco, c.name, err, j)
			}
		}
		// a version below the fix is never a proof, whatever Match says
		if j, _ := db.Judge(ctx, "CVE-2026-90001", []inventory.Component{old}, "5.14.0-611.el9.x86_64"); !slices.Contains(reasonCodes(j), ReasonNotComparable) {
			t.Errorf("%s: %+v", eco, j)
		}
	}

	// the advisory is for nodejs:20, another stream is installed
	db := Offline{Dir: distroDB(t, "Rocky Linux", nil), Now: recordNow}
	for version, want := range map[string]string{
		"1:18.19.1-1.module+el8.9.0+1767+ab4e2bca":  ReasonNotComparable,
		"1:20.16.0-1.module+el8.10.0+1856+4cdb8df5": "",
	} {
		j, err := db.Judge(ctx, "CVE-2024-22018", []inventory.Component{sys("Rocky Linux", "8", "nodejs", "nodejs", version)}, "")
		if err != nil || strings.Join(reasonCodes(j), ",") != want {
			t.Errorf("%s: %v %+v", version, err, j)
		}
	}
	// the identifier of an advisory
	if j, err := db.Judge(ctx, "RLSA-2024:5814", []inventory.Component{sys("Rocky Linux", "8", "bash", "bash", "0:1")}, ""); err != nil || len(j.Sources) != 1 {
		t.Errorf("%v %+v", err, j)
	}
}

// A record that the source has withdrawn, or that no longer names anything.
func TestJudgeWithdrawn(t *testing.T) {
	db := Offline{Dir: distroDB(t, "Debian", map[string]string{
		"w.json": `{"id":"DEBIAN-CVE-2026-1001","withdrawn":"2026-12-01T00:00:00Z","affected":[{"package":{"name":"apt","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
		"k.json": `{"id":"DEBIAN-CVE-2026-1002","details":"In the Linux kernel, the following vulnerability has been resolved: x"}`,
		"o.json": `{"id":"DEBIAN-CVE-2026-1003","details":"A flaw in foo"}`,
	}), Now: recordNow}
	comps := []inventory.Component{sys("Debian", "12", "apt", "apt", "2.6.1")}
	for cve, want := range map[string]string{"CVE-2026-1001": ReasonNoRecord, "CVE-2026-1002": ReasonHostKernel, "CVE-2026-1003": ""} {
		j, err := db.Judge(context.Background(), cve, comps, "")
		if err != nil || strings.Join(reasonCodes(j), ",") != want {
			t.Errorf("%s: %v %+v", cve, err, j)
		}
	}
}

func TestJudgeOnline(t *testing.T) {
	records := map[string]string{
		"DEBIAN-CVE-2026-1":   `{"id":"DEBIAN-CVE-2026-1","affected":[{"package":{"name":"glibc","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u15"}]}]}]}`,
		"CVE-2021-23337":      `{"id":"CVE-2021-23337","aliases":["GHSA-35jh-r3h4-6jhm"],"affected":[]}`,
		"GHSA-35jh-r3h4-6jhm": `{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if data, ok := records[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]; ok {
			_, _ = w.Write([]byte(data))
			return
		}
		if strings.Contains(r.URL.Path, "CVE-2026-500") {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	o := Online{BaseURL: srv.URL, Client: srv.Client()}
	lodash := inventory.Component{Kind: inventory.KindDependency, Name: "lodash", Package: "lodash", Version: "4.17.21", Ecosystem: "npm", Exact: true}
	libc := sys("Debian", "12", "libc6", "glibc", "2.36-9+deb12u15")
	for _, c := range []struct {
		cve, want string
		comp      inventory.Component
	}{
		{"CVE-2026-1", "", libc},
		{"CVE-2026-2", ReasonNoRecord, libc},
		{"CVE-2026-1", ReasonNotAsked, sys("AlmaLinux", "9", "glibc", "glibc", "0:2.34-1.el9")},
		{"CVE-2026-1", ReasonNotPublished, sys("Alpine", "v3.22", "musl", "musl", "1.2.5-r9")},
		{"CVE-2021-23337", "", lodash},
		{"CVE-2026-2", ReasonNoRecord, lodash},
	} {
		j, err := o.Judge(context.Background(), c.cve, []inventory.Component{c.comp}, "")
		if err != nil || strings.Join(reasonCodes(j), ",") != c.want || (c.want == "") != (len(j.Sources) == 1) {
			t.Errorf("%s, %s: %v %+v", c.cve, c.comp.Name, err, j)
		}
	}
	if _, err := o.Judge(context.Background(), "CVE-2026-500", []inventory.Component{libc}, ""); err == nil {
		t.Error("the error of the API must be told")
	}
}

// The version of a Composer branch says nothing.
func TestJudgeLibraries(t *testing.T) {
	libs := []named{{eco: "Packagist", id: "GHSA-1", packages: []string{"acme/x"}}, {eco: "npm", id: "GHSA-1", packages: []string{"x"}}}
	c := inventory.Component{Kind: inventory.KindDependency, Name: "acme/x", Package: "acme/x", Version: "dev-main", Ecosystem: "Packagist"}
	s, r := judgeLibraries([]inventory.Component{c, c}, libs)
	if len(s) != 1 || s[0].Ecosystem != "npm" || len(r) != 1 || r[0].Code != ReasonNotComparable || len(r[0].Packages) != 1 {
		t.Errorf("%+v %+v", s, r)
	}
	c.Version = "2.1.0"
	if s, r = judgeLibraries([]inventory.Component{c}, libs); len(s) != 2 || len(r) != 0 || len(s[0].Installed)+len(s[1].Installed) != 1 {
		t.Errorf("%+v %+v", s, r)
	}
}

// A package of Debian maintained by a person: the record that names it is
// enough, a record that names another one of a close name is not.
func TestJudgePersonalMaintainer(t *testing.T) {
	record := func(id, pkg, eco string) string {
		return `{"id":"DEBIAN-` + id + `","published":"2026-12-01T00:00:00Z","affected":[{"package":{"name":"` + pkg + `","ecosystem":"` + eco + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.6.1+really5.4.5-1"}]}]}]}`
	}
	db := Offline{Dir: distroDB(t, "Debian", map[string]string{
		"1.json": record("CVE-2024-3094", "xz-utils", "Debian:13"),
		"2.json": record("CVE-2026-2001", "dhcpcd", "Debian:13"),
		"3.json": record("CVE-2026-2002", "linux", "Debian:13"),
	}), Now: recordNow}
	pkg := func(name, source, version string, set func(*inventory.Component)) inventory.Component {
		c := sys("Debian", "12", name, source, version)
		set(&c)
		return c
	}
	personal := func(c *inventory.Component) { c.Personal = true }
	unsure := func(c *inventory.Component) { c.Unsure = true }
	foreign := func(c *inventory.Component) { c.Foreign = true }
	for _, c := range []struct {
		name, cve, want string
		comp            inventory.Component
	}{
		{"the package of Debian", "CVE-2024-3094", "", pkg("liblzma5", "xz-utils", "5.4.1-1+deb12u2", personal)},
		{"nothing says where it comes from", "CVE-2024-3094", ReasonNotComparable, pkg("liblzma5", "xz-utils", "5.6.1-1", unsure)},
		{"the one of the next release", "CVE-2024-3094", ReasonNotComparable, pkg("liblzma5", "xz-utils", "5.6.1-1", foreign)},
		{"a close name", "CVE-2026-2001", ReasonOtherName, pkg("dhcpcd5", "dhcpcd5", "9.4.1-24~deb12u4", personal)},
		{"not a kernel", "CVE-2026-2002", ReasonHostKernel, pkg("qhimdtransfer", "linux-minidisc", "0.9.16-1", personal)},
		{"the kernel of a newer release", "CVE-2026-2002", ReasonNotComparable + "," + ReasonHostKernel, pkg("linux-perf-6.1", "linux-6.1", "6.1.1-1", unsure)},
	} {
		j, err := db.Judge(context.Background(), c.cve, []inventory.Component{c.comp}, "")
		if err != nil || strings.Join(reasonCodes(j), ",") != c.want {
			t.Errorf("%s: %v %+v", c.name, err, j)
		}
	}
}

// The headers of the kernel have its CVEs, and run nothing: the question is
// about the kernel, and never "not affected" because of them.
func TestJudgeKernelHeaders(t *testing.T) {
	db := Offline{Dir: distroDB(t, "Debian", map[string]string{
		"1.json": `{"id":"DEBIAN-CVE-2026-90001","details":"In the Linux kernel, x","affected":[{"package":{"name":"linux","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.197-1"}]}]}]}`}), Now: recordNow}
	headers := sys("Debian", "12", "linux-libc-dev", "linux", "6.1.190-1")
	image := sys("Debian", "12", "linux-image-6.1.0-51-amd64", "linux", "6.1.197-1")
	for _, c := range []struct {
		name, running, want string
		comps               []inventory.Component
	}{
		{"container", "6.18.0", ReasonHostKernel, []inventory.Component{headers}},
		{"the kernel that runs is fixed", "6.1.0-51-amd64", "", []inventory.Component{headers, image}},
		{"another kernel runs", "6.1.0-50-amd64", ReasonOtherKernel, []inventory.Component{headers, image}},
	} {
		j, err := db.Judge(context.Background(), "CVE-2026-90001", c.comps, c.running)
		if err != nil || strings.Join(reasonCodes(j), ",") != c.want {
			t.Errorf("%s: %v %+v", c.name, err, j)
		}
	}
}
