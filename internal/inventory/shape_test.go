package inventory

import (
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// The versions that NuGet and pip accept, and that are not a number alone.
func TestVersionsOfConstraints(t *testing.T) {
	refs := map[string]string{"A": "[12.0.1]", "B": "[12.0.1,13.0.0)", "C": "12.0.*", "D": "(12.0.1, 13.0)", "E": "*", "F": "(,13.0]", "G": "12.0.1-*", "H": "[12.0.1, )", "I": "12.*", "J": "12.0.1", "K": "$(Version)", "L": "[https://user:x@corp/n]"}
	want := map[string]string{"A": "12.0.1", "B": "12.0.1", "C": "12.0.0", "D": "12.0.1", "E": "", "F": "", "G": "12.0.1", "H": "12.0.1", "I": "12.0", "J": "12.0.1", "K": "", "L": "",
		"epoch": "1!2.0", "local": "1.0+cu118"}
	project := "<Project><ItemGroup>"
	for name, v := range refs {
		project += `<PackageReference Include="` + name + `" Version="` + v + `" />`
	}
	r := Collect(Options{Projects: []string{writeRoot(t, map[string]string{"app.csproj": project + "</ItemGroup></Project>", "requirements.txt": "epoch==1!2.0\nlocal==1.0+cu118\n"})}})
	got := map[string]string{}
	for _, c := range r.Components {
		got[c.Name] = c.Version
	}
	for name, w := range want {
		if v, ok := got[name]; !ok || v != w {
			t.Errorf("%s, %s: %q, want %q", name, refs[name], v, w)
		}
	}
}

// A package that pip takes from an address is left out by the library: the
// reason is the address, not the indirect dependencies.
func TestPipPackagesByAddress(t *testing.T) {
	const pinned = "a==1.0\nb==2.0\n"
	for line, want := range map[string]string{
		"": "", "--extra-index-url https://user:x@corp.example/simple": "", "# see https://example.org": "", "c>=1.0": disk.DirectOnly,
		"flask @ https://corp.example/flask.tgz": disk.Hidden, "git+ssh://git@corp.example/x.git#egg=x": disk.Hidden, "https://corp.example/x.whl": disk.Hidden,
		"-e ../lib": disk.Hidden, "--editable=git+https://corp.example/x#egg=x": disk.Hidden, "./x.whl": disk.Hidden, "../x": disk.Hidden, "flask @ file:///srv/x.whl": disk.Hidden,
	} {
		log := &disk.Log{}
		Lockfiles(writeRoot(t, map[string]string{"requirements.txt": pinned + line + "\n"}), log)
		codes := []string{}
		for _, u := range log.List() {
			if u.Code != disk.Skipped {
				codes = append(codes, u.Code)
			}
		}
		if got := strings.Join(codes, ","); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

func TestHasAddress(t *testing.T) {
	for s, want := range map[string]bool{
		"https://corp.example/x": true, "see //corp.example/x": true, "user:token@corp.example": true, "git@corp.example:x/y.git": true, "github:corp/x": true, "git+ssh:x": true, "file:../x": true, "link:../x": true,
		"@angular/core 1.0.0: CVE-2025-1 (CVSS 7.1) @angular/core: x": false, "org.apache.logging.log4j:log4j-core": false, "C:/srv/app": false, "2:1.02.185-2": false, "Upgrade lodash to 4.17.21 or later": false, "Next.js": false, "/srv/app/package-lock.json": false,
	} {
		if HasAddress(s) != want {
			t.Errorf("%q", s)
		}
	}
}
