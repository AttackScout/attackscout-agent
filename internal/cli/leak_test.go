package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The defect of 0.3.3 and before: npm 6 writes the address of the tarball in
// the place of the version, with the password of a private registry in it. It
// went to the reports, to osv.dev with --online, and to the anonymous summary.

const secret = "SECRETTOKEN123"

const registry = "https://user:" + secret + "@npm.corp.example"

// leaky are lockfiles that hold the address of a private registry, or a path.
var leaky = map[string]string{
	"npm1/package-lock.json": `{"name":"x","version":"1.0.0","lockfileVersion":1,"dependencies":{"next":{"version":"` + registry + `/next.tgz"},"lodash":{"version":"` + registry + `/lodash-4.17.20.tgz"},` +
		`"react":{"version":"git+ssh://git@git.corp.example/` + secret + `.git#0123456"},"axios":{"version":"file:../` + secret + `"},"minimist":{"version":"1.2.0"}}}`,
	"npm3/package-lock.json": `{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/next":{"version":"` + registry + `/next.tgz","resolved":"` + registry + `/next.tgz"},` +
		`"node_modules/lodash":{"version":"4.17.20","resolved":"` + registry + `/lodash.tgz"},"node_modules/l":{"resolved":"../` + secret + `","link":true}}}`,
	"yarn/yarn.lock":                         "# yarn lockfile v1@@next@" + registry + "/next.tgz:@  version ~" + registry + "/next.tgz~@  resolved ~" + registry + "/next.tgz~@@lodash@^4:@  version ~4.17.20~@",
	"berry/yarn.lock":                        "__metadata:@  version: 8@@~next@" + registry + "/next.tgz~:@  version: 9.0.0@  resolution: ~next@" + registry + "/next.tgz~@  linkType: hard@@~l@workspace:" + secret + "~:@  version: 0.0.0-use.local@  resolution: ~l@workspace:" + secret + "~@  linkType: soft@",
	"pnpm/pnpm-lock.yaml":                    "lockfileVersion: '9.0'@@packages:@@  next@" + registry + "/next.tgz:@    resolution: {tarball: " + registry + "/next.tgz}@    version: " + registry + "/next.tgz@@  lodash@4.17.20:@    resolution: {integrity: sha512-x}@",
	"pip/requirements.txt":                   "--extra-index-url " + registry + "/simple@django==2.2.0@flask @ " + registry + "/flask.tgz@git+" + registry + "/jinja2.git@v2#egg=jinja2@" + registry + "/requests-2.19.0-py3-none-any.whl@urllib3==" + secret + "/../x@-e file:///srv/" + secret + "@",
	"poetry/poetry.lock":                     "[[package]]@name = ~flask~@version = ~" + registry + "/flask.tgz~@@[package.source]@type = ~git~@url = ~" + registry + "/f.git~@",
	"composer/composer.lock":                 `{"packages":[{"name":"guzzlehttp/guzzle","version":"7.0.0","source":{"type":"git","url":"` + registry + `/g.git"}},{"name":"monolog/monolog","version":"` + registry + `/m.zip"},{"name":"` + registry + `/x","version":"1.0"}],"packages-dev":[]}`,
	"go/go.mod":                              "module corp.example/app@@go 1.20@@require github.com/gin-gonic/gin v1.6.0@@replace github.com/gin-gonic/gin => ../" + secret + "/gin@",
	"gem/Gemfile.lock":                       "GIT@  remote: " + registry + "/rails.git@  specs:@    rails (5.0.0)@@GEM@  remote: " + registry + "/@  specs:@    rack (" + secret + "&corp.example)@@DEPENDENCIES@  rails!@",
	"maven/pom.xml":                          "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>x</artifactId><version>1</version><dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>" + registry + "/junit</version></dependency></dependencies></project>",
	"nuget/packages.config":                  `<packages><package id="Newtonsoft.Json" version="` + registry + `/n" /></packages>`,
	"csproj/app.csproj":                      `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="` + registry + `/n" /></ItemGroup></Project>`,
	"gosum/go.sum":                           "golang.org/x/net " + registry + "/net.zip h1:abc=@github.com/gin-gonic/gin v1.6.0 h1:abc=@",
	"nugetlock/packages.lock.json":           `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[1.0, )","resolved":"` + registry + `/n"}}}}`,
	"terraform/.terraform.lock.hcl":          "provider ~registry.terraform.io/hashicorp/aws~ {@  version = ~" + registry + "/aws~@}@provider ~" + registry + "/hashicorp/random~ {@  version = ~3.1.0~@}@",
	"broken/package-lock.json":               `{"dependencies":{"next":{"version": ` + registry + `}}}`,
	"broken/poetry.lock":                     "[[package]]@name = " + registry + "@",
	"broken/composer.lock":                   `{"packages":[{"name":` + registry + `}]}`,
	"modules/node_modules/next/package.json": `{"name":"next","version":"` + registry + `/next.tgz"}`,
}

func TestNoAddressInAnyOutput(t *testing.T) {
	// everything that --online sends
	var mu sync.Mutex
	asked := ""
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		asked += r.URL.String() + " " + string(body) + "\n"
		mu.Unlock()
		_, _ = io.WriteString(w, `{"results":[]}`)
	}))
	defer api.Close()
	old := osvAPI
	osvAPI = api.URL
	defer func() { osvAPI = old }()

	dir := t.TempDir()
	lines := strings.NewReplacer("@@", "\n\n", "~", `"`)
	for p, s := range leaky {
		if !strings.HasSuffix(p, ".json") && !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "<") {
			// "@" ends a line, except before the name of the registry or after a package
			s = lines.Replace(s)
			for _, keep := range []string{"npm.corp.example", "4.17.20:", "^4", "https:", "workspace:", " https:", "v2#"} {
				s = strings.ReplaceAll(s, "@"+keep, "\x00"+keep)
			}
			s = strings.NewReplacer("@", "\n", "\x00", "@", "&", "@").Replace(s)
		}
		f := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	projects, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	db := localDB(t)
	for _, d := range projects {
		t.Run(d.Name(), func(t *testing.T) {
			at := []string{"--project", filepath.Join(dir, d.Name()), "--root", filepath.Join(dir, d.Name())}
			check := func(args ...string) {
				t.Helper()
				_, out, errs := runT(t, testEnv(), append(args, at...)...)
				for _, line := range strings.Split(out+"\n"+errs, "\n") {
					if strings.Contains(line, secret) || strings.Contains(line, "npm.corp.example") || strings.Contains(line, "git.corp.example") {
						t.Errorf("%s: %.200s", strings.Join(args, " "), line)
					}
				}
			}
			for _, format := range []string{"text", "json", "sarif", "markdown"} {
				check("scan", "--db", db, "--verbose", "--explain", "--format", format)
				check("scan", "--db", db, "--format", format, "--lang", "fr", "--share-preview")
			}
			check("scan", "--online")
			check("affected", "CVE-2099-99999", "--db", db)
			check("affected", "CVE-2099-99999", "--db", db, "--json")
			check("affected", "CVE-2021-23337", "--online")
		})
	}
	if !strings.Contains(asked, "4.17.20") {
		t.Fatal("--online asked nothing: the test proves nothing")
	}
	for _, line := range strings.Split(asked, "\n") {
		if strings.Contains(line, secret) || strings.Contains(line, "corp.example/") && !strings.Contains(line, "vulns/") {
			t.Errorf("sent to osv.dev: %.300s", line)
		}
	}
}

// The reports of 0.3.3 and before hold the address. "diff" printed it again, in
// the log of the job or in the comment of the pull request.
func TestOldReportsAreNotQuoted(t *testing.T) {
	version := registry + "/next.tgz"
	component := func(kind, eco, name, version string) string {
		data, _ := json.Marshal(map[string]string{"kind": kind, "ecosystem": eco, "name": name, "version": version})
		return string(data)
	}
	// as 0.3.3 wrote them, then what any file could hold
	leaky := []string{
		`{"id":"vulnerable-component","check":"vulnerabilities","severity":"medium","message":"Next.js ` + version + `: CVE-2026-119348 (CVSS ?) Next.js: x","path":"/srv/package-lock.json","component":` + component("framework", "npm", "Next.js", version) + `,"vulnerability":{"id":"GHSA-1111-2222-3333","aliases":["CVE-2026-119348"]}}`,
		`{"id":"nextjs-version","check":"end-of-life","severity":"high","message":"Next.js ` + version + ` detected","fix":"Upgrade Next.js to a supported branch: https://nextjs.org/support-policy","component":` + component("framework", "npm", "Next.js", version) + `}`,
		`{"id":"vulnerable-component","check":"vulnerabilities","severity":"critical","message":"urllib3 ` + secret + `/../x: CVE-2018-20060","component":` + component("dependency", "PyPI", "urllib3", secret+"/../x") + `,"vulnerability":{"id":"CVE-2018-20060","fixed":"1.23"}}`,
		`{"id":"vulnerable-component","check":"vulnerabilities","severity":"high","message":"rack ` + secret + `@corp: CVE-2022-30123","component":` + component("dependency", "RubyGems", "rack", secret+"@corp") + `,"vulnerability":{"id":"CVE-2022-30123"}}`,
		`{"id":"vulnerable-component","check":"vulnerabilities","severity":"high","message":"` + registry + `/x 1.0: CVE-2022-1","fix":"Upgrade ` + registry + `/x to 2.0 or later","component":` + component("dependency", "Packagist", registry+"/x", "1.0") + `,"vulnerability":{"id":"CVE-2022-1","fixed":"2.0"}}`,
		`{"id":"sensitive-env","check":"sensitive-files","severity":"high","message":"see user:` + secret + `@npm.corp.example","path":"` + registry + `/x"}`,
		`{"id":"` + registry + `","check":"` + registry + `","severity":"` + secret + `","message":"x","vulnerability":{"id":"` + registry + `","fixed":"` + version + `"}}`,
		`{"id":"cert-expired","severity":"high","message":"x","fix":"go to ` + registry + `/fix"}`,
	}
	old, empty := writeReport(t, "old.json", strings.Join(leaky, ",")), writeReport(t, "empty.json", "")
	env := testEnv()
	for _, files := range [][]string{{old, empty}, {empty, old}, {old, old}} {
		for _, format := range []string{"text", "json", "markdown"} {
			for _, lang := range []string{"en", "fr"} {
				_, out, errs := runT(t, env, "diff", files[0], files[1], "--format", format, "--lang", lang, "--unchanged")
				if strings.Contains(out+errs, secret) || strings.Contains(out+errs, "corp") {
					t.Errorf("%s:\n%s%s", format, out, errs)
				}
				if silent := files[0] == files[1] && format == "markdown"; !silent && (!strings.Contains(out, "CVE-2026-119348") || !strings.Contains(out, "Next.js") || !strings.Contains(out, "rack")) {
					t.Errorf("%s: the findings themselves must stay\n%s", format, out)
				}
			}
		}
	}
	for _, args := range [][]string{{"badge", "--report", old}, {"scan", "--baseline", old, "--db", t.TempDir(), "--sysroot", "", "--project", t.TempDir()}} {
		if _, out, errs := runT(t, env, args...); strings.Contains(out+errs, secret) {
			t.Errorf("%v\n%s%s", args, out, errs)
		}
	}
	// a sound report is not rewritten: its links and its scopes stay
	sound := writeReport(t, "sound.json", `{"id":"nextjs-eol","severity":"high","message":"Next.js 9.0.0 is end of life","fix":"Upgrade Next.js to a supported branch: https://nextjs.org/support-policy","component":`+component("framework", "npm", "Next.js", "9.0.0")+`},`+
		`{"id":"vulnerable-component","severity":"high","message":"@angular/core 1.0.0: CVE-2025-1 (CVSS 7.1) @angular/core: x","component":`+component("dependency", "npm", "@angular/core", "1.0.0")+`,"vulnerability":{"id":"CVE-2025-1"}}`)
	if _, out, _ := runT(t, env, "diff", empty, sound); !strings.Contains(out, "https://nextjs.org/support-policy") || !strings.Contains(out, "@angular/core 1.0.0: CVE-2025-1 (CVSS 7.1) @angular/core: x") {
		t.Error(out)
	}
}
