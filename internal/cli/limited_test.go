package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// Debian has its own record for the CVE of lodash: the package node-lodash.
var debianLodash = map[string]string{"DEBIAN-CVE-2021-23337.json": `{"id":"DEBIAN-CVE-2021-23337","modified":"2026-12-29T00:00:00Z","published":"2026-12-29T00:00:00Z","upstream":["CVE-2021-23337"],"affected":[{"package":{"name":"node-lodash","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.17.21+dfsg-1"}]}]}]}`}

// languages adds the archives of the languages, except some, to a database.
func languages(t *testing.T, db string, except ...string) string {
	t.Helper()
	for _, eco := range inventory.Ecosystems {
		if strings.Contains(strings.Join(except, ","), eco) {
			continue
		}
		data := zipOf(t, map[string]string{"X-1.json": `{"id":"X-1","modified":"2026-12-29T00:00:00Z","affected":[{"package":{"ecosystem":"` + eco + `","name":"no-such-package"},"versions":["1.0.0"]}]}`})
		if eco == inventory.EcoNPM {
			data = string(npmZip(t))
		}
		p := vulns.ArchivePath(db, eco)
		put(t, p, data)
		when := testEnv().now().AddDate(0, 0, -2)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// "db update --ecosystems Debian": the record of Debian says that its package
// node-lodash is not installed, and nothing says that the CVE is one of npm.
func TestAffectedLimitedDatabase(t *testing.T) {
	system := rootWith(t, debian12, deb("libc6", "glibc", "2.36-9+deb12u15"), "")
	site := tree(t, map[string]string{"index.php": "<?php"})
	limited := func() string { return distroOnly(t, "Debian", "Debian-2026", debianLodash) }
	for name, c := range map[string]struct {
		db   string
		args []string
		want int
	}{
		"Debian alone":                   {limited(), nil, ExitUnknown},
		"Debian alone, a site":           {limited(), []string{"--root", site}, ExitUnknown},
		"one language is missing":        {languages(t, limited(), "npm"), nil, ExitUnknown},
		"complete, no project":           {languages(t, limited()), nil, ExitUnknown},
		"complete, a site without npm":   {languages(t, limited()), []string{"--root", site}, ExitOK},
		"a language that is not on site": {languages(t, limited(), "npm"), []string{"--root", site}, ExitOK},
	} {
		code, out, _ := runT(t, testEnv(), append([]string{"affected", lodashCVE, "--sysroot", system, "--db", c.db}, c.args...)...)
		if code != c.want {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, c.want, out)
		}
	}
	// the data of npm is too old to know a recent CVE
	old := languages(t, limited())
	when := testEnv().now().AddDate(0, 0, -40)
	if err := os.Chtimes(vulns.ArchivePath(old, "npm"), when, when); err != nil {
		t.Fatal(err)
	}
	put(t, vulns.ArchivePath(old, "Debian"), string(osvZip(t, "Debian-2026", map[string]string{"DEBIAN-CVE-2026-90012.json": strings.ReplaceAll(debianLodash["DEBIAN-CVE-2021-23337.json"], "CVE-2021-23337", "CVE-2026-90012")})))
	if code, out, _ := runT(t, testEnv(), "affected", "CVE-2026-90012", "--sysroot", system, "--db", old); code != ExitUnknown || !strings.Contains(out, "--ecosystems npm ") {
		t.Errorf("old data: exit %d\n%s", code, out)
	}
	for _, lang := range []string{"en", "fr"} {
		_, out, _ := runT(t, testEnv(), "affected", lodashCVE, "--sysroot", system, "--db", limited(), "--root", site, "--lang", lang)
		if !strings.Contains(out, "db update --ecosystems npm,Packagist,PyPI,NuGet,Go,RubyGems,Maven --db ") || strings.Contains(out, "%!") {
			t.Errorf("%s: no command to complete the database\n%s", lang, out)
		}
	}
	_, out, _ := runT(t, testEnv(), "affected", lodashCVE, "--sysroot", system, "--db", limited(), "--json")
	var r struct {
		Status  string
		Reasons []struct {
			Reason, Command string
			Packages        []string
		}
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Status != "unknown" || len(r.Reasons) != 1 || r.Reasons[0].Reason != "no_language_data" || !strings.Contains(r.Reasons[0].Command, "db update") {
		t.Errorf("%v\n%s", err, out)
	}
	// a flaw of the system, with the databases that "db update" downloads
	if code, out, _ := runT(t, testEnv(), "affected", glibcCVE, "--sysroot", system, "--db", languages(t, distroOnly(t, "Debian", "Debian-2026", nil))); code != ExitOK {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Drupal installed by Composer: the lockfile is above the web root, and the
// core and the modules keep their composer.json. A healthy site, no "unknown".
func TestAffectedDrupalByComposer(t *testing.T) {
	db := languages(t, t.TempDir())
	put(t, vulns.ArchivePath(db, "Packagist"), zipOf(t, map[string]string{
		"GHSA-1.json": `{"id":"GHSA-1","aliases":["CVE-2026-90010"],"modified":"2026-12-29T00:00:00Z","affected":[{"package":{"ecosystem":"Packagist","name":"guzzlehttp/guzzle"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.4.5"}]}]}]}`}))
	app := tree(t, map[string]string{
		"composer.json":                       `{"require":{"drupal/core":"^11"}}`,
		"composer.lock":                       `{"packages":[{"name":"guzzlehttp/guzzle","version":"7.9.0"}],"packages-dev":[]}`,
		"vendor/composer/installed.json":      "{}",
		"web/index.php":                       "<?php",
		"web/core/composer.json":              `{"require":{"symfony/console":"^7"}}`,
		"web/modules/contrib/a/composer.json": `{"require":{"drupal/b":"^1"}}`,
	})
	web := filepath.Join(app, "web")
	for name, args := range map[string][]string{"web root": {"--root", web}, "both": {"--root", web, "--project", app}} {
		if code, out := ask(t, "CVE-2026-90010", db, args...); code != ExitOK {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
	// detected from the configuration of the server
	e := testEnv()
	e.nginx = []string{tree(t, map[string]string{"nginx.conf": "server {\n  root \"" + filepath.ToSlash(web) + "\";\n}\n"})}
	if code, out, _ := runT(t, e, "affected", "CVE-2026-90010", "--db", db, "--sysroot", ""); code != ExitOK {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// The public directory of Rails has no index file: the site was left out
// without a word, and the other one answered for it.
func TestAffectedSiteWithoutIndex(t *testing.T) {
	db := languages(t, t.TempDir())
	put(t, vulns.ArchivePath(db, "RubyGems"), zipOf(t, map[string]string{
		"GHSA-2.json": `{"id":"GHSA-2","aliases":["CVE-2026-90011"],"modified":"2026-12-29T00:00:00Z","affected":[{"package":{"ecosystem":"RubyGems","name":"rack"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.0"}]}]}]}`}))
	gems := func(v string) string { return "GEM\n  specs:\n    rack (" + v + ")\n\nDEPENDENCIES\n  rack\n" }
	dir := tree(t, map[string]string{
		"a/public/index.html": "", "a/Gemfile": "gem 'rack'", "a/Gemfile.lock": gems("3.1.0"),
		"b/public/robots.txt": "", "b/Gemfile": "gem 'rack'", "b/Gemfile.lock": gems("2.2.0"),
	})
	conf := ""
	for _, s := range []string{"a", "b"} {
		conf += "server {\n  root \"" + filepath.ToSlash(filepath.Join(dir, s, "public")) + "\";\n}\n"
	}
	e := testEnv()
	e.nginx = []string{tree(t, map[string]string{"nginx.conf": conf})}
	if code, out, _ := runT(t, e, "affected", "CVE-2026-90011", "--db", db, "--sysroot", ""); code != ExitFindings {
		t.Errorf("exit %d\n%s", code, out)
	}
	// alone: there is a project to read
	e.nginx = []string{tree(t, map[string]string{"nginx.conf": conf[strings.LastIndex(conf, "server"):]})}
	if code, out, _ := runT(t, e, "affected", "CVE-2026-90011", "--db", db, "--sysroot", ""); code != ExitFindings {
		t.Errorf("alone: exit %d\n%s", code, out)
	}
	// the welcome page of Debian is not a site
	e.nginx = []string{tree(t, map[string]string{"nginx.conf": "server {\n  root \"" + filepath.ToSlash(filepath.Join(dir, "a", "public")) + "\";\n}\nserver {\n  root \"" + filepath.ToSlash(tree(t, map[string]string{"index.nginx-debian.html": ""})) + "\";\n}\n"})}
	_, out, _ := runT(t, e, "scan", "--json", "--quiet", "--db", db, "--sysroot", "")
	if st, note := checkStatus(t, out, "sensitive-files"); st != "pass" {
		t.Errorf("%s: %s", st, note)
	}
}
