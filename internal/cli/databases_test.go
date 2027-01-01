package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// The databases of this tool may stand in the site: only their archives, one by
// one, are left out of the checks. A first version left out a directory, and
// hid a .env and a dump when --db was wrong.

func putAll(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, s := range files {
		f := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// jsonPath is a path as a JSON report writes it.
func jsonPath(t *testing.T, p string) string {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Trim(string(b), `"`)
}

// linkTo makes a link to a directory; on Windows, a junction, which needs no right.
func linkTo(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err != nil && runtime.GOOS == "windows" {
		err = exec.Command("cmd", "/c", "mklink", "/J", link, target).Run()
	}
	if err != nil {
		t.Fatal(err)
	}
}

// updated runs "db update" on a local server.
func updated(t *testing.T, db string) {
	t.Helper()
	archive := archiveOf(t, map[string]string{"GHSA-1.json": `{"id":"GHSA-1","modified":"2026-11-20T00:00:00Z","affected":[{"package":{"name":"x","ecosystem":"npm"},"versions":["1.0.0"]}]}`})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/all.zip") {
			_, _ = w.Write(archive)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old, oldKEV, oldEOL, oldEPSS := archiveHost, kevURL, eolBase, epssURL
	archiveHost, kevURL, eolBase, epssURL = srv.URL, srv.URL+"/kev", srv.URL+"/eol", srv.URL+"/epss"
	defer func() { archiveHost, kevURL, eolBase, epssURL = old, oldKEV, oldEOL, oldEPSS }()
	runT(t, testEnv(), "db", "update", "--db", db, "--ecosystems", "npm,Go")
	for _, eco := range []string{"npm", "Go"} {
		if _, err := os.Stat(vulns.ArchivePath(db, eco)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOnlyTheDatabasesAreLeftOut(t *testing.T) {
	secrets := map[string]string{"public/.env": "x", "public/dump.sql": "x", "public/index.html": "x"}
	// exposed runs the scan and returns the findings on files, by severity order
	exposed := func(t *testing.T, args ...string) string {
		t.Helper()
		code, out, _ := runT(t, testEnv(), append([]string{"scan", "--quiet", "--no-audit-link", "--fail-on", "high"}, args...)...)
		if (code == ExitFindings) != (strings.Contains(out, "sensitive-") || strings.Contains(out, "perm-")) {
			t.Errorf("exit %d\n%s", code, out)
		}
		return out
	}
	both := func(t *testing.T, out string) {
		t.Helper()
		if strings.Count(out, "sensitive-env:") != 1 || !strings.Contains(out, "dump.sql") {
			t.Errorf("a .env and a dump are hidden\n%s", out)
		}
	}

	t.Run("no database, from the served directory", func(t *testing.T) {
		site := t.TempDir()
		putAll(t, site, secrets)
		t.Chdir(filepath.Join(site, "public"))
		both(t, exposed(t, "--root", site, "--db", filepath.Join(t.TempDir(), "absent")))
		both(t, exposed(t, "--root", site, "--db", "absent"))
		both(t, exposed(t, "--root", "..", "--db", "absent/again"))
		// the default directory, which does not exist either
		cache := filepath.Join(t.TempDir(), "absent")
		for _, k := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
			t.Setenv(k, cache)
		}
		both(t, exposed(t, "--root", site))
		for _, k := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
			t.Setenv(k, "")
		}
		both(t, exposed(t, "--root", site))
	})
	t.Run("--db is a mistake", func(t *testing.T) {
		site := t.TempDir()
		putAll(t, site, secrets)
		t.Chdir(site)
		for _, db := range []string{site, ".", "public", "./public/", filepath.Join(site, "public"), filepath.Join(site, "public", "index.html"), ".."} {
			both(t, exposed(t, "--root", site, "--db", db))
			both(t, exposed(t, "--root", ".", "--db", db, "--repository"))
		}
	})
	t.Run("the databases are in the site", func(t *testing.T) {
		site := t.TempDir()
		putAll(t, site, secrets)
		db := filepath.Join(site, "public", "db")
		updated(t, db)
		// what somebody else put there is not ours
		putAll(t, db, map[string]string{"site.sql": "x", "osv-scalibr/all.zip": "x", "osv-scalibr/Maven/all.zip": "x", "osv-scalibr/npm/index/users.zip": "x", "other/npm/all.zip": "x"})
		check := func(t *testing.T, args ...string) {
			t.Helper()
			out := exposed(t, args...)
			both(t, out)
			if strings.Contains(out, "npm/all.zip (") && !strings.Contains(out, "other/npm/all.zip (") || strings.Contains(out, "Go/all.zip (") {
				t.Errorf("our own archive is reported\n%s", out)
			}
			for _, p := range []string{"site.sql", "osv-scalibr/all.zip (", "Maven/all.zip (", "users.zip", "other/npm/all.zip ("} {
				if !strings.Contains(out, p) {
					t.Errorf("%s is hidden\n%s", p, out)
				}
			}
		}
		check(t, "--root", site, "--db", db)
		t.Run("relative", func(t *testing.T) {
			t.Chdir(filepath.Join(site, "public"))
			check(t, "--root", "..", "--db", "db")
			check(t, "--root", site, "--db", "./x/../db/")
		})
		t.Run("through a link", func(t *testing.T) {
			links := t.TempDir()
			for name, target := range map[string]string{"db": db, "site": site} {
				linkTo(t, target, filepath.Join(links, name))
			}
			check(t, "--root", site, "--db", filepath.Join(links, "db"))
			check(t, "--root", filepath.Join(links, "site"), "--db", db)
			check(t, "--root", filepath.Join(links, "site"), "--db", filepath.Join(links, "db"))
		})
		// an archive that was replaced is no longer the one that was downloaded
		putAll(t, db, map[string]string{"osv-scalibr/npm/all.zip": "the customers"})
		if out := exposed(t, "--root", site, "--db", db); !strings.Contains(out, "osv-scalibr/npm/all.zip (") {
			t.Errorf("another file under the name of our archive is hidden\n%s", out)
		}
	})
}

// hereEnv is testEnv on this system: Windows has no permissions to check.
func hereEnv() env {
	e := testEnv()
	e.goos = runtime.GOOS
	return e
}

// The usual deployment, current -> releases/42, wherever the link stands in the path
// of --root. What cannot be read is unknown, never an exit code 0.
func TestRootThroughLinks(t *testing.T) {
	dir := t.TempDir()
	putAll(t, dir, map[string]string{"releases/42/public/.env": "x", "clean/index.html": "x"})
	at := func(p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }
	linkTo(t, at("releases/42"), at("current"))
	linkTo(t, at("current"), at("again"))
	linkTo(t, at("releases/42/public"), at("site"))
	linkTo(t, dir, at("start"))
	scan := func(args ...string) (int, string, string) {
		return runT(t, hereEnv(), append([]string{"scan", "--quiet", "--no-audit-link", "--fail-on", "high", "--db", at("db")}, args...)...)
	}
	for _, p := range []string{"site", "current/public", "again/public", "start/again/public", "start/start/site"} {
		if code, out, _ := scan("--root", at(p)); code != ExitFindings || !strings.Contains(out, "sensitive-env:") {
			t.Errorf("%s: exit %d\n%s", p, code, out)
		}
	}
	if code, out, _ := scan("--root", at("clean")); code != ExitOK {
		t.Errorf("exit %d\n%s", code, out)
	}
	if err := os.Mkdir(at("gone"), 0o750); err != nil {
		t.Fatal(err)
	}
	linkTo(t, at("gone"), at("lost"))
	if err := os.Remove(at("gone")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--root", at("lost")}, {"--root", at("lost/public")}, {"--root", at("absent")}, {"--project", at("lost")}, {"--repository", "--project", at("absent")}, {"--root", at("clean"), "--project", at("absent")}, {"--root", at("lost"), "--fail-on", "none"}} {
		if code, out, errs := scan(args...); code != ExitUnknown || !strings.Contains(errs, "the result is unknown (exit code 3)") {
			t.Errorf("%v: exit %d %s\n%s", args, code, errs, out)
		}
	}
	// a finding elsewhere comes first
	if code, _, _ := scan("--root", at("site"), "--project", at("absent")); code != ExitFindings {
		t.Errorf("exit %d", code)
	}
}

// In doubt, the tool shows: a reference hides something only when it was written
// and is read from the same directory, with the same relative root. A first version
// trusted the name of the directory, and hid the .env of another project.
func TestReference(t *testing.T) {
	work := t.TempDir()
	files := map[string]string{"testdata/key.pem": "x", "public/.env": "x"}
	blog, shop := filepath.Join(work, "blog"), filepath.Join(work, "shop")
	for _, d := range []string{blog, shop, filepath.Join(work, "ci", "blog")} {
		putAll(t, d, files)
	}
	scan := func(args ...string) (int, string) {
		code, out, _ := runT(t, hereEnv(), append([]string{"scan", "--quiet", "--no-audit-link", "--fail-on", "high", "--db", filepath.Join(work, "db")}, args...)...)
		return code, out
	}
	write := func(file string, args ...string) string {
		t.Helper()
		if code, _ := scan(append(args, "--fail-on", "none", "--format", "json", "--output", file)...); code != ExitOK {
			t.Fatal(code)
		}
		data, err := os.ReadFile(file) //nolint:gosec // written by the test
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	t.Chdir(blog)
	dot := write("ref.json", "--repository")
	write("public.json", "--root", "public")
	full := write(filepath.Join(work, "full.json"), "--root", filepath.Join(blog, "public"))
	// written on a machine where the project was elsewhere, with the same name
	gone := strings.ReplaceAll(full, jsonPath(t, blog), "/home/alice/blog")
	putAll(t, work, map[string]string{"gone.json": gone, "ci/blog/ref.json": dot, "shop/public/gone.json": gone})

	hidden := func(args ...string) {
		t.Helper()
		if code, out := scan(args...); code != ExitOK || !strings.Contains(out, "already in the baseline") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
	shown := func(why string, args ...string) {
		t.Helper()
		if code, out := scan(args...); code != ExitFindings || !strings.Contains(out, "sensitive-env:") || !strings.Contains(out, why) || !strings.Contains(out, "nothing is hidden") {
			t.Errorf("%v: a secret is hidden, exit %d\n%s", args, code, out)
		}
	}
	const root, elsewhere = "it was written with --root", "run the scan from the directory of"

	hidden("--repository", "--baseline", "ref.json")
	hidden("--repository", "--root", "./", "--baseline", filepath.Join(blog, "ref.json"))
	hidden("--root", "public", "--baseline", "public.json")
	hidden("--root", filepath.Join(blog, "public"), "--baseline", filepath.Join(work, "full.json"))
	shown(root, "--root", blog, "--baseline", "ref.json")     // a full path
	shown(root, "--root", "public", "--baseline", "ref.json") // another directory
	shown(root, "--root", ".", "--baseline", "public.json")
	shown(root, "--root", "public", "--baseline", filepath.Join(work, "full.json"))
	shown(root, "--root", filepath.Join(blog, "public")+string(filepath.Separator), "--baseline", filepath.Join(work, "full.json"))
	// each finding that is hidden is named, with its severity
	for format, want := range map[string][]string{
		"text":     {"  - [CRITICAL] sensitive-env: public/.env", "  - [CRITICAL] sensitive-private-key: testdata/key.pem"},
		"markdown": {"- `[CRITICAL] sensitive-env: public/.env`", "- `[CRITICAL] sensitive-private-key: testdata/key.pem`"},
		"json":     {`"baseline_hidden": 2`, `"[CRITICAL] sensitive-env: public/.env"`, `"[CRITICAL] sensitive-private-key: testdata/key.pem"`},
	} {
		_, out := scan("--repository", "--baseline", "ref.json", "--format", format)
		out = strings.ReplaceAll(strings.ReplaceAll(out, `\\`, "/"), `\`, "/")
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: missing %s\n%s", format, w, out)
			}
		}
	}
	if _, out := scan("--root", blog, "--baseline", "ref.json", "--format", "json"); !strings.Contains(out, `"baseline_not_used": "The --baseline report was not used`) {
		t.Error(out)
	}
	shown(root, "--root", ".", "--baseline", filepath.Join(work, "gone.json"))
	shown(elsewhere, "--root", ".", "--baseline", filepath.Join(work, "ci", "blog", "ref.json"))

	// the repository, checked out elsewhere
	t.Chdir(filepath.Join(work, "ci", "blog"))
	hidden("--repository", "--baseline", "ref.json")
	putAll(t, ".", map[string]string{".env": "x"})
	if code, out := scan("--repository", "--baseline", "ref.json"); code != ExitFindings || !strings.Contains(out, "web root: .env (") || strings.Count(out, "sensitive-env: Sensitive") != 1 {
		t.Errorf("a new secret: exit %d\n%s", code, out)
	}

	// from a directory below
	t.Chdir(filepath.Join(blog, "public"))
	shown(elsewhere, "--root", ".", "--baseline", filepath.Join("..", "ref.json"))
	shown(root, "--root", filepath.Join(blog, "public"), "--baseline", filepath.Join("..", "ref.json"))

	// another project, whose directory has the same name
	t.Chdir(filepath.Join(shop, "public"))
	shown(root, "--root", filepath.Join(shop, "public"), "--baseline", "gone.json")
	shown(root, "--root", ".", "--baseline", "gone.json")
	for format, lang := range map[string]string{"markdown": "fr", "text": "fr"} {
		if _, out := scan("--root", ".", "--baseline", "gone.json", "--format", format, "--lang", lang); !strings.Contains(out, "rien n'est masqué") {
			t.Errorf("%s\n%s", format, out)
		}
	}
}
