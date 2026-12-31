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

// A reference is written once, at the root of the repository, and read where the
// CI puts the checkout.
func TestReferenceUnderAnotherPath(t *testing.T) {
	work := t.TempDir()
	repo := filepath.Join(work, "dev", "shop")
	files := map[string]string{"testdata/key.pem": "x", "public/.env": "x"}
	putAll(t, repo, files)
	scan := func(args ...string) (int, string) {
		code, out, _ := runT(t, hereEnv(), append([]string{"scan", "--quiet", "--no-audit-link", "--fail-on", "high", "--db", filepath.Join(work, "db")}, args...)...)
		return code, out
	}
	write := func(file string, args ...string) {
		t.Helper()
		if code, _ := scan(append(args, "--fail-on", "none", "--format", "json", "--output", file)...); code != ExitOK {
			t.Fatal(code)
		}
	}
	ref, full := filepath.Join(repo, "ref.json"), filepath.Join(work, "full.json")
	t.Chdir(repo)
	write("ref.json", "--repository")
	write(full, "--repository", "--root", repo)
	// the same repository, on another machine
	ci := filepath.Join(work, "ci", "shop")
	putAll(t, ci, files)
	data, err := os.ReadFile(ref)
	if err != nil {
		t.Fatal(err)
	}
	putAll(t, ci, map[string]string{"ref.json": string(data)})
	moved, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	putAll(t, work, map[string]string{"windows.json": strings.ReplaceAll(string(moved), jsonPath(t, repo), `D:\\work\\shop`)})

	same := [][]string{
		{"--root", repo, "--baseline", ref}, {"--root", ".", "--baseline", ref}, {"--root", ".", "--baseline", full},
		{"--root", ci, "--baseline", filepath.Join(ci, "ref.json")},
		{"--root", ci, "--baseline", filepath.Join(work, "windows.json")},
	}
	for _, args := range same {
		if code, out := scan(append([]string{"--repository"}, args...)...); code != ExitOK || !strings.Contains(out, "2 findings already in the baseline") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
	// a new secret, whose name is known in another directory
	for _, d := range []string{repo, ci} {
		putAll(t, d, map[string]string{".env": "x", "public/key.pem": "x"})
	}
	for _, args := range same {
		if code, out := scan(append([]string{"--repository"}, args...)...); code != ExitFindings || !strings.Contains(out, ".env (") || !strings.Contains(out, "key.pem (") {
			t.Errorf("%v: a new secret is hidden, exit %d\n%s", args, code, out)
		}
	}
	// the reference of public/ does not speak of the whole repository
	public := filepath.Join(work, "public.json")
	write(public, "--root", filepath.Join(repo, "public"))
	if code, out := scan("--root", repo, "--baseline", public); code != ExitFindings || !strings.Contains(out, "root: "+repo) || strings.Count(out, "sensitive-env:") != 1 {
		t.Errorf("exit %d\n%s", code, out)
	}
	if code, out := scan("--root", ci, "--baseline", public); code != ExitFindings || strings.Count(out, "sensitive-env:") != 2 {
		t.Errorf("exit %d\n%s", code, out)
	}
}
