package cli

import (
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
				link := filepath.Join(links, name)
				err := os.Symlink(target, link)
				if err != nil && runtime.GOOS == "windows" {
					// a junction needs no right
					err = exec.Command("cmd", "/c", "mklink", "/J", link, target).Run()
				}
				if err != nil {
					t.Fatal(err)
				}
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
