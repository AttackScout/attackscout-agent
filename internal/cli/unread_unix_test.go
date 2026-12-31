//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func forbid(t *testing.T, path string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) }) //nolint:gosec // a directory of the test
}

func pipe(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// within fails when the tool waits for a named pipe.
func within(t *testing.T, args ...string) (int, string) {
	t.Helper()
	type answer struct {
		code int
		out  string
	}
	done := make(chan answer, 1)
	go func() {
		code, out, errs := runT(t, testEnv(), args...)
		done <- answer{code, out + errs}
	}()
	select {
	case a := <-done:
		return a.code, a.out
	case <-time.After(20 * time.Second):
		t.Fatal("blocked")
		return 0, ""
	}
}

// The server follows a link out of the web root, and --project reads only the
// packages of the other place.
func TestScanLinkOutOfTheRoot(t *testing.T) {
	root, other := tree(t, map[string]string{"index.php": ""}), tree(t, map[string]string{".env": "X=1"})
	if err := os.Symlink(other, filepath.Join(root, "files")); err != nil {
		t.Fatal(err)
	}
	_, out, _ := runT(t, testEnv(), "scan", "--json", "--quiet", "--sysroot", "", "--db", t.TempDir(), "--root", root, "--project", other)
	for _, id := range []string{"sensitive-files", "phpinfo", "permissions"} {
		if st, _ := checkStatus(t, out, id); st != "partial" {
			t.Errorf("%s is %s", id, st)
		}
	}
}

func TestAffectedForbidden(t *testing.T) {
	for _, p := range []string{"b/package-lock.json", "b"} {
		dir := tree(t, map[string]string{"a/package-lock.json": lockNew, "b/package-lock.json": lockOld})
		forbid(t, filepath.Join(dir, p))
		code, out := ask(t, lodashCVE, localDB(t), "--project", dir)
		if code != ExitUnknown || !strings.Contains(out, filepath.Join(dir, p)) {
			t.Errorf("%s: exit %d\n%s", p, code, out)
		}
	}
	dir := tree(t, map[string]string{"package-lock.json": lockOld})
	forbid(t, dir)
	if code, out := ask(t, lodashCVE, localDB(t), "--project", dir); code != ExitUnknown {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestAffectedLinks(t *testing.T) {
	db := localDB(t)
	site := tree(t, map[string]string{"package-lock.json": lockOld})
	// the root itself is a link: /var/www/site -> releases/42
	root := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(site, root); err != nil {
		t.Fatal(err)
	}
	if code, out := ask(t, lodashCVE, db, "--project", root); code != ExitFindings {
		t.Errorf("root behind a link: exit %d\n%s", code, out)
	}
	for name, target := range map[string]string{"app": site, "package-lock.json": filepath.Join(site, "package-lock.json")} {
		dir := t.TempDir()
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if code, out := ask(t, lodashCVE, db, "--project", dir); code != ExitUnknown || !strings.Contains(out, name) {
			t.Errorf("link %s to another place: exit %d\n%s", name, code, out)
		}
	}
	// a link inside of the project, or to another directory of the same scan
	dir := tree(t, map[string]string{"releases/1/package-lock.json": lockNew})
	for name, target := range map[string]string{"current": filepath.Join(dir, "releases", "1"), "shared": site} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	put(t, filepath.Join(site, "package-lock.json"), lockNew)
	if code, out := ask(t, lodashCVE, db, "--project", dir, "--project", site); code != ExitOK {
		t.Errorf("links to places that are read: exit %d\n%s", code, out)
	}
}

func TestScanForbiddenDirectory(t *testing.T) {
	root := tree(t, map[string]string{"index.php": "<?php\n", "app/.env": "X=1\n", "app/.git/HEAD": "ref\n"})
	forbid(t, filepath.Join(root, "app"))
	code, out := within(t, "scan", "--json", "--quiet", "--sysroot", "", "--db", localDB(t), "--root", root)
	if code != ExitOK {
		t.Fatal(code, out)
	}
	for _, id := range []string{"sensitive-files", "phpinfo", "permissions"} {
		if st, note := checkStatus(t, out, id); st != "partial" || !strings.Contains(note, "1") {
			t.Errorf("%s: %s (%s)", id, st, note)
		}
	}
}

func TestScanRootBehindALink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "html")
	if err := os.Symlink(tree(t, map[string]string{".env": "X=1\n"}), root); err != nil {
		t.Fatal(err)
	}
	_, out := within(t, "scan", "--json", "--quiet", "--sysroot", "", "--db", localDB(t), "--root", root)
	if st, _ := checkStatus(t, out, "sensitive-files"); st != "fail" {
		t.Errorf("sensitive files: %s\n%s", st, out)
	}
}

func TestNamedPipes(t *testing.T) {
	db := localDB(t)
	dir := tree(t, map[string]string{"requirements.txt": "-r pipe\nflask==3.0.0\n", "package-lock.json": lockNew})
	pipe(t, filepath.Join(dir, "pipe"))
	if _, out := within(t, "scan", "--quiet", "--sysroot", "", "--db", db, "--root", dir); !strings.Contains(out, "requirements.txt") {
		t.Errorf("the pipe is not reported\n%s", out)
	}
	// everywhere the tool opens a file of the site
	dir = tree(t, map[string]string{"wp-includes/version.php": "<?php $wp_version = '6.8';\n", "wp-content/plugins/a/readme.txt": "x"})
	for _, p := range []string{"wp-content/plugins/a/a.php", "wp-content/plugins/b.php", "test.php", "main.tf", ".nvmrc", "x.csproj", "go.sum", "web.config", ".htaccess", "wp-config.php", "yarn.lock"} {
		pipe(t, filepath.Join(dir, filepath.FromSlash(p)))
	}
	code, out := within(t, "affected", lodashCVE, "--sysroot", "", "--db", db, "--root", dir)
	if code != ExitUnknown || !strings.Contains(out, "yarn.lock") {
		t.Errorf("exit %d\n%s", code, out)
	}
	_, out = within(t, "scan", "--json", "--quiet", "--sysroot", "", "--db", db, "--root", dir)
	for _, id := range []string{"phpinfo", "wp-config", "web-server"} {
		if st, _ := checkStatus(t, out, id); st != "partial" && st != "not_checked" {
			t.Errorf("%s: %s", id, st)
		}
	}
}

// A link to a secret outside of the site was read and printed as a dependency.
func TestRequirementsLinkOutside(t *testing.T) {
	secret := filepath.Join(tree(t, map[string]string{"secret.txt": "hunter2\n"}), "secret.txt")
	dir := tree(t, map[string]string{"requirements.txt": "-r link\n"})
	if err := os.Symlink(secret, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, out := within(t, "scan", "--json", "--quiet", "--sysroot", "", "--db", localDB(t), "--root", dir); strings.Contains(out, "hunter2") {
		t.Errorf("the secret is in the report\n%s", out)
	}
}

// A5: root never reads a database that another account can write.
func TestRootDatabaseOfAnotherAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := tree(t, map[string]string{"package-lock.json": lockNew})
	for name, change := range map[string]func(db string) error{
		"directory": func(db string) error { return os.Chown(db, 65534, 65534) },
		"archive": func(db string) error {
			return os.Chown(filepath.Join(db, "osv-scalibr", "npm", "all.zip"), 65534, 65534)
		},
		"writable by all": func(db string) error {
			return os.Chmod(filepath.Join(db, "osv-scalibr", "npm", "all.zip"), 0o666) //nolint:gosec // the point of the test
		},
	} {
		db := localDB(t)
		if code, out := ask(t, lodashCVE, db, "--project", dir); code != ExitOK {
			t.Fatalf("reference: exit %d\n%s", code, out)
		}
		if err := change(db); err != nil {
			t.Fatal(err)
		}
		if code, out := ask(t, lodashCVE, db, "--project", dir); code != ExitUnknown {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
		if code, _, errs := runT(t, testEnv(), "db", "update", "--db", db, "--ecosystems", "npm"); code == ExitOK || !strings.Contains(errs, "account") {
			t.Errorf("%s: db update, exit %d\n%s", name, code, errs)
		}
	}
}

// The second site of the server, that this account may not read.
func TestAffectedForbiddenSite(t *testing.T) {
	db := localDB(t)
	dir := tree(t, map[string]string{"a/index.php": "", "a/package-lock.json": lockNew, "b/index.php": "", "b/package-lock.json": lockOld})
	b := filepath.Join(dir, "b")
	e := testEnv()
	e.nginx = []string{tree(t, map[string]string{"nginx.conf": "server {\n  root " + filepath.Join(dir, "a") + ";\n}\nserver {\n  root " + b + ";\n}\n"})}
	forbid(t, b)
	if code, out, _ := runT(t, e, "affected", lodashCVE, "--db", db, "--sysroot", ""); code != ExitUnknown || !strings.Contains(out, b) {
		t.Errorf("exit %d\n%s", code, out)
	}
}
