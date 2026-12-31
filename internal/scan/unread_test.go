package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

func put(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func statuses(r Report) map[string]Check {
	out := map[string]Check{}
	for _, c := range r.Checks {
		out[c.ID] = c
	}
	return out
}

func TestRunRootNotReadable(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "file"), "x")
	for _, root := range []string{filepath.Join(dir, "absent"), filepath.Join(dir, "file")} {
		r := Run(context.Background(), Options{Root: root, GOOS: "linux", Now: now, Matcher: fakeMatcher{vulns.Result{Mode: "offline"}}})
		st := statuses(r)
		for _, id := range []string{"sensitive-files", "phpinfo", "permissions", "wp-config", "vulnerabilities"} {
			if st[id].Status != NotChecked || st[id].Missing == 0 || st[id].Note.IsZero() {
				t.Errorf("%s, %s: %+v", root, id, st[id])
			}
		}
		if len(r.Missing) != 1 {
			t.Errorf("%+v", r.Missing)
		}
	}
}

// A system without a problem, and one file of the site that cannot be read.
func TestRunPartial(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "a", "package-lock.json"), `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}`)
	put(t, filepath.Join(root, "b", "package-lock.json"), "{")
	put(t, filepath.Join(root, "web.config"), "<configuration")
	m := fakeMatcher{vulns.Result{Mode: "offline", Checked: map[string]bool{"npm": true}}}
	r := Run(context.Background(), Options{Root: root, Nginx: filepath.Join(td, "nginx-hardened"), GOOS: "windows", Now: now, Matcher: m})
	st := statuses(r)
	if st["vulnerabilities"].Status != Partial || st["web-server"].Status != Partial || st["web-server"].Missing != 1 || st["sensitive-files"].Status != Pass {
		t.Errorf("%+v", st)
	}
	if len(r.Gaps) != 1 || r.Gaps[0].Code != vulns.GapUnread || len(r.Missing) != 2 {
		t.Errorf("%+v %+v", r.Gaps, r.Missing)
	}
}

func TestDeepSensitiveFile(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "1/2/3/4/5/6/7/8/9/10/11/12", ".env"), "X=1")
	if fs := CheckSensitive(root, nil); len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}

type brokenFS struct{ fstest.MapFS }

func (b brokenFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "private" {
		return nil, fs.ErrPermission
	}
	return b.MapFS.ReadDir(name)
}

func TestPermsUnread(t *testing.T) {
	m := fstest.MapFS{"private/x": {Mode: 0o600}, strings.Repeat("d/", maxDepth+3) + "x": {Mode: 0o666}}
	log := &disk.Log{}
	CheckPermsFS(brokenFS{m}, "/srv", log)
	got := map[string]bool{}
	for _, u := range log.List() {
		got[u.Code] = true
	}
	if !got[disk.Denied] || !got[disk.Depth] {
		t.Errorf("%+v", log.List())
	}
}

func TestUnknownVersionInEOLTable(t *testing.T) {
	run := func(out map[string]string) Check {
		return statuses(Run(context.Background(), Options{GOOS: "linux", Now: now, Exec: func(name string, _ ...string) (string, error) {
			if s, ok := out[name]; ok {
				return s, nil
			}
			return "", os.ErrNotExist
		}}))["end-of-life"]
	}
	if c := run(map[string]string{"php": "PHP 99.1.2 (cli)"}); c.Status != NotChecked {
		t.Errorf("%+v", c)
	}
	if c := run(map[string]string{"php": "PHP 99.1.2 (cli)", "node": "v24.99.0"}); c.Status != Partial {
		t.Errorf("%+v", c)
	}
}

func TestWPConfigUnread(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "wp-config.php"), strings.Repeat("x", disk.SmallSize+1))
	c := statuses(Run(context.Background(), Options{Root: root, GOOS: "linux", Now: now}))["wp-config"]
	if c.Status != NotChecked || c.Missing != 1 {
		t.Errorf("%+v", c)
	}
}

// A chain whose first certificate is damaged looked valid: the second one was
// taken for the certificate of the site.
func TestCertDamaged(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(writeCert(t, dir, "ca", now.AddDate(1, 0, 0), key, &key.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"first":  "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" + string(good),
		"second": string(good) + "-----BEGIN CERTIFICATE-----\nAAAA\n",
	} {
		p := filepath.Join(dir, name)
		put(t, p, s)
		if got := byID(CheckCerts([]string{p}, now)); len(got["cert-unreadable"]) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestVersionlessComponent(t *testing.T) {
	cs := []inventory.Component{{Kind: inventory.KindDependency, Name: "flask", Ecosystem: "PyPI", Package: "flask"}}
	r := CheckVulns(context.Background(), cs, vulns.Offline{Dir: t.TempDir(), Now: time.Now()})
	if r.Status == Pass || r.Items[0].CVE != vulns.StateNotChecked {
		t.Errorf("%+v", r)
	}
}
