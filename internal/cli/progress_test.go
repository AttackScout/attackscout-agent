package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scanArgs(t *testing.T, extra ...string) []string {
	return append([]string{"scan", "--root", filepath.Join(td, "wordpress"), "--project", filepath.Join(td, "project"),
		"--nginx", filepath.Join(td, "nginx"), "--db", localDB(t), "--format", "json"}, extra...)
}

func TestProgressOnStderrOnly(t *testing.T) {
	_, quietOut, quietErr := runT(t, testEnv(), scanArgs(t, "--quiet")...)
	code, out, errs := runT(t, testEnv(), scanArgs(t)...)
	if code != ExitOK {
		t.Fatalf("code %d: %s", code, errs)
	}
	if quietErr != "" {
		t.Errorf("--quiet wrote on stderr: %q", quietErr)
	}
	if out != quietOut {
		t.Error("the progress changed stdout")
	}
	for _, want := range []string{"project 1/2", "project 2/2", "matching CVEs", "Scanned 2 projects", "packages in"} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr misses %q:\n%s", want, errs)
		}
	}
	if strings.Contains(errs, "  read ") {
		t.Error("files listed without --verbose")
	}
	_, _, verr := runT(t, testEnv(), scanArgs(t, "--verbose")...)
	if !strings.Contains(verr, "  read ") || !strings.Contains(verr, "wp-includes") {
		t.Errorf("--verbose does not list the files read:\n%s", verr)
	}
	if code, _, _ := runT(t, testEnv(), scanArgs(t, "--quiet", "--verbose")...); code != ExitUsage {
		t.Errorf("--quiet --verbose: code %d", code)
	}
}

func TestProgressSummary(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var b bytes.Buffer
	p := newProgress(&b, false, false, func() time.Time { now = now.Add(time.Second); return now })
	p.step("project", 1, 1, "/srv/a")
	p.step("file", 0, 0, "/srv/a/composer.lock")
	p.step("file", 0, 0, "/srv/a/package-lock.json")
	p.summary(7)
	if !strings.Contains(b.String(), "Scanned 1 projects, 2 files, 7 packages in ") || strings.Contains(b.String(), "composer.lock") {
		t.Errorf("%q", b.String())
	}
}
