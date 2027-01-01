package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/vulns"
)

// What could not be read is never a reassuring answer. Until 0.3.2, a lockfile
// cut short, a mistyped --project or a forbidden directory gave "not affected"
// and "pass".

const (
	lodashCVE = "CVE-2021-23337"
	lockOld   = `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.20"}}}` + "\n"
	lockNew   = `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.21"}}}` + "\n"
)

// tree writes files under a new directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, s := range files {
		put(t, filepath.Join(dir, filepath.FromSlash(p)), s)
	}
	return dir
}

func put(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ask runs "affected" on one project and returns the exit code and the answer.
func ask(t *testing.T, cve, db string, args ...string) (int, string) {
	t.Helper()
	code, out, _ := runT(t, testEnv(), append([]string{"affected", cve, "--db", db, "--sysroot", ""}, args...)...)
	return code, out
}

func TestAffectedReference(t *testing.T) {
	db := localDB(t)
	if code, out := ask(t, lodashCVE, db, "--project", tree(t, map[string]string{"package-lock.json": lockOld})); code != ExitFindings {
		t.Errorf("affected: exit %d\n%s", code, out)
	}
	if code, out := ask(t, lodashCVE, db, "--project", tree(t, map[string]string{"package-lock.json": lockNew})); code != ExitOK {
		t.Errorf("fixed version: exit %d\n%s", code, out)
	}
}

func TestAffectedUnread(t *testing.T) {
	db := localDB(t)
	deep := strings.Repeat("d/", 9)
	for name, c := range map[string]struct {
		files map[string]string
		sub   string // project directory, under the tree
		want  int
		says  string
	}{
		"cut short":          {files: map[string]string{"package-lock.json": lockOld[:70]}, want: ExitUnknown, says: "package-lock.json"},
		"empty":              {files: map[string]string{"package-lock.json": ""}, want: ExitUnknown, says: "package-lock.json"},
		"nine levels":        {files: map[string]string{deep + "package-lock.json": lockOld}, want: ExitFindings, says: "lodash 4.17.20"},
		"seventy levels":     {files: map[string]string{strings.Repeat("d/", 70) + "package-lock.json": lockOld}, want: ExitUnknown, says: "levels"},
		"mistyped":           {files: map[string]string{"package-lock.json": lockOld}, sub: "missing", want: ExitUnknown, says: "missing"},
		"a file":             {files: map[string]string{"package-lock.json": lockOld}, sub: "package-lock.json", want: ExitUnknown, says: "package-lock.json"},
		"another one cut":    {files: map[string]string{"a/package-lock.json": lockNew, "b/package-lock.json": lockOld[:70]}, want: ExitUnknown, says: "package-lock.json"},
		"no lockfile":        {files: map[string]string{"package.json": "{}", "node_modules/lodash/package.json": `{"name":"lodash","version":"4.17.20"}`}, want: ExitUnknown, says: "node_modules"},
		"other format":       {files: map[string]string{"bun.lock": `{"packages":{"lodash":["lodash@4.17.20"]}}`}, want: ExitUnknown, says: "bun.lock"},
		"yarn cut":           {files: map[string]string{"yarn.lock": "# yarn lockfile v1\n\nleft-pad@^1:\n  version \"1.3.0\"\n\nlodash@^4.17.20:\n  vers"}, want: ExitUnknown, says: "yarn.lock"},
		"yarn cut at a line": {files: map[string]string{"yarn.lock": "# yarn lockfile v1\n\nleft-pad@^1:\n  version \"1.3.0\"\n\nlodash@^4.17.20:\n"}, want: ExitUnknown, says: "lodash"},
		"from git": {files: map[string]string{"package-lock.json": `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.20","resolved":"git+ssh://git@github.com/lodash/lodash.git#2da024c3b4f9947a48517639de7560457cd4ec6c"}}}`},
			want: ExitUnknown, says: "lodash"},
	} {
		if name == "seventy levels" && os.PathSeparator == '\\' {
			continue // longer than a path of Windows
		}
		dir := tree(t, c.files)
		code, out := ask(t, lodashCVE, db, "--project", filepath.Join(dir, c.sub))
		if code != c.want || !strings.Contains(out, c.says) {
			t.Errorf("%s: exit %d, want %d and %q\n%s", name, code, c.want, c.says, out)
		}
		if strings.Contains(out, "not affected") {
			t.Errorf("%s: says not affected\n%s", name, out)
		}
	}
	// nowhere to look for the package: the databases are not the problem
	if code, out := ask(t, lodashCVE, db); code != ExitUnknown || strings.Contains(out, "db update") || !strings.Contains(out, "--project") {
		t.Errorf("no directory: exit %d\n%s", code, out)
	}
}

// "affected CVE-..." alone, on a server: the tool finds the sites, and says
// "not affected" only for the languages that it met there.
func TestAffectedDetectedSites(t *testing.T) {
	db := localDB(t)
	put(t, vulns.ArchivePath(db, "Maven"), zipOf(t, map[string]string{
		"GHSA-jfh8-c2jp-5v3q.json": `{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"fixed":"2.15.0"}]}]}]}`}))
	for name, c := range map[string]struct {
		files map[string]string
		conf  []string // web roots
		cve   string
		want  int
		says  string
	}{
		"the project is above the web root": {map[string]string{"app/public/index.php": "", "app/package.json": "{}", "app/package-lock.json": lockOld}, []string{"app/public"}, lodashCVE, ExitFindings, "4.17.20"},
		"above, fixed":                      {map[string]string{"app/public/index.php": "", "app/package.json": "{}", "app/package-lock.json": lockNew}, []string{"app/public"}, lodashCVE, ExitOK, "4.17.21"},
		"the second site":                   {map[string]string{"a/index.php": "", "a/package-lock.json": lockNew, "b/index.php": "", "b/package-lock.json": lockOld}, []string{"a", "b"}, lodashCVE, ExitFindings, "4.17.20"},
		"another language":                  {map[string]string{"a/index.php": "", "a/package-lock.json": lockNew}, []string{"a"}, "CVE-2021-44228", ExitUnknown, "Maven"},
	} {
		dir := tree(t, c.files)
		conf := ""
		for _, r := range c.conf {
			conf += "server {\n  root \"" + filepath.ToSlash(filepath.Join(dir, r)) + "\";\n}\n"
		}
		e := testEnv()
		e.nginx = []string{tree(t, map[string]string{"nginx.conf": conf})}
		code, out, _ := runT(t, e, "affected", c.cve, "--db", db, "--sysroot", "")
		if code != c.want || !strings.Contains(out, c.says) {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, c.want, out)
		}
		// the other sites are not checked for exposed files: never "pass"
		_, out, _ = runT(t, e, "scan", "--db", db, "--sysroot", "", "--json", "--quiet")
		for _, id := range []string{"sensitive-files", "phpinfo", "wp-config"} {
			if st, _ := checkStatus(t, out, id); (st == "partial") != (len(c.conf) > 1) {
				t.Errorf("%s: %s is %s", name, id, st)
			}
		}
	}
	// the directory named by the user: nothing else to look at
	if code, out := ask(t, "CVE-2021-44228", db, "--project", tree(t, map[string]string{"package-lock.json": lockNew})); code != ExitOK {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func checkStatus(t *testing.T, out, id string) (status, note string) {
	t.Helper()
	var r struct {
		Checks []struct{ ID, Status, Note string }
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, c := range r.Checks {
		if c.ID == id {
			return c.Status, c.Note
		}
	}
	t.Fatalf("no check %s", id)
	return "", ""
}

func TestScanAbsentRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	code, out, errs := runT(t, testEnv(), "scan", "--json", "--quiet", "--sysroot", "", "--db", localDB(t), "--root", root)
	if code != ExitUnknown {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, id := range []string{"sensitive-files", "phpinfo", "permissions", "wp-config", "vulnerabilities"} {
		if st, note := checkStatus(t, out, id); st != "not_checked" || note == "" {
			t.Errorf("%s: %s (%s)", id, st, note)
		}
	}
	if !strings.Contains(errs, "absent") {
		t.Errorf("nothing on stderr: %q", errs)
	}
}

func TestScanCutLockfile(t *testing.T) {
	root := tree(t, map[string]string{"a/package-lock.json": lockNew, "b/package-lock.json": lockOld[:70]})
	args := []string{"scan", "--quiet", "--sysroot", "", "--db", localDB(t), "--root", root}
	_, out, _ := runT(t, testEnv(), append(args, "--json")...)
	if st, _ := checkStatus(t, out, "vulnerabilities"); st != "partial" {
		t.Errorf("status %s\n%s", st, out)
	}
	// A3: said in every format, in both languages
	for _, f := range []string{"text", "json", "markdown", "sarif"} {
		for _, lang := range []string{"en", "fr"} {
			_, out, _ := runT(t, testEnv(), append(args, "--format", f, "--lang", lang)...)
			if !strings.Contains(out, "package-lock.json") {
				t.Errorf("%s, %s: the file is not named\n%s", f, lang, out)
			}
		}
	}
}

// A5: without HOME, the database was read in /tmp/attackscout-agent, where any
// account of the machine can write.
func TestNoDatabaseInTemp(t *testing.T) {
	tmp := t.TempDir()
	for k, v := range map[string]string{"HOME": "", "XDG_CACHE_HOME": "", "LocalAppData": "", "TMPDIR": tmp, "TMP": tmp, "TEMP": tmp} {
		t.Setenv(k, v)
	}
	if err := os.Rename(localDB(t), filepath.Join(tmp, "attackscout-agent")); err != nil {
		t.Fatal(err)
	}
	dir := tree(t, map[string]string{"package-lock.json": lockNew})
	code, out, errs := runT(t, testEnv(), "affected", lodashCVE, "--sysroot", "", "--project", dir)
	if code != ExitUnknown {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

// The CVE of a library cannot be ruled out by a file that leaves packages out,
// unless the package is named there. The other CVEs are not concerned.
func TestAffectedPartialList(t *testing.T) {
	db := t.TempDir()
	put(t, vulns.ArchivePath(db, "Maven"), zipOf(t, map[string]string{
		"GHSA-jfh8-c2jp-5v3q.json": `{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"fixed":"2.15.0"}]}]}]}`}))
	put(t, vulns.ArchivePath(db, "npm"), string(npmZip(t)))
	pom := func(dep string) string {
		return `<project><modelVersion>4.0.0</modelVersion><dependencies><dependency>` + dep + `</dependency></dependencies></project>`
	}
	const log4j = `<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>`
	for name, c := range map[string]struct {
		pom, cve string
		want     int
		says     string
	}{
		"named, fixed":       {pom(log4j + "<version>2.17.1</version>"), "CVE-2021-44228", ExitOK, "2.17.1"},
		"named, old":         {pom(log4j + "<version>2.14.1</version>"), "CVE-2021-44228", ExitFindings, "2.14.1"},
		"named, no version":  {pom(log4j), "CVE-2021-44228", ExitUnknown, "log4j-core"},
		"named, property":    {pom(log4j + "<version>${log4j.version}</version>"), "CVE-2021-44228", ExitUnknown, "indirect"},
		"not named":          {pom("<groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>6.1.0</version>"), "CVE-2021-44228", ExitUnknown, "indirect"},
		"another language":   {pom("<groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>6.1.0</version>"), lodashCVE, ExitOK, "lodash"},
		"in another project": {pom(log4j + "<version>2.17.1</version>"), "CVE-2021-44228", ExitUnknown, "b"},
	} {
		dir := tree(t, map[string]string{"a/pom.xml": c.pom, "package-lock.json": lockNew})
		if name == "in another project" {
			put(t, filepath.Join(dir, "b", "pom.xml"), pom("<groupId>x</groupId><artifactId>y</artifactId><version>1</version>"))
		}
		for _, lang := range []string{"en", "fr"} {
			code, out := ask(t, c.cve, db, "--project", dir, "--lang", lang)
			if code != c.want || lang == "en" && !strings.Contains(out, c.says) || strings.Contains(out, "%!") {
				t.Errorf("%s: exit %d, want %d\n%s", name, code, c.want, out)
			}
		}
	}
	// the database of the language is missing: nothing says that the CVE does not
	// concern it
	dir := tree(t, map[string]string{"package-lock.json": lockNew, "uv.lock": "x"})
	if code, out := ask(t, lodashCVE, localDB(t), "--project", dir); code != ExitUnknown || !strings.Contains(out, "uv.lock") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// pip installs one version of a package: the one that requirements.txt sets.
func TestAffectedPinnedByPip(t *testing.T) {
	db := t.TempDir()
	put(t, vulns.ArchivePath(db, "PyPI"), zipOf(t, map[string]string{
		"GHSA-2gwj-7jmv-h26r.json": `{"id":"GHSA-2gwj-7jmv-h26r","aliases":["CVE-2022-28346"],"affected":[{"package":{"ecosystem":"PyPI","name":"django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.2.13"}]}]}]}`}))
	const pinned = "Django==5.2.9\nsqlparse==0.5.3\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  int
	}{
		"development file": {map[string]string{"requirements.txt": pinned, "requirements-dev.txt": "mypy\n-r requirements.txt\n"}, ExitOK},
		"names only":       {map[string]string{"requirements.txt": pinned, "base_requirements.txt": "django\nmypy\n"}, ExitOK},
		"not pinned":       {map[string]string{"requirements.txt": "sqlparse==0.5.3\n", "requirements-dev.txt": "django\n"}, ExitUnknown},
		"another project":  {map[string]string{"a/requirements.txt": pinned, "b/requirements.txt": "mypy\n"}, ExitUnknown},
		"old":              {map[string]string{"requirements.txt": "Django==3.2.0\n", "requirements-dev.txt": "mypy\n"}, ExitFindings},
	} {
		if code, out := ask(t, "CVE-2022-28346", db, "--project", tree(t, c.files)); code != c.want {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, c.want, out)
		}
	}
}

func zipOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, s := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// "diff" said "fixed" for what the new scan could not read, and the badge was
// green when no CVE was checked.
func TestDiffAndBadgeOfPartialReport(t *testing.T) {
	db := localDB(t)
	e := testEnv()
	e.goos = "windows" // the rights of the directories do not matter here
	dir := tree(t, map[string]string{"package-lock.json": lockOld})
	save := func(name string) string {
		out := filepath.Join(t.TempDir(), name)
		if code, _, errs := runT(t, e, "scan", "--quiet", "--sysroot", "", "--db", db, "--root", dir, "--format", "json", "--output", out); code != ExitOK {
			t.Fatal(errs)
		}
		return out
	}
	badge := func(report string) string {
		_, out, _ := runT(t, testEnv(), "badge", "--report", report)
		return out
	}
	before := save("before.json")
	put(t, filepath.Join(dir, "package-lock.json"), lockOld[:70])
	cut := save("cut.json")
	put(t, filepath.Join(dir, "package-lock.json"), lockNew)
	fixed := save("fixed.json")
	for _, format := range []string{"text", "markdown", "json"} {
		_, out, _ := runT(t, testEnv(), "diff", before, cut, "--format", format)
		if !strings.Contains(out, "0 fixed") && !strings.Contains(out, `"fixed": 0`) || !strings.Contains(strings.ToLower(out), "verified") {
			t.Errorf("%s: %s", format, out)
		}
	}
	if _, out, _ := runT(t, testEnv(), "diff", before, fixed); !strings.Contains(out, "1 fixed") {
		t.Error(out)
	}
	if out := badge(before); !strings.Contains(out, "1 high") {
		t.Error(out)
	}
	if out := badge(cut); !strings.Contains(out, "partial") {
		t.Error(out)
	}
	if out := badge(fixed); !strings.Contains(out, "44cc11") {
		t.Error(out)
	}
}

func TestScanSummaryCountsChecks(t *testing.T) {
	_, out, _ := runT(t, testEnv(), "scan", "--quiet", "--sysroot", "", "--db", t.TempDir())
	if !strings.Contains(out, "Checks: 0 complete, 0 partial, ") {
		t.Error(out)
	}
}

func TestNoHome(t *testing.T) {
	for _, k := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData"} {
		t.Setenv(k, "")
	}
	if os.Geteuid() == 0 {
		t.Skip("root has the cache directory of the system")
	}
	if code, _, errs := runT(t, testEnv(), "db", "update"); code != ExitUsage || !strings.Contains(errs, "--db") {
		t.Errorf("exit %d: %s", code, errs)
	}
	if _, _, errs := runT(t, testEnv(), "scan", "--quiet", "--sysroot", ""); !strings.Contains(errs, "--db") {
		t.Error(errs)
	}
}
