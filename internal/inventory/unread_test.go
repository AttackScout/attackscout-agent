package inventory

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, s := range files {
		f := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func has(l *disk.Log, file, code, eco string) bool {
	for _, u := range l.List() {
		if filepath.Base(u.Path) == file && u.Code == code && u.Ecosystem == eco {
			return true
		}
	}
	return false
}

func TestLockfilesUnread(t *testing.T) {
	const pin = "flask==3.0.0\n"
	for name, c := range map[string]struct {
		files           map[string]string
		file, code, eco string // code "": nothing to report
	}{
		"npm damaged":           {map[string]string{"package-lock.json": "{"}, "package-lock.json", disk.Damaged, ""},
		"composer damaged":      {map[string]string{"composer.lock": `{"packages":[`}, "composer.lock", disk.Damaged, ""},
		"poetry damaged":        {map[string]string{"poetry.lock": "[[package]]\nname = \"a"}, "poetry.lock", disk.Damaged, ""},
		"pnpm cut":              {map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  a@1.0.0: {}"}, "pnpm-lock.yaml", disk.Damaged, ""},
		"bundler cut":           {map[string]string{"Gemfile.lock": "GEM\n  specs:\n    rack (2.2.3)\n    rai"}, "Gemfile.lock", disk.Damaged, ""},
		"bundler entry":         {map[string]string{"Gemfile.lock": "GEM\n  specs:\n    rack\n"}, "Gemfile.lock", disk.Skipped, EcoRubyGems},
		"go.sum cut":            {map[string]string{"go.sum": "a v1.0.0 h1:x\nb v1"}, "go.sum", disk.Damaged, ""},
		"go.sum line":           {map[string]string{"go.sum": "a v1.0.0 h1:x\nb v1\n"}, "go.sum", disk.Damaged, ""},
		"pom":                   {map[string]string{"pom.xml": "<project></project>"}, "pom.xml", disk.DirectOnly, EcoMaven},
		"csproj":                {map[string]string{"a.csproj": "<Project></Project>"}, "a.csproj", disk.DirectOnly, EcoNuGet},
		"csproj and its lock":   {map[string]string{"a.csproj": "<Project></Project>", "packages.lock.json": `{"version":1,"dependencies":{}}`}, "", "", ""},
		"pip pinned":            {map[string]string{"requirements.txt": "# x\n--index-url https://x\n" + pin + "a[b]==1.0 ; python_version < '3' # y\nc==1 \\\n    --hash=sha256:00\n"}, "", "", ""},
		"pip not pinned":        {map[string]string{"requirements.txt": pin + "requests>=2\n"}, "requirements.txt", disk.DirectOnly, EcoPyPI},
		"pip from git":          {map[string]string{"requirements.txt": pin + "-e git+https://example.org/a#egg=a\n"}, "requirements.txt", disk.DirectOnly, EcoPyPI},
		"pip include":           {map[string]string{"requirements.txt": pin + "-r other.txt\n"}, "requirements.txt", disk.Skipped, EcoPyPI},
		"pip include, read":     {map[string]string{"requirements.txt": pin + "-r other.txt\n", "other.txt": "a==1\n"}, "", "", ""},
		"composer packages":     {map[string]string{"plugin/vendor/composer/installed.json": "{}"}, "vendor", disk.NoLockfile, EcoPackagist},
		"npm packages":          {map[string]string{"node_modules/a/package.json": "{}"}, "node_modules", disk.NoLockfile, EcoNPM},
		"npm cache only":        {map[string]string{"node_modules/.cache/a": "{}"}, "", "", ""},
		"npm workspace":         {map[string]string{"yarn.lock": "# yarn lockfile v1\n", "package.json": `{"workspaces":["apps/*"]}`, "apps/web/node_modules/a/package.json": "{}"}, "", "", ""},
		"pnpm workspace":        {map[string]string{"yarn.lock": "# yarn lockfile v1\n", "pnpm-workspace.yaml": "packages: [apps/*]", "apps/web/node_modules/a/package.json": "{}"}, "", "", ""},
		"yarn, not a workspace": {map[string]string{"yarn.lock": "# yarn lockfile v1\n", "package.json": "{}", "node_modules/b/package.json": "{}", "admin/node_modules/a/package.json": "{}"}, "node_modules", disk.NoLockfile, EcoNPM},
		"npm, not a workspace":  {map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"x"},"apps/web":{"version":"1.0.0"}}}`, "apps/web/node_modules/a/package.json": "{}", "old/node_modules/a/package.json": "{}"}, "node_modules", disk.NoLockfile, EcoNPM},
		"npm, a workspace":      {map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"x"},"apps/web":{"version":"1.0.0"}}}`, "apps/web/node_modules/a/package.json": "{}"}, "", "", ""},
		"composer, a module":    {map[string]string{"composer.lock": `{"packages":[]}`, "vendor/composer/installed.json": "{}", "modules/x/vendor/composer/installed.json": "{}"}, "vendor", disk.NoLockfile, EcoPackagist},
		"composer, installed":   {map[string]string{"app/composer.lock": `{"packages":[]}`, "app/vendor/composer/installed.json": "{}"}, "", "", ""},
		"bundler packages":      {map[string]string{"vendor/bundle/ruby/3.3.0/gems/rack-2.2.2/x": ""}, "vendor", disk.NoLockfile, EcoRubyGems},
		"python packages":       {map[string]string{"venv/lib/python3.11/site-packages/Django-3.2.0.dist-info/METADATA": ""}, "site-packages", disk.NoLockfile, EcoPyPI},
		"python tools only":     {map[string]string{"venv/lib/python3.11/site-packages/pip-23.0.dist-info/METADATA": ""}, "", "", ""},
		"python, all pinned":    {map[string]string{"requirements.txt": pin, "venv/lib/python3.11/site-packages/flask-3.0.0.dist-info/METADATA": "", "venv/lib/python3.11/site-packages/x/requirements.txt": "a>=1\n"}, "", "", ""},
		"java archive":          {map[string]string{"WEB-INF/lib/log4j-core-2.14.1.jar": ""}, "*.jar", disk.Unsupported, EcoMaven},
		"gradle wrapper":        {map[string]string{"gradle/wrapper/gradle-wrapper.jar": ""}, "", "", ""},
		".NET, published":       {map[string]string{"App.deps.json": "{}", "App.dll": ""}, "App.deps.json", disk.Unsupported, EcoNuGet},
		"ASP.NET site":          {map[string]string{"Bin/Newtonsoft.Json.dll": ""}, "Bin", disk.NoLockfile, EcoNuGet},
		"ASP.NET, listed":       {map[string]string{"packages.config": "<packages></packages>", "bin/Newtonsoft.Json.dll": ""}, "", "", ""},
		"package.json":          {map[string]string{"package.json": `{"dependencies":{"lodash":"4.17.20"}}`}, "package.json", disk.Manifest, EcoNPM},
		"package.json, broken":  {map[string]string{"package.json": `{"dependencies":`}, "package.json", disk.Manifest, EcoNPM},
		"package.json, dev":     {map[string]string{"package.json": `{"type":"module","devDependencies":{"eslint":"9"}}`}, "", "", ""},
		"package.json, locked":  {map[string]string{"yarn.lock": "# yarn lockfile v1\n", "examples/a/package.json": `{"dependencies":{"lodash":"4.17.20"}}`}, "", "", ""},
		"composer.json":         {map[string]string{"composer.json": `{"require":{"php":">=8.1","acme/a":"^1"}}`}, "composer.json", disk.Manifest, EcoPackagist},
		"composer.json, PHP":    {map[string]string{"composer.json": `{"require":{"php":">=8.1","ext-json":"*"}}`}, "", "", ""},
		"composer.json, theme":  {map[string]string{"wp-content/themes/a/composer.json": `{"require":{"acme/a":"^1"}}`}, "", "", ""},
		"composer.json, cut":    {map[string]string{"composer.json": `{"require":`}, "composer.json", disk.Manifest, EcoPackagist},
		"pyproject and uv":      {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"a\"]\n", "uv.lock": ""}, "uv.lock", disk.Unsupported, EcoPyPI},
		"Gemfile":               {map[string]string{"Gemfile": "source 'https://rubygems.org'\ngem 'rack', '2.2.2'\n"}, "Gemfile", disk.Manifest, EcoRubyGems},
		"Pipfile":               {map[string]string{"Pipfile": "[packages]\ndjango = \"*\"\n"}, "Pipfile", disk.Manifest, EcoPyPI},
		"pyproject":             {map[string]string{"pyproject.toml": "[project]\nname = \"x\"\ndependencies = [\n  \"django==3.2.0\",\n]\n"}, "pyproject.toml", disk.Manifest, EcoPyPI},
		"pyproject, poetry":     {map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.12\"\ndjango = \"3.2.0\"\n"}, "pyproject.toml", disk.Manifest, EcoPyPI},
		"pyproject, none":       {map[string]string{"pyproject.toml": "[project]\ndependencies = []\n\n[tool.poetry.dependencies]\npython = \"^3.12\"\n\n[tool.black]\nline-length = 99\n"}, "", "", ""},
		"setup.py":              {map[string]string{"setup.py": "setup(name='x', install_requires=['django==3.2.0'])\n"}, "setup.py", disk.Manifest, EcoPyPI},
		"setup.py, none":        {map[string]string{"setup.py": "setup(name='x', install_requires=[])\n"}, "", "", ""},
		"uv":                    {map[string]string{"uv.lock": ""}, "uv.lock", disk.Unsupported, EcoPyPI},
		"gradle":                {map[string]string{"build.gradle.kts": ""}, "build.gradle.kts", disk.Unsupported, EcoMaven},
	} {
		log := &disk.Log{}
		Lockfiles(project(t, c.files), log)
		if c.code == "" && log.Len() > 0 || c.code != "" && !has(log, c.file, c.code, c.eco) {
			t.Errorf("%s: %+v", name, log.List())
		}
	}
}

// A package that npm wrote without "resolved" was taken for a part of the
// project, and none of its CVEs was reported.
func TestNPMWithoutResolved(t *testing.T) {
	dir := project(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"x"},
"node_modules/lodash":{"version":"4.17.20"},
"node_modules/a/node_modules/@s/b":{"version":"1.0.0","inBundle":true},
"node_modules/tar":{"version":"2.0.0","resolved":"file:../tar.tgz"},
"packages/@me/lib":{"version":"3.0.0"},"packages/named":{"name":"other","version":"4.0.0"}}}`,
		"old/package-lock.json": `{"lockfileVersion":1,"dependencies":{"minimist":{"version":"1.2.0"},"here":{"version":"file:here"}}}`})
	log := &disk.Log{}
	cs := Lockfiles(dir, log)
	for name, want := range map[string]bool{"lodash": false, "@s/b": false, "minimist": false, "tar": true, "@me/lib": true, "other": true} {
		c := find(cs, name)
		if c == nil {
			t.Errorf("%s is missing", name)
			continue
		}
		if got := local(c.Raw); got != want {
			t.Errorf("%s: local %v", name, got)
		}
	}
	if find(cs, "here") != nil || log.Len() > 0 {
		t.Errorf("%+v", log.List())
	}
}

// The tools that built a theme of WordPress are in its lockfile, not on the
// server.
func TestWordPressThemeTools(t *testing.T) {
	const lock = `{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/svgo":{"version":"4.0.0","dev":true},
"node_modules/lodash":{"version":"4.17.20"},"node_modules/a":{"version":"1.0.0","dev":true},"node_modules/lodash/node_modules/a":{"version":"1.0.0"}}}`
	for name, c := range map[string]struct {
		dir, more string
		svgo      bool
	}{
		"theme":            {"wp-content/themes/t/", "x", false},
		"theme, installed": {"wp-content/themes/t/", "wp-content/themes/t/node_modules/svgo/package.json", true},
		"project":          {"", "x", true},
	} {
		cs := Lockfiles(project(t, map[string]string{c.dir + "package-lock.json": lock, c.more: "{}"}), nil)
		if find(cs, "lodash") == nil || find(cs, "a") == nil || (find(cs, "svgo") != nil) != c.svgo {
			t.Errorf("%s: %+v", name, cs)
		}
	}
}

func TestVersionNotKnown(t *testing.T) {
	cs := Lockfiles(project(t, map[string]string{
		"pom.xml": `<project><dependencies><dependency><groupId>org.a</groupId><artifactId>b</artifactId></dependency></dependencies></project>`,
	}), nil)
	if c := find(cs, "org.a:b"); c == nil || c.Version != "" || c.Exact || c.Pkg().PURLType != "maven" {
		t.Errorf("%+v", cs)
	}
}

type slowExtractor struct {
	filesystem.Extractor
	do func(ctx context.Context) (string, error)
}

func (s slowExtractor) Extract(ctx context.Context, _ *filesystem.ScanInput) (inv scalibrinv.Inventory, err error) {
	_, err = s.do(ctx)
	return inv, err
}

func TestExtractLimits(t *testing.T) {
	stuck := make(chan struct{})
	defer close(stuck)
	_, _, err := extract(slowExtractor{do: func(context.Context) (string, error) { <-stuck; return "", nil }}, nil, 20*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
	_, _, err = extract(slowExtractor{do: func(context.Context) (string, error) { panic("index out of range") }}, nil, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "index out of range") {
		t.Error(err)
	}
	// the limit of one file, then the one of the directory
	dir := project(t, map[string]string{"a/package-lock.json": "{}", "b/package-lock.json": "{}"})
	defer func(f, d time.Duration) { fileTime, treeTime = f, d }(fileTime, treeTime)
	for _, set := range []func(){func() { fileTime = 0 }, func() { treeTime = 0 }} {
		fileTime, treeTime = time.Minute, time.Minute
		set()
		log := &disk.Log{}
		Lockfiles(dir, log)
		if log.Len() == 0 || log.List()[0].Code != disk.Timeout {
			t.Errorf("%+v", log.List())
		}
	}
	if s := firstLine(strings.Repeat("x", 300) + "\ny"); len(s) != 203 {
		t.Error(s)
	}
}

func TestCommandWithoutVersion(t *testing.T) {
	log := &disk.Log{}
	run := watched(func(name string, _ ...string) (string, error) {
		switch name {
		case "php":
			return "", context.DeadlineExceeded
		case "httpd":
			return "Apache/2.4.62", errors.New("exit status 1")
		case "node":
			return "", &exec.Error{Name: "node", Err: exec.ErrNotFound}
		}
		return "", errors.New("exit status 1")
	}, log)
	for _, c := range []string{"php", "httpd", "node", "reg"} {
		_, _ = run(c, "-v")
	}
	if log.Len() != 1 || log.List()[0].Path != "php -v" || log.List()[0].Code != disk.Command {
		t.Errorf("%+v", log.List())
	}
}

func TestSystemPackagesUnread(t *testing.T) {
	const (
		release = "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian 12\"\n"
		first   = "Package: a\nStatus: install ok installed\nVersion: 1\n\n"
	)
	for name, c := range map[string]struct {
		files map[string]string
		code  string
	}{
		"complete":          {map[string]string{"var/lib/dpkg/status": first}, ""},
		"never installed":   {map[string]string{"var/lib/dpkg/status": first + "Package: b\nStatus: unknown ok not-installed\n\n"}, ""},
		"cut in a line":     {map[string]string{"var/lib/dpkg/status": first + "Package: b\nStat"}, disk.Damaged},
		"cut after a line":  {map[string]string{"var/lib/dpkg/status": first + "Package: b\nStatus: install ok installed\n"}, disk.Damaged},
		"apk, cut":          {map[string]string{"lib/apk/db/installed": "C:Q1\nP:musl\n"}, disk.Damaged},
		"rpm, not a base":   {map[string]string{"var/lib/rpm/rpmdb.sqlite": "x"}, disk.Damaged},
		"rpm, not a file":   {map[string]string{"var/lib/rpm/rpmdb.sqlite/x": "x"}, disk.NotRegular},
		"dpkg, wrong field": {map[string]string{"var/lib/dpkg/status": "Package: a\nStatus: ok\nVersion: 1\n\n"}, disk.Damaged},
	} {
		c.files["etc/os-release"] = release
		log := &disk.Log{}
		_, complete := SystemPackages(project(t, c.files), log)
		if complete != (c.code == "") || c.code == "" && log.Len() > 0 || c.code != "" && log.List()[0].Code != c.code {
			t.Errorf("%s: %v %+v", name, complete, log.List())
		}
		r := Collect(Options{SysRoot: project(t, c.files)})
		if (r.Unread != "") != (c.code != "") || len(r.Missing) != log.Len() {
			t.Errorf("%s: %q %+v", name, r.Unread, r.Missing)
		}
	}
	log := &disk.Log{}
	if _, complete := SystemPackages(filepath.Join(t.TempDir(), "no"), log); complete || log.Len() != 1 {
		t.Errorf("%+v", log.List())
	}
}
