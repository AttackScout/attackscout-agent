package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCIIntegrations checks the files of the CI integrations against the
// command line: same flags, same version, valid JSON for Azure DevOps.
func TestCIIntegrations(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.FromSlash(p))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, p := range []string{"action.yml", "ci/gitlab/attackscout-agent.gitlab-ci.yml", "ci/azure-devops/attackscout-agent.yml",
		"ci/azure-devops/extension/tasks/AttackScoutAgentV0/index.js"} {
		s := read(p)
		if p == "action.yml" {
			// its scripts are next to it, and the ones of the other action are the same
			for _, script := range []string{"ci/github/db-update.sh", "ci/github/scan.sh"} {
				if !strings.Contains(s, "${GITHUB_ACTION_PATH}/"+script) {
					t.Errorf("%s does not run %s", p, script)
				}
				s += read(script)
			}
		}
		for _, flag := range []string{"--fail-on", "--no-audit-link", "db", "update"} {
			if !strings.Contains(s, flag) {
				t.Errorf("%s does not use %s", p, flag)
			}
		}
		if !strings.Contains(s, "sarif") {
			t.Errorf("%s writes no SARIF report", p)
		}
	}
	// the packages of the CI machine are not the ones of the project
	for _, p := range []string{"ci/github/db-update.sh", "ci/github/scan.sh", "ci/gitlab/attackscout-agent.gitlab-ci.yml", "ci/azure-devops/attackscout-agent.yml"} {
		if strings.Contains(p, "db-update") != strings.Contains(read(p), "missing()") || !strings.Contains(p, "scan.sh") && !strings.Contains(read(p), "could not download") {
			t.Errorf("%s goes on without the vulnerability data", p)
		}
		for _, line := range strings.Split(read(p), "\n") {
			if strings.Contains(line, "attackscout-agent scan ") && !strings.Contains(line, `scan --repository --sysroot "" `) && !strings.Contains(line, `scan ${repository} --sysroot "" `) {
				t.Errorf("%s scans the packages of the CI machine: %s", p, strings.TrimSpace(line))
			}
			if strings.Contains(line, "attackscout-agent db update") && !strings.Contains(line, "--ecosystems") {
				t.Errorf("%s downloads the database of the CI machine: %s", p, strings.TrimSpace(line))
			}
		}
	}
	if s := read("ci/azure-devops/extension/tasks/AttackScoutAgentV0/index.js"); !strings.Contains(s, `[...repository(bin), "--sysroot", "", "--root"`) {
		t.Error("the Azure DevOps task scans the packages of the CI machine")
	}
	for _, line := range strings.Split(read("action.yml"), "\n") {
		if desc, ok := strings.CutPrefix(line, "description: "); ok {
			if n := len([]rune(strings.TrimSpace(desc))); n > 125 {
				t.Errorf("action.yml description is %d characters, the Marketplace limit is 125", n)
			}
			break
		}
	}
	if !strings.Contains(read("action.yml"), "github/codeql-action/upload-sarif") {
		t.Error("action.yml must upload the SARIF report")
	}
	for _, p := range []string{"ci/azure-devops/extension/vss-extension.json", "ci/azure-devops/extension/tasks/AttackScoutAgentV0/task.json"} {
		var v map[string]any
		if err := json.Unmarshal([]byte(read(p)), &v); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// every template names the version of the last CHANGELOG entry
	version := changelogVersion(t, read("CHANGELOG.md"))
	for _, p := range []string{"ci/gitlab/attackscout-agent.gitlab-ci.yml", "ci/azure-devops/attackscout-agent.yml",
		"ci/azure-devops/extension/vss-extension.json", "ci/azure-devops/extension/tasks/AttackScoutAgentV0/index.js",
		"ci/azure-devops/extension/tasks/AttackScoutAgentV0/task.json", "README.md", "README.fr.md",
		"docs/github-actions.md", "docs/gitlab-ci.md", "docs/install.md"} {
		if !strings.Contains(read(p), version) {
			t.Errorf("%s does not name version %s", p, version)
		}
	}
}

// changelogVersion returns the version of the first "## [x.y.z] - date" title
// (Keep a Changelog), skipping "## [Unreleased]".
func changelogVersion(t *testing.T, changelog string) string {
	t.Helper()
	for _, line := range strings.Split(changelog, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "## "); ok {
			v, _, _ := strings.Cut(rest, " ")
			if v = strings.Trim(v, "[]"); v != "" && v != "Unreleased" {
				return v
			}
		}
	}
	t.Fatal("no version in CHANGELOG.md")
	return ""
}

// TestBuildVersions: what is published is built with one version of Go, the one
// of .go-version, and the image stands on one release of Alpine. 0.3.2 was
// built with a Go nine corrections behind, on an Alpine that had reached its end
// of life.
func TestBuildVersions(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.FromSlash(p))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	version := strings.TrimSpace(read(".go-version"))
	docker := read("Dockerfile")
	if !strings.Contains(docker, "ARG GO_VERSION="+version+"\n") {
		t.Errorf("the Dockerfile does not use Go %s", version)
	}
	images := regexp.MustCompile(`alpine:?(\d+\.\d+)`).FindAllStringSubmatch(docker, -1)
	if len(images) != 2 || images[0][1] != images[1][1] {
		t.Errorf("two releases of Alpine, or none: %q", images)
	}
	for _, p := range []string{".github/workflows/release.yml", ".github/workflows/pypi.yml"} {
		if s := read(p); !strings.Contains(s, "go-version-file: .go-version") || strings.Contains(s, "go-version-file: go.mod") {
			t.Errorf("%s does not build with the version of .go-version", p)
		}
	}
}
