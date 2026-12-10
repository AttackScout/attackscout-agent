package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

const initUsage = `usage: attackscout-agent init github|gitlab [--dir DIR] [--force] [--stdout]

Writes a ready-to-use CI file that runs attackscout-agent on every push, every
pull request (merge request) and every Monday:
  github   .github/workflows/attackscout-agent.yml: SARIF in the Security tab,
           job summary and one pull request comment, fails on high findings
  gitlab   .gitlab-ci.yml that includes the attackscout-agent job
  --dir DIR   repository root (default: the current directory)
  --force     overwrite an existing file
  --stdout    print the file instead of writing it
Nothing is sent: the file is written from a template inside the binary.
`

var semver = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// ciRef returns the git reference of this version: "v0.3.0", or "main" for
// a development build.
func ciRef(v string) string {
	if semver.MatchString(v) {
		return "v" + v
	}
	return "main"
}

const githubWorkflow = `# attackscout-agent: CVEs (CISA KEV, EPSS), end of life, exposed files and
# web server configuration, checked from the inside on every push and pull
# request, and every Monday for the CVEs published since.
# Docs: https://github.com/AttackScout/attackscout-agent/blob/main/docs/github-actions.md
name: AttackScout agent

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 6 * * 1"

permissions:
  contents: read
  security-events: write # SARIF in the Security tab
  pull-requests: write # one comment per pull request, updated in place

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AttackScout/attackscout-agent@%s
        with:
          fail-on: high
`

const gitlabCI = `# attackscout-agent: CVEs (CISA KEV, EPSS), end of life, exposed files and
# web server configuration, checked from the inside. Add a weekly schedule in
# CI/CD > Schedules for the CVEs published since the last push.
# Docs: https://github.com/AttackScout/attackscout-agent/blob/main/docs/gitlab-ci.md
include:
  - remote: https://raw.githubusercontent.com/AttackScout/attackscout-agent/%s/ci/gitlab/attackscout-agent.gitlab-ci.yml

attackscout-agent:
  variables:
    ATTACKSCOUT_FAIL_ON: high
`

// ciTemplate returns the path and the content of the CI file of a platform.
func ciTemplate(platform, ver string) (string, string, bool) {
	switch platform {
	case "github":
		return filepath.Join(".github", "workflows", "attackscout-agent.yml"), fmt.Sprintf(githubWorkflow, ciRef(ver)), true
	case "gitlab":
		return ".gitlab-ci.yml", fmt.Sprintf(gitlabCI, ciRef(ver)), true
	}
	return "", "", false
}

// runInit writes the CI file of a platform.
func runInit(args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "")
	force := fs.Bool("force", false, "")
	toStdout := fs.Bool("stdout", false, "")
	fs.Usage = func() {}
	// The platform may come before or after the flags.
	var platforms []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				_, _ = fmt.Fprint(stdout, initUsage)
				return ExitOK
			}
			_, _ = fmt.Fprint(stderr, initUsage)
			return ExitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		platforms = append(platforms, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(platforms) != 1 {
		_, _ = fmt.Fprint(stderr, initUsage)
		return ExitUsage
	}
	rel, content, ok := ciTemplate(platforms[0], version())
	if !ok {
		_, _ = fmt.Fprintf(stderr, "unknown platform %q (github, gitlab)\n\n%s", platforms[0], initUsage)
		return ExitUsage
	}
	if *toStdout {
		_, _ = io.WriteString(stdout, content)
		return ExitOK
	}
	root := *dir
	if root == "" {
		wd, err := e.getwd()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return ExitUsage
		}
		root = wd
	}
	path := filepath.Join(root, rel)
	if _, err := os.Stat(path); err == nil && !*force {
		_, _ = fmt.Fprintf(stderr, "%s already exists: add --force to overwrite it, or --stdout to print the template\n", path)
		return ExitUsage
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s\n", path)
	if platforms[0] == "github" {
		_, _ = fmt.Fprintln(stdout, "commit it and push: the scan runs on the next push and pull request.")
		_, _ = fmt.Fprintln(stdout, "README badge: attackscout-agent badge")
	} else {
		_, _ = fmt.Fprintln(stdout, "commit it and push, then add a weekly schedule in CI/CD > Schedules.")
	}
	return ExitOK
}
