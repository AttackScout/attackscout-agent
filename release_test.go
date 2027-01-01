package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Nothing leaves before the signature: neither the image, nor the wheels, nor
// Homebrew, nor Scoop.
func TestChannelsWaitForTheSignature(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.FromSlash(p))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(data), "\r\n", "\n")
	}
	const published = "  release:\n    types: [published]\n"
	const gate = `sh scripts/check-release.sh "${GITHUB_REF_NAME}"`
	for _, c := range []struct{ file, condition string }{
		{"channels.yml", ""},
		{"docker.yml", "needs: test\n    if: github.event_name == 'release'"},
		{"pypi.yml", "needs: [build, signed]\n    if: github.event_name == 'release'"},
	} {
		s := read(".github/workflows/" + c.file)
		if !strings.Contains(s, published) || !strings.Contains(s, gate) || !strings.Contains(s, c.condition) {
			t.Errorf("%s publishes without waiting for the signature", c.file)
		}
	}
	if s := read(".github/workflows/channels.yml"); strings.Contains(s, "push:") || strings.Index(s, gate) > strings.Index(s, "publish-channel.sh") {
		t.Error("channels.yml: the gate must come first, and only for a release")
	}
	docker := read(".github/workflows/docker.yml")
	order := []string{gate, "push-by-digest=true", "actions/attest@", "publish-image.sh tag"}
	for i := 1; i < len(order); i++ {
		if a, b := strings.Index(docker, order[i-1]), strings.Index(docker, order[i]); a < 0 || b < a {
			t.Errorf("docker.yml: %s must come after %s", order[i], order[i-1])
		}
	}
	if regexp.MustCompile(`(?m)^ +push: true`).MatchString(docker) {
		t.Error("docker.yml pushes a tag before the signature")
	}
	if s := read(".github/workflows/release.yml"); strings.Contains(s, "secrets.HOMEBREW") || strings.Contains(s, "secrets.SCOOP") || strings.Contains(s, "secrets.AUR") || strings.Contains(s, "secrets.WINGET") {
		t.Error("release.yml holds the token of a channel")
	}
	// what builds a release is named by its content, not by a tag that can move
	for _, f := range []string{"release.yml", "docker.yml", "pypi.yml", "channels.yml"} {
		s := read(".github/workflows/" + f)
		for _, m := range regexp.MustCompile(`uses: (\S+)`).FindAllStringSubmatch(s, -1) {
			if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(m[1]) {
				t.Errorf("%s: %s is not pinned", f, m[1])
			}
		}
		if strings.Count(s, "actions/checkout@") != strings.Count(s, "persist-credentials: false") {
			t.Errorf("%s leaves its token in .git/config", f)
		}
		if head, _, _ := strings.Cut(s, "\njobs:"); strings.Contains(head, ": write") {
			t.Errorf("%s: the right to write is for one job, not for all", f)
		}
	}
	if n := strings.Count(read(".goreleaser.yaml"), "\n    skip_upload: true"); n != 4 {
		t.Errorf("goreleaser: %d channels out of 4 are only written to dist/", n)
	}
}

// commands runs a script of the repository with false gh, docker and sleep.
func script(t *testing.T, fakes map[string]string, env []string, args ...string) (string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the scripts run on Linux only")
	}
	bin := t.TempDir()
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil { //nolint:gosec // a program of the test
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", args...) //nolint:gosec // the scripts of this repository
	cmd.Env = append(os.Environ(), append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "CHECK_RELEASE_WAIT=0"}, env...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRelease(t *testing.T) {
	const bundle = "attackscout-agent_1.2.3.sigstore.json"
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	good := map[string]string{"a.deb": "a", "b_1.2.3.zip": "b", bundle: "{}", "checksums.txt": sum("a") + "  a.deb\n" + sum("b") + "  b_1.2.3.zip\n"}
	for _, c := range []struct {
		name, draft, latest string
		change              map[string]string // "" removes the file
		want                string            // "" : accepted
	}{
		{"signed", "false", "v1.2.3", nil, ""},
		{"draft", "true", "v1.2.3", nil, "still a draft"},
		{"an old run started again", "false", "v1.2.4", nil, "not the latest release"},
		{"no signature", "false", "v1.2.3", map[string]string{bundle: ""}, "is not signed"},
		{"no checksums", "false", "v1.2.3", map[string]string{"checksums.txt": ""}, "no checksums.txt"},
		{"file changed", "false", "v1.2.3", map[string]string{"a.deb": "other"}, "is not the one of checksums.txt"},
		{"file missing", "false", "v1.2.3", map[string]string{"a.deb": ""}, "is missing"},
		{"file added", "false", "v1.2.3", map[string]string{"c.exe": "c"}, "c.exe is not in checksums.txt"},
		{"wrong signature", "false", "v1.2.3", map[string]string{bundle: "wrong"}, "signature of a.deb is not valid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			assets := t.TempDir()
			for f, s := range good {
				write(t, assets, f, s)
			}
			for f, s := range c.change {
				if s == "" {
					_ = os.Remove(filepath.Join(assets, f))
				} else {
					write(t, assets, f, s)
				}
			}
			gh := `case "$1 $2" in
"release view") echo "$DRAFT" ;;
"api repos/o/r/releases/latest") echo "$LATEST" ;;
"release download") while [ "$1" != --dir ]; do shift; done; cp "$ASSETS"/* "$2" ;;
"attestation verify") case "$*" in *"--signer-workflow o/r/.github/workflows/release.yml --source-ref refs/tags/v1.2.3"*) ;; *) exit 1 ;; esac
	while [ "$1" != --bundle ]; do shift; done; grep -q '{}' "$2" ;;
*) exit 9 ;;
esac
`
			out, err := script(t, map[string]string{"gh": gh}, []string{"GITHUB_REPOSITORY=o/r", "DRAFT=" + c.draft, "LATEST=" + c.latest, "ASSETS=" + assets},
				"scripts/check-release.sh", "v1.2.3", filepath.Join(t.TempDir(), "signed"))
			if draft, derr := script(t, map[string]string{"gh": gh}, []string{"GITHUB_REPOSITORY=o/r", "DRAFT=" + c.draft, "LATEST=v1.2.2", "ASSETS=" + assets},
				"scripts/check-release.sh", "v1.2.3", "--draft"); (derr == nil) != (c.draft == "true") {
				t.Errorf("--draft: %v\n%s", derr, draft)
			}
			if c.want == "" && (err != nil || !strings.Contains(out, "2 files signed")) || c.want != "" && (err == nil || !strings.Contains(out, c.want)) {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
}

func TestPublishChannel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the scripts run on Linux only")
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput() //nolint:gosec // a repository of the test
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	bare, seed := filepath.Join(dir, "tap.git"), filepath.Join(dir, "seed")
	git("init", "-q", "--bare", "-b", "main", bare)
	git("clone", "-q", bare, seed)
	write(t, seed, "README.md", "tap")
	git("-C", seed, "add", ".")
	git("-C", seed, "-c", "user.name=x", "-c", "user.email=x@example.org", "commit", "-qm", "first")
	git("-C", seed, "push", "-q", "origin", "HEAD:main")
	commits := func() string { return git("-C", bare, "rev-list", "--count", "main") }

	h := strings.Repeat("ab", 32)
	write(t, dir, "sums", h+"  a.tar.gz\n")
	write(t, dir, "cask.rb", `version "1.2.3"`+"\n"+`sha256 "`+h+`"`+"\n")
	write(t, dir, "foreign.rb", `version "1.2.3"`+"\n"+`sha256 "`+strings.Repeat("cd", 32)+`"`+"\n")
	write(t, dir, "empty.rb", `version "1.2.3"`+"\n")
	publish := func(file, tag string) (string, error) {
		return script(t, nil, []string{"CHANNEL_TOKEN=secret-of-the-test"}, "scripts/publish-channel.sh", bare, filepath.Join(dir, file), "Casks/agent.rb", tag, filepath.Join(dir, "sums"))
	}
	for file, tag := range map[string]string{"foreign.rb": "v1.2.3", "empty.rb": "v1.2.3", "cask.rb": "v1.2.4", "none.rb": "v1.2.3"} {
		if out, err := publish(file, tag); err == nil || commits() != "1" {
			t.Errorf("%s %s accepted\n%s", file, tag, out)
		}
	}
	if out, err := publish("cask.rb", "v1.2.3"); err != nil || commits() != "2" || !strings.Contains(out, "v1.2.3 published") || strings.Contains(out, "secret-of") {
		t.Fatalf("%v\n%s", err, out)
	}
	if s := git("-C", bare, "log", "-1", "--format=%an <%ae> %s", "main"); s != "AttackScout <attackscout.official@gmail.com> attackscout-agent v1.2.3" {
		t.Error(s)
	}
	if out, err := publish("cask.rb", "v1.2.3"); err != nil || commits() != "2" || !strings.Contains(out, "already there") {
		t.Errorf("started again: %v\n%s", err, out)
	}
}

func TestPublishImage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	docker := `echo "$*" >>"$CALLS"
case "$3" in
inspect) [ -z "$ERROR" ] || { echo "$ERROR" >&2; exit 1; }; echo "$DIGEST" ;;
create) [ "$5" != "$REFUSED" ] ;;
esac
`
	run := func(t *testing.T, env []string, args ...string) (string, string, error) {
		calls := filepath.Join(t.TempDir(), "calls")
		out, err := script(t, map[string]string{"docker": docker, "gh": `echo "verify $3" >>"$CALLS"; [ -z "$UNSIGNED" ]` + "\n"},
			append([]string{"CALLS=" + calls, "DIGEST=" + digest, "HUB="}, env...), append([]string{"scripts/publish-image.sh"}, args...)...)
		data, _ := os.ReadFile(calls) //nolint:gosec // written by the test
		return out, string(data), err
	}
	if out, _, err := run(t, nil, "digest", "1.2.3"); err != nil || strings.TrimSpace(out) != digest {
		t.Errorf("published: %v %s", err, out)
	}
	if out, _, err := run(t, []string{"ERROR=ERROR: ghcr.io/x:1.2.3: not found"}, "digest", "1.2.3"); err != nil || out != "" {
		t.Errorf("not published: %v %s", err, out)
	}
	if out, _, err := run(t, []string{"ERROR=503 Service Unavailable"}, "digest", "1.2.3"); err == nil {
		t.Errorf("a registry that fails is not an empty registry: %s", out)
	}
	out, calls, err := run(t, []string{"HUB=true"}, "tag", "1.2.3", digest)
	if err != nil || strings.Count(calls, "imagetools create") != 6 || !strings.HasPrefix(calls, "verify oci://ghcr.io/attackscout/attackscout-agent@"+digest) {
		t.Errorf("%v\n%s\n%s", err, out, calls)
	}
	if i, j := strings.Index(calls, "agent:1.2.3 "), strings.Index(calls, "agent:latest "); i < 0 || j < i {
		t.Errorf("latest must come last\n%s", calls)
	}
	if _, calls, err := run(t, nil, "tag", "1.2.3", digest); err != nil || strings.Count(calls, "imagetools create") != 3 || strings.Contains(calls, "attackscout/agent:") {
		t.Errorf("without Docker Hub: %v\n%s", err, calls)
	}
	if _, calls, err := run(t, []string{"UNSIGNED=1"}, "tag", "1.2.3", digest); err == nil || strings.Contains(calls, "imagetools") {
		t.Errorf("no signature: %v\n%s", err, calls)
	}
	if out, _, err := run(t, []string{"REFUSED=ghcr.io/attackscout/attackscout-agent:latest"}, "tag", "1.2.3", digest); err == nil || !strings.Contains(out, "run this job again") {
		t.Errorf("%v\n%s", err, out)
	}
	for _, args := range [][]string{{"tag", "1.2.3", ""}, {"tag", "1.2.3"}, {"digest", "latest"}, {"digest", "1.2.3.4"}, {}} {
		if out, calls, err := run(t, nil, args...); err == nil || calls != "" {
			t.Errorf("%v accepted: %s", args, out)
		}
	}
}
