// Package share sends an anonymous summary of a run to AttackScout, only
// with the user's consent: a "yes" to the question asked at the first
// interactive run, "attackscout-agent share on", --share on or
// ATTACKSCOUT_SHARE=1. It is withdrawn at any time (DO_NOT_TRACK=1,
// ATTACKSCOUT_SHARE=0, --share off, "attackscout-agent share off").
//
// What is sent (schema 1): agent version, operating system and architecture,
// command, duration, CVE mode, the names and versions of runtimes, web
// servers, CMS and frameworks, the names and versions of dependencies and
// system packages that have a public advisory, finding and CVE identifiers
// with their severity, the count per severity, the day of the run, and a
// random identifier renewed every calendar month.
//
// What is never sent: host name, paths, domain, IP address (the server does
// not store it), file contents, user names, private package names (a
// dependency is sent only when it has a public advisory), or any identifier
// that lasts more than a month.
//
// The decision, from the strongest to the weakest:
//  1. DO_NOT_TRACK=1 or ATTACKSCOUT_SHARE=0: off;
//  2. --share on|off for this run;
//  3. ATTACKSCOUT_SHARE=1;
//  4. the choice saved by "attackscout-agent share on|off" or by the answer;
//  5. otherwise, in an interactive terminal (not CI), the question is asked
//     once and the answer saved: only "yes" turns sharing on;
//  6. otherwise (no terminal, CI, cron, --quiet): off, nothing is saved.
package share

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/ua"
)

// Endpoint receives the summaries.
const Endpoint = "https://attackscout.com/api/v1/agent/partage"

// Available turns the feature on in this build. When false, the question is
// never asked and nothing is ever sent, whatever the flags, variables or
// saved choice.
var Available = true

// Payload is the summary sent for one run (schema 1).
type Payload struct {
	Schema       int            `json:"schema"`
	AgentVersion string         `json:"agent_version"`
	OS           string         `json:"os"`
	Arch         string         `json:"arch"`
	Command      string         `json:"command"`
	DurationMS   int64          `json:"duration_ms"`
	MonthID      string         `json:"month_id,omitempty"`
	Date         string         `json:"date"`
	CVEMode      string         `json:"cve_mode"`
	Technologies []Technology   `json:"technologies"`
	Findings     []Finding      `json:"findings"`
	Counts       map[string]int `json:"counts"`
}

// Technology is a detected component, without its path.
type Technology struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
}

// Finding is a finding or CVE identifier, without its path or message.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	KEV      bool   `json:"kev"`
}

// Limits of the payload, also enforced by the server.
const (
	maxTechnologies = 200
	maxFindings     = 500
)

var knownOS = map[string]bool{"linux": true, "darwin": true, "windows": true, "freebsd": true, "openbsd": true, "netbsd": true}
var knownArch = map[string]bool{"amd64": true, "arm64": true, "386": true, "arm": true, "riscv64": true, "ppc64le": true, "s390x": true}

func orOther(v string, known map[string]bool) string {
	if known[v] {
		return v
	}
	return "other"
}

// publicKinds are sent whatever their advisories: their names are public
// products (php, nginx, wordpress...). Dependencies and system packages are
// sent only with a public advisory, so that a private package name never
// leaves the machine.
var publicKinds = map[string]bool{
	inventory.KindRuntime: true, inventory.KindWebServer: true, inventory.KindCMS: true,
	inventory.KindFramework: true, inventory.KindTerraform: true,
}

// clean keeps the characters the server accepts and cuts to n.
func clean(s string, n int, extra string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune(extra, r) {
			b.WriteRune(r)
		}
		if b.Len() >= n {
			break
		}
	}
	return b.String()
}

// Build makes the payload of a run. Paths, messages and the root, nginx and
// apache directories of the report are never read here.
func Build(rep scan.Report, version, command string, d time.Duration, now time.Time, monthID string) Payload {
	p := Payload{Schema: 1, AgentVersion: clean(version, 32, ".+~-"), OS: orOther(runtime.GOOS, knownOS),
		Arch: orOther(runtime.GOARCH, knownArch), Command: command, DurationMS: d.Milliseconds(),
		MonthID: monthID, Date: now.UTC().Format("2006-01-02"), CVEMode: rep.CVEMode,
		Technologies: []Technology{}, Findings: []Finding{},
		Counts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}
	if p.AgentVersion == "" {
		p.AgentVersion = "dev"
	}
	if p.CVEMode == "" {
		p.CVEMode = "none"
	}
	seen := map[Technology]bool{}
	for _, it := range rep.Items {
		if !publicKinds[it.Kind] && len(it.Vulns) == 0 {
			continue
		}
		t := Technology{Kind: clean(it.Kind, 32, "-"), Name: clean(it.Name, 100, "@/._+-"),
			Version: clean(it.Version, 64, "._+~:-"), Ecosystem: clean(it.Ecosystem, 40, " :._-")}
		if t.Kind == "" || t.Name == "" || seen[t] || len(p.Technologies) >= maxTechnologies {
			continue
		}
		seen[t] = true
		p.Technologies = append(p.Technologies, t)
	}
	fseen := map[Finding]bool{}
	for _, f := range rep.Findings {
		sev := f.Severity.String()
		p.Counts[sev]++
		id := f.ID
		kev := false
		if f.Vuln != nil {
			id, kev = f.Vuln.CVE(), f.Vuln.KEV
		}
		x := Finding{ID: clean(id, 80, ".:_-"), Severity: sev, KEV: kev}
		if x.ID == "" || fseen[x] || len(p.Findings) >= maxFindings {
			continue
		}
		fseen[x] = true
		p.Findings = append(p.Findings, x)
	}
	return p
}

// Choice is the saved answer.
type Choice struct {
	Share   string `json:"share"`              // "on" or "off"
	Asked   string `json:"asked,omitempty"`    // day of the answer
	Month   string `json:"month,omitempty"`    // month of ID, "2006-01"
	MonthID string `json:"month_id,omitempty"` // random, renewed every month
}

// Store reads and writes the choice. Dir is the configuration directory.
type Store struct{ Dir string }

// DefaultStore uses the user configuration directory. Without one, there is
// no saved choice: in the temporary directory, any account could write "on".
func DefaultStore() Store {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return Store{}
	}
	return Store{Dir: filepath.Join(d, "attackscout-agent")}
}

func (s Store) path() string { return filepath.Join(s.Dir, "share.json") }

// Load returns the saved choice; ok is false when there is none.
func (s Store) Load() (Choice, bool) {
	if s.Dir == "" {
		return Choice{}, false
	}
	data, err := os.ReadFile(s.path())
	if err != nil {
		return Choice{}, false
	}
	var c Choice
	if json.Unmarshal(data, &c) != nil || (c.Share != "on" && c.Share != "off") {
		return Choice{}, false
	}
	return c, true
}

// Save writes the choice (mode 0600).
func (s Store) Save(c Choice) error {
	if s.Dir == "" {
		return errors.New("no configuration directory (HOME is not set): the choice cannot be saved")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(s.path(), append(data, '\n'), 0o600)
}

// MonthID returns the random identifier of the current month, renewed when
// the month changes. It is empty when the choice is not "on".
func (s Store) MonthID(now time.Time) string {
	c, ok := s.Load()
	if !ok || c.Share != "on" {
		return ""
	}
	m := now.UTC().Format("2006-01")
	if c.Month == m && len(c.MonthID) == 16 {
		return c.MonthID
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	c.Month, c.MonthID = m, hex.EncodeToString(b)
	if s.Save(c) != nil {
		return ""
	}
	return c.MonthID
}

// Env reads an environment variable (os.Getenv, replaced by tests).
type Env func(string) string

// Optout tells whether the environment forbids sharing.
func Optout(getenv Env) bool {
	if v := strings.TrimSpace(getenv("DO_NOT_TRACK")); v != "" && v != "0" && !strings.EqualFold(v, "false") {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(getenv("ATTACKSCOUT_SHARE")))
	return v == "0" || v == "off" || v == "false" || v == "no"
}

// ParseFlag reads --share: "on", "off" or "" (not given).
func ParseFlag(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return "", nil
	case "on", "yes", "1", "true":
		return "on", nil
	case "off", "no", "0", "false":
		return "off", nil
	}
	return "", fmt.Errorf("unknown value %q for --share (on, off)", v)
}

// Question is asked once, at the first interactive run without a choice.
// Only "y", "yes", "o" or "oui" turn sharing on; Enter means no.
var Question = map[string]string{
	"en": "\nShare your results anonymously to enrich the AttackScout database (statistics and studies)?\n" +
		"Sent: versions of the detected software, CVE and finding identifiers. Never a host name, path, domain or file content.\n" +
		"See it: --share-preview. Change your mind: attackscout-agent share on|off. [y/N] ",
	"fr": "\nPartager vos résultats de façon anonyme pour enrichir la base AttackScout (statistiques et études) ?\n" +
		"Envoyé : versions des logiciels détectés, identifiants de CVE et de constats. Jamais de nom d'hôte, chemin, domaine ni contenu de fichier.\n" +
		"Voir : --share-preview. Changer d'avis : attackscout-agent share on|off. [o/N] ",
}

// Yes tells whether an answer to the question is a yes.
func Yes(answer string) bool {
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes", "o", "oui":
		return true
	}
	return false
}

// InCI tells whether the environment is a CI job, where no question is asked.
func InCI(getenv Env) bool {
	for _, k := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "BUILDKITE", "CIRCLECI", "TEAMCITY_VERSION"} {
		if v := strings.TrimSpace(getenv(k)); v != "" && v != "0" && !strings.EqualFold(v, "false") {
			return true
		}
	}
	return false
}

// Decision gathers what decides a run.
type Decision struct {
	Flag   string // "on", "off" or ""
	Getenv Env
	Store  Store
	// Interactive is true when the question may be asked: standard input
	// and error are a terminal, not in CI, not --quiet.
	Interactive bool
	In          io.Reader // where the answer is read
	Out         io.Writer // where the question is written
	Lang        string
	Now         time.Time
}

// Decide returns whether this run shares its summary. Sharing needs consent:
// --share on, ATTACKSCOUT_SHARE=1, a saved "on", or a "yes" to the question
// asked once in an interactive terminal. Without it (no terminal, CI, cron,
// Enter, no answer) nothing is sent. DO_NOT_TRACK=1 and ATTACKSCOUT_SHARE=0
// always win.
func Decide(d Decision) bool {
	if !Available || Optout(d.Getenv) {
		return false
	}
	if d.Flag != "" {
		return d.Flag == "on"
	}
	v := strings.ToLower(strings.TrimSpace(d.Getenv("ATTACKSCOUT_SHARE")))
	if v == "1" || v == "on" || v == "true" || v == "yes" {
		return true
	}
	if c, ok := d.Store.Load(); ok {
		return c.Share == "on"
	}
	if !d.Interactive || d.In == nil || d.Out == nil || InCI(d.Getenv) {
		return false
	}
	q := Question["en"]
	if d.Lang == "fr" {
		q = Question["fr"]
	}
	_, _ = io.WriteString(d.Out, q)
	line, err := bufio.NewReader(d.In).ReadString('\n')
	if err != nil && line == "" {
		_, _ = io.WriteString(d.Out, "\n")
		return false // no answer: not saved, asked again next time
	}
	c := Choice{Share: "off", Asked: d.Now.UTC().Format("2006-01-02")}
	if Yes(line) {
		c.Share = "on"
	}
	_ = d.Store.Save(c)
	return c.Share == "on"
}

// ErrUnavailable is returned by Send when the build does not share.
var ErrUnavailable = errors.New("anonymous sharing is not available in this version")

// Send posts the payload once, with a short timeout. It is the only network
// call of this package and is reached only after Decide returned true.
func Send(ctx context.Context, url string, c *http.Client, p Payload) error {
	if !Available {
		return ErrUnavailable
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", ua.String(p.AgentVersion))
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("share: HTTP %d", resp.StatusCode)
	}
	return nil
}

// NewHTTPClient is the client used by Send.
func NewHTTPClient() *http.Client { return &http.Client{Timeout: 5 * time.Second} }
