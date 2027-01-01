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
//  3. a saved "off" ("attackscout-agent share off", or a no to the question): a
//     refusal holds until "attackscout-agent share on";
//  4. ATTACKSCOUT_SHARE=1, or a saved "on";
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
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/attackscout/attackscout-agent/internal/inventory"
	"github.com/attackscout/attackscout-agent/internal/scan"
	"github.com/attackscout/attackscout-agent/internal/ua"
)

// Endpoint receives the summaries.
const Endpoint = "https://attackscout.com/api/v1/agent/partage"

// PrivacyURL describes the processing, in the six languages of the site. The
// release is refused while this page does not have the section (see
// scripts/check-sharing.sh): a version already installed cannot be corrected.
const PrivacyURL = "https://attackscout.com/privacy#agent"

// Available turns the feature on in this build. When false, the question is
// never asked and nothing is ever sent, whatever the flags, variables or
// saved choice. It is false until the address receives the summaries: the tool
// cannot ask the site without having the consent of the user first.
var Available = false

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

// products are the names of the software that is sent whatever its advisories:
// constants of this tool, never a name read on the machine. A dependency or
// a system package is sent only with a public advisory, so that a private
// package name never leaves the machine.
var products = map[string]string{
	"PHP": "PHP", "Node.js": "Node.js", ".NET": ".NET", "nginx": "nginx", "Apache httpd": "Apachehttpd", "IIS": "IIS",
	"WordPress": "WordPress", "Drupal": "Drupal", "Joomla": "Joomla", "PrestaShop": "PrestaShop",
	"React": "React", "Next.js": "Next.js", "Terraform": "Terraform", "OpenTofu": "OpenTofu",
}

var publicKinds = map[string]bool{
	inventory.KindRuntime: true, inventory.KindWebServer: true, inventory.KindCMS: true,
	inventory.KindFramework: true, inventory.KindTerraform: true,
}

// ecosystems are the ones of OSV that this tool knows.
var ecosystems = func() map[string]bool {
	out := map[string]bool{"": true, "Debian": true, "Ubuntu": true, "Alpine": true, "Red Hat": true, "Rocky Linux": true, "AlmaLinux": true}
	for _, e := range inventory.Ecosystems {
		out[e] = true
	}
	return out
}()

// The lengths that the server accepts.
const (
	maxName    = 100
	maxVersion = 64
)

// versionWords are the words found in the versions of public packages. A
// version with another one ("2.1.0-customer.3", a token) is not sent: neither is
// its package.
var versionWords = regexp.MustCompile(`^(?i:[a-z]|pl|alpha|prealpha|esr|debian|beta|rc|cr|ga|sp|pre|preview|dev|post|final|release|canary|next|snapshot|stable|lts|patch|build|jre|android|incompatible|` +
	`deb|ubuntu|bpo|esm|dfsg|ds|repack|really|git|hg|svn|cvs|bzr|nmu|exp|el|fc|module|modular|rhel|alma|rocky|gcc|java|bookworm|trixie|bullseye|hurd|fips|ppa|willsync|maysync|mod|rel|gbp)$`)

var (
	reEpoch   = regexp.MustCompile(`^\d{1,3}:`)
	reRuns    = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)
	reShared  = regexp.MustCompile(`^[0-9A-Za-z.+_~^-]+$`)
	reCommit  = regexp.MustCompile(`(?:git|[.+_-]|\d{8}[.-])([0-9a-f]{7,12})(?:$|[.+_~-])`)
	reVuln    = regexp.MustCompile(`^([A-Z]{2,12}-)?(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z]{2,8}-(\d{4}[-:])?\d{1,8}([-:]\d{1,4})?)$`)
	reCheckID = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	reAgent   = regexp.MustCompile(`^\d+\.\d+\.\d+(-(alpha|beta|rc|next|dev)(\.\d+)?)?$`)
)

// SharedVersion tells whether v may be sent: numbers, and only the words of
// versionWords and the short names of commits.
func SharedVersion(v string) bool {
	if len(v) > maxVersion {
		return false
	}
	v = strings.TrimPrefix(reEpoch.ReplaceAllString(v, ""), "v")
	if v == "" || v[0] < '0' || v[0] > '9' || !reShared.MatchString(v) {
		return false
	}
	// a commit after a date or "git": the numbers and the letters are mixed
	for {
		m := reCommit.FindStringSubmatchIndex(v)
		if m == nil || !strings.ContainsAny(v[m[2]:m[3]], "0123456789") {
			break
		}
		v = v[:m[2]] + "0" + v[m[3]:]
	}
	for _, run := range reRuns.FindAllString(v, -1) {
		digits := run[0] >= '0' && run[0] <= '9'
		if digits && len(run) > 14 || !digits && !versionWords.MatchString(run) {
			return false
		}
	}
	return true
}

// technology returns what may be sent of a component. Nothing is cleaned: a
// name or a version that has not the shape expected is left out, whole.
func technology(it scan.Item) (Technology, bool) {
	t := Technology{Kind: it.Kind, Name: it.Name, Version: it.Version, Ecosystem: it.Ecosystem}
	switch {
	case publicKinds[it.Kind]:
		if t.Name = products[it.Name]; t.Name == "" {
			return t, false
		}
	case len(it.Vulns) == 0:
		return t, false
	case it.Kind != inventory.KindDependency && it.Kind != inventory.KindSystemPackage:
		t.Name = it.Package // the title of a module is free text
	}
	if !publicKinds[it.Kind] && (it.Ecosystem == "" || !inventory.ValidName(it.Ecosystem, t.Name)) {
		return t, false
	}
	return t, reCheckID.MatchString(t.Kind) && ecosystems[t.Ecosystem] && len(t.Name) <= maxName && (t.Version == "" || SharedVersion(t.Version))
}

// Build makes the payload of a run. Paths, messages and the root, nginx and
// apache directories of the report are never read here.
func Build(rep scan.Report, version, command string, d time.Duration, now time.Time, monthID string) Payload {
	p := Payload{Schema: 1, AgentVersion: "dev", OS: orOther(runtime.GOOS, knownOS),
		Arch: orOther(runtime.GOARCH, knownArch), Command: command, DurationMS: d.Milliseconds(),
		MonthID: monthID, Date: now.UTC().Format("2006-01-02"), CVEMode: rep.CVEMode,
		Technologies: []Technology{}, Findings: []Finding{},
		Counts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}
	if len(version) <= 32 && reAgent.MatchString(version) {
		p.AgentVersion = version
	}
	if p.CVEMode == "" {
		p.CVEMode = "none"
	}
	seen := map[Technology]bool{}
	for _, it := range rep.Items {
		t, ok := technology(it)
		if !ok || seen[t] || len(p.Technologies) >= maxTechnologies {
			continue
		}
		seen[t] = true
		p.Technologies = append(p.Technologies, t)
	}
	fseen := map[Finding]bool{}
	for _, f := range rep.Findings {
		sev := f.Severity.String()
		p.Counts[sev]++
		x, shape := Finding{ID: f.ID, Severity: sev}, reCheckID
		if f.Vuln != nil {
			x.ID, x.KEV, shape = f.Vuln.CVE(), f.Vuln.KEV, reVuln
		}
		if len(x.ID) > 80 || !shape.MatchString(x.ID) || fseen[x] || len(p.Findings) >= maxFindings {
			continue
		}
		fseen[x] = true
		p.Findings = append(p.Findings, x)
	}
	return p
}

// Choice is the saved answer.
type Choice struct {
	Share string `json:"share"` // "on" or "off"
	// Question is the version of the question that a yes answers.
	Question int    `json:"question,omitempty"`
	Asked    string `json:"asked,omitempty"`    // day of the answer
	Month    string `json:"month,omitempty"`    // month of ID, "2006-01"
	MonthID  string `json:"month_id,omitempty"` // random, renewed every month
}

// QuestionVersion changes with what the question says. A yes to an older one is
// no longer a yes: the one of 0.2.6 to 0.3.3 left out the system, the duration and the
// random number of the month. A no stays a no.
const QuestionVersion = 2

// Agreed tells whether the choice is a yes to the present question.
func (c Choice) Agreed() bool { return c.Share == "on" && c.Question == QuestionVersion }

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
	if !ok || !c.Agreed() {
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

// Question is asked once, at the first interactive run without a choice. Only
// the words that it proposes turn sharing on; Enter means no.
var Question = map[string]string{
	"en": "\nMay this tool send AttackScout an anonymous summary of each scan?\n" +
		"Purpose: public statistics on the software and the vulnerabilities really found on servers, and knowing which versions of the tool are used.\n" +
		"Sent: names and versions of the software that has a public advisory and of PHP, Node.js, .NET, the web server, the CMS, the frameworks and Terraform; identifiers and severity of the findings and CVEs, and their number; version of the tool, operating system, architecture, command, duration, day; a random number, renewed every month.\n" +
		"Never sent: host name, domain, path, content of a file, user name, private package name.\n" +
		"To see it: attackscout-agent scan --share-preview. To stop at any time: attackscout-agent share off.\n" +
		"Details: " + PrivacyURL + "\n" +
		"Answer \"yes\" or \"y\" to agree. Anything else means no. [y/N] ",
	"fr": "\nCet outil peut-il envoyer à AttackScout un résumé anonyme de chaque analyse ?\n" +
		"But : des statistiques publiques sur les logiciels et les vulnérabilités réellement présents sur les serveurs, et savoir quelles versions de l'outil sont utilisées.\n" +
		"Envoyé : noms et versions des logiciels qui ont un avis public, et de PHP, Node.js, .NET, du serveur web, du CMS, des frameworks et de Terraform ; identifiants et gravité des constats et des CVE, et leur nombre ; version de l'outil, système d'exploitation, architecture, commande, durée, jour ; un numéro aléatoire, renouvelé chaque mois.\n" +
		"Jamais envoyé : nom de la machine, domaine, chemin, contenu d'un fichier, nom d'utilisateur, nom d'un paquet privé.\n" +
		"Pour le voir : attackscout-agent scan --share-preview. Pour arrêter à tout moment : attackscout-agent share off.\n" +
		"Détails : " + PrivacyURL + "\n" +
		"Répondez « oui » ou « o » pour accepter. Toute autre réponse est un non. [o/N] ",
}

// answers are the words that each question proposes.
var answers = map[string][]string{"en": {"yes", "y"}, "fr": {"oui", "o"}}

// Yes tells whether an answer is one of the words that the question proposes.
func Yes(lang, answer string) bool {
	if lang != "fr" {
		lang = "en"
	}
	return slices.Contains(answers[lang], strings.ToLower(strings.TrimSpace(answer)))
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

// OptIn tells whether the environment asks for sharing (ATTACKSCOUT_SHARE=1).
func OptIn(getenv Env) bool {
	v := strings.ToLower(strings.TrimSpace(getenv("ATTACKSCOUT_SHARE")))
	return v == "1" || v == "on" || v == "true" || v == "yes"
}

// Known returns the decision that does not need the question. asks is true
// when the question remains to be asked.
func Known(d Decision) (on, asks bool) {
	if !Available || Optout(d.Getenv) {
		return false, false
	}
	if d.Flag != "" {
		return d.Flag == "on", false
	}
	c, saved := d.Store.Load()
	switch {
	case saved && c.Share == "off":
		return false, false // whatever the variable says
	case saved && c.Agreed() || OptIn(d.Getenv):
		return true, false
	}
	return false, d.Interactive && d.In != nil && d.Out != nil && !InCI(d.Getenv)
}

// Decide returns whether this run shares its summary. Sharing needs consent:
// --share on, ATTACKSCOUT_SHARE=1, a saved "on", or a "yes" to the question
// asked once in an interactive terminal. Without it (no terminal, CI, cron,
// Enter, no answer) nothing is sent. DO_NOT_TRACK=1 and ATTACKSCOUT_SHARE=0
// always win.
func Decide(d Decision) bool {
	if on, asks := Known(d); !asks {
		return on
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
	if Yes(d.Lang, line) {
		c.Share, c.Question = "on", QuestionVersion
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
