// Package inventory lists what runs on the server: runtimes, CMS cores and
// their plugins, modules and themes, front-end frameworks, Terraform and its
// providers, and the dependencies found in lockfiles. Lockfiles are read by
// the osv-scalibr extractors (Apache-2.0). Nothing is sent over the network.
package inventory

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/osv-scalibr/extractor"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// Kinds of components.
const (
	KindRuntime           = "runtime"
	KindCMS               = "cms"
	KindCMSPlugin         = "cms-plugin"
	KindCMSTheme          = "cms-theme"
	KindCMSModule         = "cms-module"
	KindCMSExtension      = "cms-extension"
	KindFramework         = "framework"
	KindDependency        = "dependency"
	KindTerraform         = "terraform"
	KindTerraformProvider = "terraform-provider"
)

// OSV ecosystems, as named in the OSV database.
const (
	EcoNPM       = "npm"
	EcoPackagist = "Packagist"
	EcoPyPI      = "PyPI"
	EcoNuGet     = "NuGet"
	EcoGo        = "Go"
	EcoRubyGems  = "RubyGems"
	EcoMaven     = "Maven"
)

// Ecosystems lists the language ecosystems that "db update" downloads
// by default; the ecosystem of the operating system is added when known.
var Ecosystems = []string{EcoNPM, EcoPackagist, EcoPyPI, EcoNuGet, EcoGo, EcoRubyGems, EcoMaven}

var purlTypes = map[string]string{EcoNPM: "npm", EcoPackagist: "composer", EcoPyPI: "pypi", EcoNuGet: "nuget", EcoGo: "golang", EcoRubyGems: "gem", EcoMaven: "maven"}

// EcosystemOfPURL maps a purl type to its OSV ecosystem ("" if not tracked).
func EcosystemOfPURL(t string) string {
	for eco, p := range purlTypes {
		if p == t {
			return eco
		}
	}
	return ""
}

// PURLType maps an OSV ecosystem to its purl type.
func PURLType(eco string) string { return purlTypes[eco] }

// Component is one piece of software with its version.
type Component struct {
	Kind      string `json:"kind"`
	Product   string `json:"product,omitempty"` // key in the end-of-life table
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"` // OSV ecosystem, empty when OSV has none
	// Package is the name in the vulnerability data: for a package of Debian,
	// Ubuntu or Alpine, the source package (openssl for libssl3t64).
	Package string `json:"package,omitempty"`
	// Release of the distribution, for a system package ("24.04", "12", "9").
	Release string `json:"release,omitempty"`
	Source  string `json:"source"`
	// InstallPath is where the component was found on disk (directory of the
	// file read, CMS root, or binary resolved in PATH); empty if unknown.
	InstallPath string `json:"install_path,omitempty"`
	// DetectedBy says how it was found: "file", "command" or "hint".
	DetectedBy string `json:"detected_by,omitempty"`
	// Exact: the version was read as is (lockfile, version header, command);
	// otherwise it was deduced (constraint, configuration hint).
	Exact bool `json:"exact"`
	// Raw is the osv-scalibr package for lockfile entries: its metadata marks
	// local packages, which are never sent to osv.dev.
	Raw *extractor.Package `json:"-"`
	// The rest is for system packages only. Distro names the system in the
	// messages. TrackedVersion is the version compared with the fixed versions of
	// the distribution. SourcePackage and SourceVersion are the package it was
	// built from: its binary packages are updated together. Foreign: not built by the distribution
	// for this release. Unsure: nothing proves that it was. Personal: it was, and only the lists of apt or its
	// version say so (see aptLists). Pro: the Ubuntu Pro repositories are enabled.
	Distro         string `json:"-"`
	TrackedVersion string `json:"-"`
	SourcePackage  string `json:"-"`
	SourceVersion  string `json:"-"`
	Foreign        bool   `json:"-"`
	Unsure         bool   `json:"-"`
	Personal       bool   `json:"-"`
	Pro            bool   `json:"-"`
}

// SourceName is the source package of a system package.
func (c Component) SourceName() string {
	if c.SourcePackage != "" {
		return c.SourcePackage
	}
	return c.Package
}

// Certainty is "high" for an exact version, "medium" for a deduced one.
func (c Component) Certainty() string {
	if c.Exact {
		return "high"
	}
	return "medium"
}

// Pkg returns the osv-scalibr package used for vulnerability matching.
func (c Component) Pkg() *extractor.Package {
	if c.Raw != nil {
		return c.Raw
	}
	return &extractor.Package{Name: c.Package, Version: c.Version, PURLType: PURLType(c.Ecosystem)}
}

// Exec runs a local command and returns its output. It never touches the network.
type Exec func(name string, args ...string) (string, error)

// execTime is the time left to a command to print its version.
var execTime = 10 * time.Second

// LocalExec runs a command found in PATH, if any.
func LocalExec(name string, args ...string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), execTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, args...) //nolint:gosec // fixed commands only
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return string(out), err
}

// Options selects where to look.
type Options struct {
	Root     string   // web root
	Projects []string // other project directories (lockfiles, Terraform)
	Exec     Exec
	// PHPHintDirs are directories whose sub-directories name PHP versions (/etc/php).
	PHPHintDirs []string
	// ConfigText is the web server configuration, for PHP hints.
	ConfigText string
	// SysRoot is where the package databases of the system are read ("/"),
	// empty to skip them.
	SysRoot string
	// Progress, when set, is told each step: "runtimes", "system",
	// "project" (n of total, directory) and "file" (each file a component
	// was read from).
	Progress func(step string, n, total int, detail string)

	log *disk.Log
}

// Result is the inventory, and what could not be read.
type Result struct {
	Components []Component
	// Missing lists the files and the directories that were not read, or not
	// completely: the components that they hold are not in the inventory.
	Missing []disk.Unread
	// Unread names the system whose packages could not be listed: package
	// database unreadable, or of a kind that this tool does not know. Empty when
	// they were, or when there is no system to look at.
	Unread string
}

// Collect builds the inventory.
func Collect(o Options) Result {
	var r Result
	prog := o.Progress
	if prog == nil {
		prog = func(string, int, int, string) {}
	}
	if o.Exec == nil {
		o.Exec = func(string, ...string) (string, error) { return "", os.ErrNotExist }
	}
	log := &disk.Log{}
	o.log = log
	o.Exec = watched(o.Exec, log)
	prog("runtimes", 0, 0, "")
	r.Components = append(r.Components, Runtimes(o)...)
	r.Components = append(r.Components, WebServers(o.Exec)...)
	prog("system", 0, 0, o.SysRoot)
	sys, complete := SystemPackages(o.SysRoot, log)
	r.Components = append(r.Components, sys...)
	if len(sys) == 0 || !complete {
		r.Unread = ReadOSRelease(o.SysRoot).Name
	}
	dirs := dedupe(append([]string{o.Root}, o.Projects...))
	for i, d := range dirs {
		prog("project", i+1, len(dirs), d)
		before := len(r.Components)
		r.Components = append(r.Components, located(CMS(d, log), d)...)
		var deps []Component
		if !insideAnother(d, dirs) {
			deps = Lockfiles(d, log, dirs...)
		}
		fw := Frameworks(d, deps, log)
		r.Components = append(r.Components, withoutFrameworks(deps, fw)...)
		r.Components = append(r.Components, fw...)
		r.Components = append(r.Components, Terraform(d, log)...)
		seen := map[string]bool{}
		for _, c := range r.Components[before:] {
			if c.Source != "" && !seen[c.Source] {
				seen[c.Source] = true
				prog("file", 0, 0, c.Source)
			}
		}
	}
	r.Components = append(r.Components, TerraformBinaries(o.Exec)...)
	r.Components = uniq(shaped(r.Components, log))
	for i := range r.Components {
		Locate(&r.Components[i], o.Root)
	}
	r.Missing = log.List()
	return r
}

var reAnyVersion = regexp.MustCompile(`\d+\.\d+`)

// watched records the commands that are there and do not give their version.
// "reg" fails when the key does not exist, which is an answer.
func watched(run Exec, log *disk.Log) Exec {
	return func(name string, args ...string) (string, error) {
		out, err := run(name, args...)
		if err == nil || name == "reg" || reAnyVersion.MatchString(out) ||
			errors.Is(err, exec.ErrNotFound) || errors.Is(err, exec.ErrDot) || errors.Is(err, os.ErrNotExist) {
			return out, err
		}
		log.Add(disk.Unread{Path: strings.Join(append([]string{name}, args...), " "), Code: disk.Command, Detail: err.Error()})
		return out, err
	}
}

// insideAnother tells whether the lockfiles of d are read with the ones of
// another directory: /srv/app/web with /srv/app. Read alone, the composer.json of
// the modules would have no lockfile: it is one level above.
func insideAnother(d string, dirs []string) bool {
	real, err := filepath.EvalSymlinks(d)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(dirs, func(o string) bool {
		up, err := filepath.EvalSymlinks(o)
		if err != nil {
			return false
		}
		rel, err := filepath.Rel(up, real)
		if err != nil || rel == "." {
			return false
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		return parts[0] != ".." && !filepath.IsAbs(rel) && len(parts) < maxLockDepth && !slices.ContainsFunc(parts, skipDirs.MatchString)
	})
}

// withoutFrameworks drops the lockfile entries promoted to frameworks.
func withoutFrameworks(deps, fw []Component) []Component {
	var out []Component
	for _, d := range deps {
		keep := true
		for _, f := range fw {
			if f.Package == d.Package && f.Version == d.Version && f.Source == d.Source {
				keep = false
			}
		}
		if keep {
			out = append(out, d)
		}
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func uniq(cs []Component) []Component {
	seen := map[string]bool{}
	var out []Component
	for _, c := range cs {
		k := strings.Join([]string{c.Kind, c.Name, c.Version, c.Ecosystem, c.Source}, "\x00")
		if !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return kindRank(out[i].Kind) < kindRank(out[j].Kind)
		}
		return out[i].Name < out[j].Name
	})
	return out
}

var kindOrder = []string{KindRuntime, KindWebServer, KindCMS, KindCMSPlugin, KindCMSModule, KindCMSExtension, KindCMSTheme, KindFramework, KindTerraform, KindTerraformProvider, KindDependency, KindSystemPackage}

func kindRank(k string) int {
	for i, o := range kindOrder {
		if o == k {
			return i
		}
	}
	return len(kindOrder)
}

// Locate fills InstallPath and DetectedBy from Source, without overwriting
// values already set. root is the web root, used as the install path of a CMS.
func Locate(c *Component, root string) {
	if c.Source == "" {
		return
	}
	switch {
	case c.Source == "configuration hint":
		if c.DetectedBy == "" {
			c.DetectedBy = "hint"
		}
	case filepath.IsAbs(c.Source) || strings.ContainsAny(c.Source, `/\`) && !strings.Contains(c.Source, " "):
		if c.DetectedBy == "" {
			c.DetectedBy = "file"
		}
		if c.InstallPath == "" {
			if c.Kind == KindCMS && root != "" {
				c.InstallPath = root
			} else {
				c.InstallPath = filepath.Dir(c.Source)
			}
		}
	default:
		if c.DetectedBy == "" {
			c.DetectedBy = "command"
		}
		if c.InstallPath == "" {
			bin := strings.Fields(c.Source)[0]
			if filepath.IsAbs(bin) {
				c.InstallPath = bin
			} else if p, err := exec.LookPath(bin); err == nil {
				c.InstallPath = p
			}
		}
	}
}
