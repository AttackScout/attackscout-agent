package inventory

import (
	"regexp"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// A lockfile may give an address in the place of a version or of a name: npm 6
// writes the one of the tarball, with the password of a private registry in it.
// It must not reach a report, the log of a CI job, osv.dev or the anonymous
// summary. Nothing is cleaned: what has not the shape of a version or of a
// name is left out, and the report says that something was.

// maxShape is the length of the longest name or version.
const maxShape = 200

var (
	reLooseVersion = regexp.MustCompile(`^(\d{1,4}:)?[0-9A-Za-z][0-9A-Za-z.+_~^-]*$`)
	reNumbered     = regexp.MustCompile(`^[vV]?\d`)
	reBranch       = regexp.MustCompile(`^dev-[0-9A-Za-z._-]+$|^[0-9A-Za-z._-]+-dev$`)
)

// ValidVersion tells whether v has the shape of a version of this ecosystem
// ("" for the software that has none).
func ValidVersion(eco, v string) bool {
	if len(v) > maxShape || !reLooseVersion.MatchString(v) {
		return false
	}
	switch eco {
	case EcoNPM, EcoPyPI, EcoRubyGems, EcoGo, EcoNuGet:
		return reNumbered.MatchString(v)
	case EcoPackagist:
		return reNumbered.MatchString(v) || reBranch.MatchString(v)
	}
	return true
}

// names is the shape of the names of each ecosystem. A slash is allowed where
// the names have one, a colon and an at sign too.
var names = map[string]*regexp.Regexp{
	EcoNPM:       regexp.MustCompile(`^(@[0-9A-Za-z~_-][0-9A-Za-z._~-]*/)?[0-9A-Za-z~_-][0-9A-Za-z._~-]*$`),
	EcoPackagist: regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]*(/[0-9A-Za-z][0-9A-Za-z._-]*)?$`),
	EcoPyPI:      regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]*$`),
	EcoRubyGems:  regexp.MustCompile(`^[0-9A-Za-z_][0-9A-Za-z._-]*$`),
	EcoNuGet:     regexp.MustCompile(`^[0-9A-Za-z_][0-9A-Za-z._-]*$`),
	EcoMaven:     regexp.MustCompile(`^[0-9A-Za-z_][0-9A-Za-z._-]*:[0-9A-Za-z_][0-9A-Za-z._-]*$`),
	// a path of Go starts with a host name, without a port or an account
	EcoGo: regexp.MustCompile(`^([0-9a-z-]+(\.[0-9a-z-]+)+(/[0-9A-Za-z._~!-]+)*|go|stdlib|toolchain)$`),
}

var reSystemName = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]*$`)

// ValidName tells whether name has the shape of the name of a package.
func ValidName(eco, name string) bool {
	re := names[eco]
	if re == nil {
		re = reSystemName
	}
	return len(name) <= maxShape && re.MatchString(name)
}

// shaped leaves out what is not a version or a name. A package without a
// version stays in the list, "not checked"; one without a name is counted in
// log, with its file.
func shaped(comps []Component, log *disk.Log) []Component {
	out := comps[:0]
	for _, c := range comps {
		if c.Version != "" && !ValidVersion(c.Ecosystem, c.Version) {
			c.Version, c.Raw, c.Exact = "", nil, false
		}
		badName := strings.Contains(c.Name, "://")
		if c.Kind == KindDependency || c.Kind == KindSystemPackage {
			badName = !ValidName(c.Ecosystem, c.Name)
		}
		if badName || c.Ecosystem != "" && !ValidName(c.Ecosystem, c.Package) {
			log.Add(disk.Unread{Path: c.Source, Code: disk.Hidden, Ecosystem: c.Ecosystem})
			continue
		}
		out = append(out, c)
	}
	return out
}

var (
	rePlainWord   = regexp.MustCompile(`^["'(\[]?[a-z]{1,14}[)\]"',.:;]*$`)
	rePlainNumber = regexp.MustCompile(`^#?\d{1,6}[).,:;]*$`)
)

// withoutQuotes keeps the ordinary words and the small numbers of a message of a
// parser: it quotes the line that it does not understand, with the address of
// a private registry when there is one.
func withoutQuotes(message string) string {
	words := strings.Fields(message)
	out := words[:0]
	for _, w := range words {
		if !rePlainWord.MatchString(strings.ToLower(w[:1])+w[1:]) && !rePlainNumber.MatchString(w) {
			w = "..."
		}
		if w == "..." && len(out) > 0 && out[len(out)-1] == "..." {
			continue
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}
