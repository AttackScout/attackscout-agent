package scan

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/vulns"
)

const (
	maxDepth = 64
	maxFiles = 200000
)

// skipDirs are not walked into (still checked themselves).
var skipDirs = map[string]bool{"node_modules": true, "vendor": true}

type sensitiveRule struct {
	id       string
	severity Severity
	what     string // i18n key of the file kind
	fix      string // i18n key of the advice
}

var (
	ruleEnv       = sensitiveRule{"sensitive-env", Critical, "what.env", "fix.sensitive-env"}
	ruleEnvSample = sensitiveRule{"sensitive-env-sample", Low, "what.env-sample", "fix.sensitive-env-sample"}
	ruleVCS       = sensitiveRule{"sensitive-vcs", High, "what.vcs", "fix.sensitive-vcs"}
	ruleBackup    = sensitiveRule{"sensitive-backup", High, "what.backup", "fix.sensitive-backup"}
	ruleDump      = sensitiveRule{"sensitive-backup", Critical, "what.dump", "fix.sensitive-dump"}
	rulePHPInfo   = sensitiveRule{"sensitive-phpinfo", Medium, "what.phpinfo", "fix.sensitive-phpinfo"}
	ruleDSStore   = sensitiveRule{"sensitive-ds-store", Low, "what.ds-store", "fix.sensitive-ds-store"}
	ruleComposer  = sensitiveRule{"sensitive-composer", Low, "what.composer", "fix.sensitive-composer"}
	ruleAuthJSON  = sensitiveRule{"sensitive-auth-json", Critical, "what.auth-json", "fix.sensitive-auth-json"}
	ruleLog       = sensitiveRule{"sensitive-log", Medium, "what.log", "fix.sensitive-log"}
	ruleHtpasswd  = sensitiveRule{"sensitive-htpasswd", Medium, "what.htpasswd", "fix.sensitive-htpasswd"}
	ruleKey       = sensitiveRule{"sensitive-private-key", Critical, "what.key", "fix.sensitive-private-key"}
	ruleTFState   = sensitiveRule{"sensitive-tfstate", Critical, "what.tfstate", "fix.sensitive-tfstate"}
)

var backupSuffixes = []string{".sql", ".sql.gz", ".sql.zip", ".dump", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".7z", ".rar", ".bak", ".old", ".orig", ".save", ".swp", "~"}

// PublicDirs are the names that the frameworks give to the web root inside of
// the project: public (Laravel, Symfony, Rails), web (Drupal, Yii), pub
// (Magento), webroot (CakePHP)...
var PublicDirs = map[string]bool{"public": true, "web": true, "pub": true, "webroot": true, "docroot": true, "wwwroot": true, "dist": true, "build": true}

// hostDirs are the names that the hosting providers give to it.
var hostDirs = map[string]bool{"www": true, "htdocs": true, "public_html": true, "html": true, "httpdocs": true, "httpsdocs": true}

// served tells whether a directory of a project, or one above it, is made to
// be served by a web server.
func served(rel string) bool {
	return slices.ContainsFunc(strings.Split(strings.ToLower(rel), "/"), func(d string) bool { return PublicDirs[d] || hostDirs[d] })
}

// webRoots are the places where the web servers look for their sites.
var webRoots = []string{"/var/www", "/srv/www", "/usr/share/nginx/html", "/usr/local/www", "/usr/local/apache2/htdocs", "/inetpub/wwwroot", "/xampp/htdocs", "/opt/lampp/htdocs"}

// onlyServed are the names that nobody gives to a repository.
var onlyServed = map[string]bool{"public_html": true, "httpdocs": true, "httpsdocs": true, "htdocs": true, "wwwroot": true, "webroot": true, "docroot": true}

// ServedRoot tells whether the directory given to --root is known to be served:
// --repository does not clear its .git then. A repository may be called www, web
// or public: in a CI job (ci), or for the last two, the name alone proves nothing.
func ServedRoot(root string, ci bool) bool {
	names := []string{root}
	if abs, err := filepath.Abs(root); err == nil {
		names = append(names, abs)
		if real, err := disk.Real(abs); err == nil {
			names = append(names, real)
		}
	}
	for _, n := range names {
		n = filepath.Clean(n)
		p := strings.ToLower(filepath.ToSlash(strings.TrimPrefix(n, filepath.VolumeName(n))))
		if slices.ContainsFunc(webRoots, func(w string) bool { return p == w || strings.HasPrefix(p, w+"/") }) {
			return true
		}
		base := path.Base(p)
		if onlyServed[base] || !ci && hostDirs[base] {
			return true
		}
		if PublicDirs[base] || hostDirs[base] {
			// path: public, in a repository whose .git is above
			if _, err := os.Stat(filepath.Join(filepath.Dir(n), ".git")); err == nil {
				return true
			}
		}
	}
	return false
}

// classify returns the rule matching a file or directory name, if any.
// atRoot tells whether the entry sits directly in the web root.
func classify(name string, dir, atRoot bool) *sensitiveRule {
	lower := strings.ToLower(name)
	if dir {
		switch lower {
		case ".git", ".svn", ".hg", ".bzr":
			return &ruleVCS
		}
		return nil
	}
	switch {
	case lower == ".env.example" || lower == ".env.sample" || lower == ".env.dist":
		return &ruleEnvSample
	case lower == ".env" || strings.HasPrefix(lower, ".env."):
		return &ruleEnv
	case lower == "auth.json":
		return &ruleAuthJSON
	case lower == "phpinfo.php" || lower == "info.php" || lower == "php_info.php":
		return &rulePHPInfo
	case lower == ".ds_store":
		return &ruleDSStore
	case atRoot && (lower == "composer.json" || lower == "composer.lock"):
		return &ruleComposer
	case lower == ".htpasswd":
		return &ruleHtpasswd
	case lower == "terraform.tfstate" || strings.HasSuffix(lower, ".tfstate") || strings.HasSuffix(lower, ".tfstate.backup"):
		return &ruleTFState
	case lower == "debug.log" || lower == "error_log" || strings.HasSuffix(lower, ".log"):
		return &ruleLog
	case lower == "id_rsa" || lower == "id_ed25519" || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".p12") || strings.HasSuffix(lower, ".pfx"):
		return &ruleKey
	}
	for _, s := range backupSuffixes {
		if strings.HasSuffix(lower, s) {
			if strings.Contains(lower, ".sql") || strings.HasSuffix(lower, ".dump") || strings.Contains(lower, "wp-config") || strings.Contains(lower, ".env") {
				return &ruleDump
			}
			return &ruleBackup
		}
	}
	return nil
}

// CheckSensitive reports sensitive files in the web root. It reads names
// only: the content of a file is never opened. log receives the directories not
// read, and the links that lead out of the root: the server follows them.
func CheckSensitive(root string, log *disk.Log) []Finding {
	out, _ := checkSensitive(root, sensitiveOptions{}, log)
	return out
}

// sensitiveOptions: Repository, the root is a checkout of source code; Served, it
// is made to be served all the same; Databases, the directory of --db.
type sensitiveOptions struct {
	Repository, Served bool
	Databases          string
}

// checkSensitive: in a checkout of source code (repository), the directory of
// Git is where it must be, unless a web server would serve it. The ones that are
// accepted are returned: the report names them. The archives of the CVE databases, one by
// one, are the only files left out.
func checkSensitive(root string, o sensitiveOptions, log *disk.Log) (out []Finding, accepted []string) {
	walk := disk.Walker{Root: root, MaxDepth: maxDepth, MaxFiles: maxFiles, Log: log}
	_ = walk.Do(func(e disk.Entry) bool {
		r := classify(e.Name, e.Dir, e.Depth == 0)
		switch {
		case r == &ruleVCS && o.Repository && !o.Served && !served(path.Dir(e.Rel)):
			accepted = append(accepted, e.Rel)
			return false
		case r == &ruleBackup && !e.Dir && !e.Link && vulns.OwnArchive(o.Databases, e.Path):
			return false
		case r != nil:
			out = append(out, Finding{ID: r.id, Severity: r.severity, Path: e.Path,
				Title: i18n.M("sensitive.found", i18n.M(r.what), e.Rel),
				Fix:   i18n.M(r.fix)})
			return false
		}
		return !skipDirs[e.Name]
	})
	return out, accepted
}
