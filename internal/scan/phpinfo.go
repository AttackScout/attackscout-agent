package scan

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/i18n"
)

// phpinfo pages are searched in small PHP files near the top of the web root.
const (
	phpinfoMaxDepth = 3
	phpinfoMaxSize  = 64 << 10
)

var (
	rePHPInfoCall = regexp.MustCompile(`(?i)\bphpinfo\s*\(`)
	// phpinfoSkip: code of the CMS and libraries, never a test page.
	phpinfoSkip = map[string]bool{"node_modules": true, "vendor": true, "wp-includes": true, "wp-admin": true, "core": true, "libraries": true}
)

// CheckPHPInfo reports PHP files that call phpinfo() under any name: such a
// page prints the configuration, paths and environment of the server. The
// files named phpinfo.php or info.php are already reported by name. log
// receives what could not be read, not the files left out by design.
func CheckPHPInfo(root string, log *disk.Log, within ...string) []Finding {
	var out []Finding
	walk := disk.Walker{Root: root, MaxDepth: phpinfoMaxDepth, Shallow: true, MaxFiles: maxFiles, Within: within, Log: log}
	_ = walk.Do(func(e disk.Entry) bool {
		if e.Dir {
			return !phpinfoSkip[strings.ToLower(e.Name)] && !strings.HasPrefix(e.Name, ".")
		}
		if !strings.EqualFold(filepath.Ext(e.Name), ".php") {
			return false
		}
		if r := classify(e.Name, false, false); r != nil && r.id == rulePHPInfo.id {
			return false
		}
		info, err := e.Info()
		if err == nil && info.Mode().IsRegular() && info.Size() > phpinfoMaxSize {
			return false
		}
		data, err := disk.ReadFile(e.Path, phpinfoMaxSize)
		if err != nil {
			log.Err(e.Path, err)
			return false
		}
		if rePHPInfoCall.Match(stripPHPCommentsBytes(data)) {
			out = append(out, Finding{ID: "phpinfo-exposed", Severity: Medium, Path: e.Path, Certainty: "high",
				Title: i18n.M("phpinfo.found", e.Rel), Fix: i18n.M("fix.sensitive-phpinfo")})
		}
		return false
	})
	return out
}

func stripPHPCommentsBytes(b []byte) []byte { return []byte(stripPHPComments(string(b))) }
