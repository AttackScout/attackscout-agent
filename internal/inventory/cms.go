package inventory

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

type cmsProbe struct {
	product, label, file, pkg string
	re                        *regexp.Regexp
}

var cmsProbes = []cmsProbe{
	{"wordpress", "WordPress", "wp-includes/version.php", "", regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)},
	{"drupal", "Drupal", "core/lib/Drupal.php", "drupal/core", regexp.MustCompile(`const\s+VERSION\s*=\s*'([^']+)'`)},
	{"drupal", "Drupal", "includes/bootstrap.inc", "", regexp.MustCompile(`define\('VERSION',\s*'([^']+)'\)`)},
	{"joomla", "Joomla", "administrator/manifests/files/joomla.xml", "joomla/joomla-cms", regexp.MustCompile(`<version>([^<]+)</version>`)},
	{"prestashop", "PrestaShop", "app/AppKernel.php", "prestashop/prestashop", regexp.MustCompile(`const\s+VERSION\s*=\s*'([^']+)'`)},
	{"prestashop", "PrestaShop", "config/settings.inc.php", "prestashop/prestashop", regexp.MustCompile(`define\('_PS_VERSION_',\s*'([^']+)'\)`)},
}

// CMS detects WordPress, Drupal, Joomla and PrestaShop with their plugins,
// modules, extensions and themes. What could not be read goes to log.
func CMS(root string, log *disk.Log) []Component {
	var out []Component
	found := map[string]bool{}
	for _, p := range cmsProbes {
		if found[p.product] {
			continue
		}
		path := filepath.Join(root, filepath.FromSlash(p.file))
		data, err := disk.ReadSmall(path)
		if err != nil {
			log.Err(path, err)
			continue
		}
		m := p.re.FindSubmatch(data)
		if m == nil {
			continue
		}
		found[p.product] = true
		c := Component{Kind: KindCMS, Product: p.product, Name: p.label, Version: string(m[1]), Source: path, Exact: true}
		if p.pkg != "" {
			c.Ecosystem, c.Package = EcoPackagist, p.pkg
		}
		out = append(out, c)
	}
	if found["wordpress"] {
		out = append(out, wordpressExtras(root, log)...)
	}
	if found["drupal"] {
		out = append(out, drupalExtras(root, log)...)
	}
	if found["joomla"] {
		out = append(out, joomlaExtras(root, log)...)
	}
	return out
}

// located gives the directory of the site to the CMS found there.
func located(cs []Component, dir string) []Component {
	for i := range cs {
		Locate(&cs[i], dir)
	}
	return cs
}

// cmsDirs are the directories that a CMS has: the one above may be a site.
var cmsDirs = map[string]bool{"wp-includes": true, "core": true, "includes": true, "administrator": true, "app": true, "config": true}

var reHeader = regexp.MustCompile(`(?im)^[\s*#@/]*(Plugin Name|Theme Name|Version):\s*(.+?)\s*$`)

// header reads "Name: value" lines in the first 8 KB of a file.
func header(path string, log *disk.Log) map[string]string {
	out := map[string]string{}
	fh, _, err := disk.Open(path)
	if err != nil {
		log.Err(path, err)
		return out
	}
	defer func() { _ = fh.Close() }()
	buf := make([]byte, 8192)
	n, err := io.ReadFull(fh, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		log.Err(path, err)
	}
	for _, m := range reHeader.FindAllSubmatch(buf[:n], -1) {
		k := strings.ToLower(string(m[1]))
		if _, ok := out[k]; !ok {
			out[k] = string(m[2])
		}
	}
	return out
}

// isDir also accepts a link to a directory: plugins are often shared so.
func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func wordpressExtras(root string, log *disk.Log) []Component {
	var out []Component
	plugins := filepath.Join(root, "wp-content", "plugins")
	entries, err := os.ReadDir(plugins)
	log.Err(plugins, err)
	for _, e := range entries {
		var files []string
		if isDir(filepath.Join(plugins, e.Name())) {
			files, _ = filepath.Glob(filepath.Join(plugins, e.Name(), "*.php"))
		} else if strings.HasSuffix(e.Name(), ".php") {
			files = []string{filepath.Join(plugins, e.Name())}
		}
		for _, f := range files {
			h := header(f, log)
			if h["plugin name"] == "" {
				continue
			}
			out = append(out, Component{Kind: KindCMSPlugin, Name: h["plugin name"], Version: h["version"], Source: f, Exact: h["version"] != ""})
			break
		}
	}
	themes := filepath.Join(root, "wp-content", "themes")
	entries, err = os.ReadDir(themes)
	log.Err(themes, err)
	for _, e := range entries {
		if !isDir(filepath.Join(themes, e.Name())) {
			continue
		}
		f := filepath.Join(themes, e.Name(), "style.css")
		h := header(f, log)
		if h["theme name"] != "" {
			out = append(out, Component{Kind: KindCMSTheme, Name: h["theme name"], Version: h["version"], Source: f, Exact: h["version"] != ""})
		}
	}
	return out
}

var (
	reInfoVersion = regexp.MustCompile(`(?m)^version:\s*['"]?([^'"\s]+)['"]?`)
	reInfoName    = regexp.MustCompile(`(?m)^name:\s*['"]?([^'"\n]+?)['"]?\s*$`)
	reDrupalCore  = regexp.MustCompile(`^\d+\.x-(.+)$`)
)

// drupalVersion turns "8.x-1.5" into the Composer version "1.5.0".
func drupalVersion(v string) string {
	if m := reDrupalCore.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	rel, suffix, _ := strings.Cut(v, "-")
	if strings.Count(rel, ".") == 1 {
		rel += ".0"
	}
	if suffix != "" {
		return rel + "-" + suffix
	}
	return rel
}

func drupalExtras(root string, log *disk.Log) []Component {
	var out []Component
	for _, sub := range []struct{ dir, kind string }{
		{"modules", KindCMSModule}, {"themes", KindCMSTheme},
		{filepath.Join("web", "modules"), KindCMSModule}, {filepath.Join("web", "themes"), KindCMSTheme},
	} {
		base := filepath.Join(root, sub.dir)
		for _, pattern := range []string{filepath.Join(base, "*", "*.info.yml"), filepath.Join(base, "contrib", "*", "*.info.yml")} {
			files, _ := filepath.Glob(pattern)
			for _, f := range files {
				data, err := disk.ReadSmall(f)
				if err != nil {
					log.Err(f, err)
					continue
				}
				m := reInfoVersion.FindSubmatch(data)
				if m == nil || strings.Contains(string(m[1]), "VERSION") {
					continue // custom code without a release
				}
				machine := strings.TrimSuffix(filepath.Base(f), ".info.yml")
				name := machine
				if n := reInfoName.FindSubmatch(data); n != nil {
					name = string(n[1])
				}
				out = append(out, Component{Kind: sub.kind, Name: name, Version: drupalVersion(string(m[1])),
					Ecosystem: EcoPackagist, Package: "drupal/" + machine, Source: f, Exact: true})
			}
		}
	}
	return out
}

type joomlaManifest struct {
	XMLName xml.Name
	Type    string `xml:"type,attr"`
	Name    string `xml:"name"`
	Version string `xml:"version"`
}

func joomlaExtras(root string, log *disk.Log) []Component {
	var out []Component
	patterns := []struct{ glob, kind string }{
		{"administrator/components/*/*.xml", KindCMSExtension},
		{"components/*/*.xml", KindCMSExtension},
		{"modules/*/*.xml", KindCMSExtension},
		{"administrator/modules/*/*.xml", KindCMSExtension},
		{"plugins/*/*/*.xml", KindCMSExtension},
		{"templates/*/templateDetails.xml", KindCMSTheme},
		{"administrator/templates/*/templateDetails.xml", KindCMSTheme},
	}
	seen := map[string]bool{}
	for _, p := range patterns {
		files, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(p.glob)))
		for _, f := range files {
			data, err := disk.ReadSmall(f)
			if err != nil {
				log.Err(f, err)
				continue
			}
			var m joomlaManifest
			if xml.Unmarshal(data, &m) != nil || m.XMLName.Local != "extension" || m.Name == "" || m.Version == "" {
				continue
			}
			k := m.Name + "\x00" + m.Version
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Component{Kind: p.kind, Name: strings.TrimSpace(m.Name), Version: strings.TrimSpace(m.Version), Source: f, Exact: true})
		}
	}
	return out
}
