package i18n

import (
	"strings"
	"testing"
)

func TestExplainFamilies(t *testing.T) {
	cases := map[string]string{
		"php-eol": "eol", "php-eol-soon": "eol-soon", "nginx-patch-behind": "patch", "header-hsts-missing": "hsts",
		"header-csp-missing": "headers", "server-tokens": "banner", "directory-listing": "banner", "x-powered-by": "banner",
		"sensitive-env": "sensitive", "sensitive-phpinfo": "phpinfo", "phpinfo-exposed": "phpinfo", "perm-dir-777": "perm",
		"cert-expired": "cert", "wpconfig-debug": "wordpress", "cert-valid": "", "wpconfig-unreadable": "", "php-version": "",
	}
	for id, want := range cases {
		if got := familyOf(id, false); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	if familyOf("vulnerable-component", true) != "kev" || familyOf("vulnerable-component", false) != "cve" {
		t.Fatal("cve families")
	}
	for name, f := range families {
		for i := 0; i < 2; i++ {
			if f.plain[i] == "" || f.risk[i] == "" || f.action[i] == "" || !strings.HasPrefix(f.guide[i], "/") {
				t.Errorf("%s: incomplete text %d", name, i)
			}
		}
		if !strings.HasPrefix(f.guide[1], "/fr") || !strings.HasPrefix(f.guide[0], "/en") {
			t.Errorf("%s: guide language", name)
		}
	}
	e, ok := Explain("sensitive-env", false, "fr")
	if !ok || !strings.Contains(e.Plain, "fichier") || !strings.HasSuffix(e.Guide, "/fr?utm_source=attackscout-agent&utm_medium=cli&utm_campaign=explain") {
		t.Fatalf("%+v", e)
	}
	if _, ok := Explain("php-version", false, "en"); ok {
		t.Fatal("informational finding explained")
	}
}
