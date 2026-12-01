package inventory

import (
	"path/filepath"
	"testing"
)

func TestLocate(t *testing.T) {
	root := filepath.FromSlash("/var/www/site")
	lock := filepath.Join(root, "package-lock.json")
	cases := []struct {
		c         Component
		path, how string
	}{
		{Component{Kind: KindDependency, Source: lock}, root, "file"},
		{Component{Kind: KindCMS, Source: filepath.Join(root, "wp-includes", "version.php")}, root, "file"},
		{Component{Kind: KindRuntime, Source: "configuration hint"}, "", "hint"},
		{Component{Kind: KindWebServer, Source: "no-such-binary-xyz -v"}, "", "command"},
		{Component{Kind: KindDependency, Source: lock, InstallPath: "/kept", DetectedBy: "file"}, "/kept", "file"},
	}
	for _, tc := range cases {
		c := tc.c
		Locate(&c, root)
		if c.InstallPath != tc.path || c.DetectedBy != tc.how {
			t.Errorf("%q: got (%q, %q), want (%q, %q)", tc.c.Source, c.InstallPath, c.DetectedBy, tc.path, tc.how)
		}
	}
}
