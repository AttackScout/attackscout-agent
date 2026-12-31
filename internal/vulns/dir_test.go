package vulns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/inventory"
)

func TestDefaultDirNeverTemporary(t *testing.T) {
	no := func() (string, error) { return "", errors.New("neither $XDG_CACHE_HOME nor $HOME are defined") }
	if d, err := defaultDir(no, 1000); d != "" || !errors.Is(err, ErrNoDir) {
		t.Error(d, err)
	}
	if d, err := defaultDir(no, 0); d != filepath.Join(systemCache, dirName) || err != nil {
		t.Error(d, err)
	}
	home := t.TempDir()
	if d, err := defaultDir(func() (string, error) { return filepath.Join(home, ".cache"), nil }, 1000); d != filepath.Join(home, ".cache", dirName) || err != nil {
		t.Error(d, err)
	}
}

func TestMissingGaps(t *testing.T) {
	us := []disk.Unread{{Path: "a", Code: disk.Damaged}, {Path: "p", Code: disk.DirectOnly, Ecosystem: "Maven"}}
	for range 12 {
		us = append(us, disk.Unread{Path: "b", Code: disk.Denied})
	}
	gs := MissingGaps(us)
	if len(gs) != 2 || gs[0].Code != GapUnread || !gs[0].Blocks() || gs[0].Packages != 13 || len(gs[0].Names) != maxNames ||
		gs[1].Code != GapPartialList || gs[1].Blocks() || gs[1].Ecosystem != "Maven" || gs[1].State() != StatePartial {
		t.Errorf("%+v", gs)
	}
	if MissingGaps(nil) != nil {
		t.Error("nothing missing")
	}
}

// An index that lost a file gave no vulnerability, and no error.
func TestIndexWithoutItsFiles(t *testing.T) {
	comps := []inventory.Component{{Kind: inventory.KindDependency, Name: "lodash", Version: "4.17.20", Ecosystem: "npm", Package: "lodash", Exact: true}}
	for _, part := range []string{allReleases, recordsPart} {
		dir := writeDB(t)
		o := Offline{Dir: dir}
		if r := o.Match(context.Background(), comps); len(r.Vulns[0]) != 1 {
			t.Fatalf("%+v", r)
		}
		x, ok := loadIndex(dir, "npm")
		if !ok {
			t.Fatal("no index")
		}
		if err := os.Remove(filepath.Join(x.dir, partFile(part))); err != nil {
			t.Fatal(err)
		}
		r := o.Match(context.Background(), comps)
		if r.Checked["npm"] || len(r.Gaps) != 1 || r.Gaps[0].Code != GapDatabase {
			t.Errorf("%s: %+v", part, r)
		}
	}
}

func TestRefusedDatabase(t *testing.T) {
	comps := []inventory.Component{{Kind: inventory.KindDependency, Name: "lodash", Version: "4.17.20", Ecosystem: "npm", Package: "lodash", Exact: true}}
	r := Offline{Err: ErrAccount}.Match(context.Background(), comps)
	if len(r.Gaps) != 1 || r.Gaps[0].Code != GapRefused || !strings.Contains(r.Gaps[0].Detail, "account") || !r.Gaps[0].Blocks() {
		t.Errorf("%+v", r)
	}
	if LoadKEV("") != nil {
		t.Error("KEV read from the current directory")
	}
	if _, ok := LoadEPSS("", nil); ok {
		t.Error("EPSS read from the current directory")
	}
}
