//go:build unix

package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A program that never answers does not stop the analysis.
func TestLocalExec(t *testing.T) {
	dir := t.TempDir()
	for name, script := range map[string]string{"quick": "echo quick 1.2.3", "mute": "sleep 600"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { //nolint:gosec // must be run
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := LocalExec("quick"); err != nil || out != "quick 1.2.3\n" {
		t.Error(out, err)
	}
	defer func(d time.Duration) { execTime = d }(execTime)
	execTime = 100 * time.Millisecond
	start := time.Now()
	if _, err := LocalExec("mute"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*time.Second {
		t.Error(err, time.Since(start))
	}
}
