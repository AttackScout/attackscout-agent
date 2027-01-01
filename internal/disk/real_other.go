//go:build !windows

package disk

import "path/filepath"

// Real resolves the links of a path.
func Real(p string) (string, error) { return filepath.EvalSymlinks(p) }
