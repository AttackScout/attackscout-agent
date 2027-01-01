package disk

import (
	"errors"
	"os"
	"path/filepath"
)

var errLinks = errors.New("too many links")

// Real resolves the links of a path, the junctions (mklink /J) included. They need
// no right and are the usual links of a site under IIS, but Go only follows the symbolic
// ones: filepath.EvalSymlinks leaves a junction at the end of a path as it is, so
// that a walk finds nothing, and refuses one in the middle (C:\site\current\public).
func Real(p string) (string, error) {
	// "." and ".." may stand behind a junction too
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	left := 255
	real, err := resolve(abs, &left)
	if err != nil {
		return "", err
	}
	// no link is left: this gives the long names, C:\PROGRA~1 is C:\Program Files
	if long, err := filepath.EvalSymlinks(real); err == nil {
		real = long
	}
	return real, nil
}

// resolve follows the links from the volume down: the parent first.
func resolve(p string, left *int) (string, error) {
	dir := filepath.Dir(p)
	if dir == p {
		return p, nil
	}
	parent, err := resolve(dir, left)
	if err != nil {
		return "", err
	}
	p = filepath.Join(parent, filepath.Base(p))
	st, err := os.Lstat(p)
	if err != nil || st.IsDir() || st.Mode().IsRegular() {
		return p, err
	}
	target, err := os.Readlink(p)
	if err != nil {
		if st, serr := os.Stat(p); serr == nil && !st.IsDir() {
			return p, nil // a special file
		}
		return "", err // a directory that cannot be followed: never "nothing there"
	}
	if *left--; *left < 0 {
		return "", errLinks
	}
	return resolve(follow(parent, target), left)
}

// follow gives the place that a link of the directory parent leads to. A target that
// starts with a separator has no drive letter: it is on the volume of the link.
func follow(parent, target string) string {
	switch {
	case filepath.IsAbs(target):
		return target
	case target != "" && os.IsPathSeparator(target[0]):
		return filepath.VolumeName(parent) + target
	}
	return filepath.Join(parent, target)
}
