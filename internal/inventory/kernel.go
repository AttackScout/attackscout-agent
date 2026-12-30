package inventory

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/attackscout/attackscout-agent/internal/disk"
)

// reKernelImage recognizes the packages that hold a kernel to start, without
// the headers and the tools, which containers have too.
var reKernelImage = regexp.MustCompile(`^linux-image-.*\d+\.\d+|^kernel(-[a-z0-9]+)?-core$|^kernel$|^linux-(lts|virt|edge|stable|rpi\d?|asahi|elm|gru|starfive|tiny[a-z-]*)$`)

// IsKernelImage tells whether a system package holds a kernel to start.
func IsKernelImage(name string) bool { return reKernelImage.MatchString(name) }

// RunningKernel returns the version of the kernel that runs, as "uname -r"
// prints it, read under sysroot; "" when it is not known.
func RunningKernel(sysroot string) string {
	if sysroot == "" {
		return ""
	}
	data, err := disk.ReadSmall(filepath.Join(sysroot, "proc", "sys", "kernel", "osrelease"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// reApkRelease is the end of the version of an Alpine package.
var reApkRelease = regexp.MustCompile(`-r(\d+)$`)

// Runs tells whether running, the answer of "uname -r", is the kernel of this
// package: "6.1.0-50-amd64" for linux-image-6.1.0-50-amd64,
// "5.14.0-687.el9.x86_64" for kernel-core 5.14.0-687.el9, "6.12.123-0-lts" for
// linux-lts 6.12.123-r0.
func (c Component) Runs(running string) bool {
	if running == "" || !IsKernelImage(c.Name) {
		return false
	}
	if rest, ok := strings.CutPrefix(c.Name, "linux-image-"); ok {
		return strings.TrimPrefix(rest, "unsigned-") == running
	}
	if strings.HasPrefix(c.Name, "kernel") {
		// the variants add "+rt" or "+64k" to the version
		v, _, _ := strings.Cut(running, "+")
		return v == c.Version || strings.HasPrefix(v, c.Version+".")
	}
	return running == reApkRelease.ReplaceAllString(c.Version, "-$1")+"-"+strings.TrimPrefix(c.Name, "linux-")
}
