//go:build unix

package disk

import "syscall"

// nonblock: opening a named pipe returns at once.
const nonblock = syscall.O_NONBLOCK
