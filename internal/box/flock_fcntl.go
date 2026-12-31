//go:build aix || solaris

package box

import (
	"os"
	"syscall"
)

func exclusive(f *os.File) error {
	return syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK})
}
