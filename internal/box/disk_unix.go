//go:build unix

package box

import (
	"os"
	"syscall"
)

func privateDir(dir *os.File) error {
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0700 {
		return dir.Chmod(0700)
	}
	return nil
}

func lockDirectory(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := exclusive(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func syncDirectory(f *os.File) error { return f.Sync() }
