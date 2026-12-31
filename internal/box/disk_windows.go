package box

import (
	"os"
	"syscall"
)

// Windows controls access with ACLs. Open the lease without sharing and
// keep the handle until shutdown. Directory handles do not support Sync.
func privateDir(*os.File) error    { return nil }
func syncDirectory(*os.File) error { return nil }

func lockDirectory(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
