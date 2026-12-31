//go:build !unix && !windows

package box

import "os"

func privateDir(*os.File) error              { return os.ErrInvalid }
func syncDirectory(*os.File) error           { return os.ErrInvalid }
func lockDirectory(string) (*os.File, error) { return nil, os.ErrInvalid }
