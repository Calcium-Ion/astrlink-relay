//go:build unix

package main

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestCoreLimit(t *testing.T) {
	// Changing a hard rlimit is irreversible for this process.
	if os.Getenv("RELAY_TEST_CORE_LIMIT") == "1" {
		if err := disableCoreDumps(); err != nil {
			t.Fatal(err)
		}
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &limit); err != nil || limit.Cur != 0 || limit.Max != 0 {
			t.Fatal(limit, err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCoreLimit$")
	cmd.Env = append(os.Environ(), "RELAY_TEST_CORE_LIMIT=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
}
