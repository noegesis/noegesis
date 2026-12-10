//go:build !windows

package node

import "syscall"

func createTestFIFO(path string) error {
	return syscall.Mkfifo(path, 0o600)
}
