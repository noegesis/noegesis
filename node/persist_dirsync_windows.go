//go:build windows

package node

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func syncPersistDir(dirPath string) error {
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("node: open dir %s for fsync: %w", dirPath, err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	// Mirror p2p/wal_dirsync_win.go: FlushFileBuffers on a read-only directory
	// handle on Windows returns ERROR_ACCESS_DENIED; ignore ONLY that expected
	// error and fail closed on every other I/O error.
	if syncErr != nil && !errors.Is(syncErr, syscall.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("node: fsync dir %s: %w", dirPath, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("node: close dir %s after fsync: %w", dirPath, closeErr)
	}
	return nil
}
