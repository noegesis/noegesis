//go:build windows

package p2p

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func syncWALDir(dirPath string) error {
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("p2p: open sign state dir %s: %w", dirPath, err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	// On Windows, FlushFileBuffers on a directory handle opened read-only via
	// os.Open returns ERROR_ACCESS_DENIED. Ignore ONLY that expected error and
	// fail closed on every other I/O error (Round-11 P1 #5).
	if syncErr != nil && !errors.Is(syncErr, syscall.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("p2p: fsync sign state dir %s: %w", dirPath, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("p2p: close sign state dir %s: %w", dirPath, closeErr)
	}
	return nil
}
