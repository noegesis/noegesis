//go:build windows

package p2p

import (
	"errors"
	"fmt"
	"os"
)

func syncWALDir(dirPath string) error {
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("p2p: open sign state dir %s: %w", dirPath, err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	// On Windows, FlushFileBuffers on a directory handle opened read-only via
	// os.Open returns ERROR_ACCESS_DENIED (matched by os.ErrPermission) or
	// ERROR_INVALID_HANDLE (matched by os.ErrInvalid). Ignore ONLY those
	// expected directory-handle errors and fail closed on every other I/O error.
	if syncErr != nil && !errors.Is(syncErr, os.ErrPermission) && !errors.Is(syncErr, os.ErrInvalid) {
		return fmt.Errorf("p2p: fsync sign state dir %s: %w", dirPath, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("p2p: close sign state dir %s: %w", dirPath, closeErr)
	}
	return nil
}
