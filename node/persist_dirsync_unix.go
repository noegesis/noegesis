//go:build !windows

package node

import (
	"fmt"
	"os"
)

func syncPersistDir(dirPath string) error {
	dir, err := os.Open(dirPath)
	if err != nil {
		return fmt.Errorf("node: open dir %s for fsync: %w", dirPath, err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return fmt.Errorf("node: fsync dir %s: %w", dirPath, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("node: close dir %s after fsync: %w", dirPath, closeErr)
	}
	return nil
}
