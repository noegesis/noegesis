//go:build !windows

package p2p

import (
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
	if syncErr != nil {
		return fmt.Errorf("p2p: fsync sign state dir %s: %w", dirPath, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("p2p: close sign state dir %s: %w", dirPath, closeErr)
	}
	return nil
}
