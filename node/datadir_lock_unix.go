//go:build !windows

package node

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// AcquireDataDirLock acquires an OS-enforced exclusive non-blocking file lock
// on <dataDir>/LOCK via flock(LOCK_EX|LOCK_NB). Returns ErrDataDirLocked if
// another process (or another open handle in this process) holds the lock.
func AcquireDataDirLock(dataDir string) (*DataDirLock, error) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return nil, fmt.Errorf("node: empty data directory for lock")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("node: create data dir %s: %w", dir, err)
	}
	lockPath := filepath.Join(dir, dataDirLockFile)

	// Go sets O_CLOEXEC automatically on Unix so child processes never inherit
	// the lock descriptor. O_NOFOLLOW atomically refuses symlink lock files.
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("node: refusing symlink lock file %s: %w", lockPath, err)
		}
		return nil, fmt.Errorf("node: open lock file %s: %w", lockPath, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("node: stat lock file %s: %w", lockPath, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("node: lock file %s is not a regular file", lockPath)
	}

	var flockErr error
	for {
		flockErr = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(flockErr, syscall.EINTR) {
			break
		}
	}
	if flockErr != nil {
		if errors.Is(flockErr, syscall.EWOULDBLOCK) || errors.Is(flockErr, syscall.EAGAIN) {
			var buf [maxLockHolderReadBytes]byte
			n, _ := io.ReadFull(f, buf[:])
			_ = f.Close()
			if holder := sanitizeLockHolderInfo(buf[:n]); holder != "" {
				return nil, fmt.Errorf("%w: %s (%s)", ErrDataDirLocked, dir, holder)
			}
			return nil, fmt.Errorf("%w: %s", ErrDataDirLocked, dir)
		}
		_ = f.Close()
		return nil, fmt.Errorf("node: flock %s: %w", lockPath, flockErr)
	}

	writeLockHolderMetadata(f)
	return &DataDirLock{path: lockPath, f: f}, nil
}
