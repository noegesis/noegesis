//go:build windows

package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	winErrorSharingViolation syscall.Errno = 32
	winErrorLockViolation    syscall.Errno = 33
)

// AcquireDataDirLock acquires an OS-enforced exclusive non-blocking file lock
// on <dataDir>/LOCK using CreateFile with sharemode=0 (zero sharing) and a
// non-inheritable handle (sa=nil). Returns ErrDataDirLocked if another process
// (or another open handle in this process) holds the lock.
func AcquireDataDirLock(dataDir string) (*DataDirLock, error) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return nil, fmt.Errorf("node: empty data directory for lock")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("node: create data dir %s: %w", dir, err)
	}
	lockPath := filepath.Join(dir, dataDirLockFile)
	pathPtr, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, fmt.Errorf("node: lock file path %s: %w", lockPath, err)
	}

	// sharemode=0 enforces exclusive OS-level access (no other open can succeed
	// until CloseHandle or process exit). sa=nil marks the handle non-inheritable.
	// FILE_FLAG_OPEN_REPARSE_POINT prevents following a symlink/reparse point.
	h, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, winErrorSharingViolation) || errors.Is(err, winErrorLockViolation) {
			return nil, fmt.Errorf("%w: %s", ErrDataDirLocked, dir)
		}
		return nil, fmt.Errorf("node: lock file %s: %w", lockPath, err)
	}

	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("node: stat lock file %s: %w", lockPath, err)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("node: refusing symlink/reparse point lock file %s", lockPath)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("node: lock file %s is a directory", lockPath)
	}

	f := os.NewFile(uintptr(h), lockPath)
	writeLockHolderMetadata(f)
	return &DataDirLock{path: lockPath, f: f}, nil
}
