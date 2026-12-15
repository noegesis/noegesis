package node

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

const (
	dataDirLockFile        = "LOCK"
	maxLockHolderReadBytes = 128
)

// ErrDataDirLocked is returned when another process (or an already-open node
// instance) holds the OS-enforced exclusive lock on a data directory.
var ErrDataDirLocked = errors.New("node: data directory is already locked by another process")

// DataDirLock represents an OS-enforced exclusive lock on <dataDir>/LOCK.
// On Linux/macOS it is backed by flock(LOCK_EX|LOCK_NB) on a non-inheritable
// file descriptor; on Windows it is backed by CreateFile with sharemode=0
// (exclusive handle, non-inheritable). The lock file is intentionally never
// unlinked on Close to avoid unlink-vs-open races; the OS kernel releases the
// lock automatically on Close or abrupt process termination (e.g. SIGKILL /
// TerminateProcess).
type DataDirLock struct {
	mu   sync.Mutex
	path string
	f    *os.File
}

// Path returns the full path of the lock file (<dataDir>/LOCK).
func (l *DataDirLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Close releases the OS-enforced exclusive lock. Safe to call multiple times
// or concurrently; never removes the lock file.
func (l *DataDirLock) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	f := l.f
	l.f = nil
	l.mu.Unlock()
	if f == nil {
		return nil
	}
	return f.Close()
}

func writeLockHolderMetadata(f *os.File) {
	if f == nil {
		return
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d\n", os.Getpid())
	_ = f.Sync()
}

func sanitizeLockHolderInfo(raw []byte) string {
	if len(raw) > maxLockHolderReadBytes {
		raw = raw[:maxLockHolderReadBytes]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}
