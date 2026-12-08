//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockWalletFile acquires an exclusive OS-level flock on "<walletPath>.lock"
// so concurrent CLI invocations (especially stateful WOTS+ sign-p2mr) cannot
// interleave read-modify-write cycles or reuse a one-time WOTS+ slot.
func lockWalletFile(walletPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(walletPath), 0o700); err != nil {
		return nil, err
	}
	lockPath := walletPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("wallet: open lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("wallet: flock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
