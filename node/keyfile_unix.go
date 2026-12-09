//go:build !windows

package node

import (
	"fmt"
	"os"
	"syscall"
)

func checkKeyFileUID(fileUID uint32, euid int, path string) error {
	if euid < 0 || fileUID != uint32(euid) {
		return fmt.Errorf("%w: %s is owned by uid %d, expected current euid %d", ErrInsecureKeyFileOwner, path, fileUID, euid)
	}
	return nil
}

func checkKeyFileOwnershipAndPerms(st os.FileInfo, path string) error {
	if perm := st.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o (run chmod 600 %s)", ErrInsecureKeyFilePermissions, path, perm, path)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return fmt.Errorf("%w: %s missing unix ownership metadata", ErrInsecureKeyFileOwner, path)
	}
	return checkKeyFileUID(sys.Uid, os.Geteuid(), path)
}
