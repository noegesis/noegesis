//go:build !windows

package node

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openSecretKeyFile opens a private key file on Unix with O_NOFOLLOW (rejecting
// symlinks without following them) and O_NONBLOCK (preventing a FIFO/named pipe
// from stalling the process before fstat rejects non-regular files).
func openSecretKeyFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%w: %s is a symlink (%v)", ErrInsecureKeyFileOwner, path, err)
		}
		return nil, err
	}
	return f, nil
}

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
