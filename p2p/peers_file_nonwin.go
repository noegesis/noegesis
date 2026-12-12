//go:build !windows

package p2p

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openPeersFileNoFollow opens peers.dat read-only without following symlinks
// (O_NOFOLLOW) so a symlink pointing at an arbitrary 0600 file is rejected
// fail-closed (Round-12 P1 #4).
func openPeersFileNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: symlink refused (%v)", ErrPeersFileCorrupt, err)
		}
		return nil, err
	}
	return f, nil
}
