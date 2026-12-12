//go:build windows

package p2p

import (
	"fmt"
	"os"
)

// openPeersFileNoFollow rejects symlinks/reparse points on Windows before
// opening peers.dat read-only (Round-12 P1 #4).
func openPeersFileNoFollow(path string) (*os.File, error) {
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: symlink or non-regular file refused", ErrPeersFileCorrupt)
	}
	return os.Open(path)
}
