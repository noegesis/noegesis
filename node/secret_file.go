package node

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// Set only by serial tests, after closing the staged file and before linking it.
var beforeSecretPublishForTest func() error

// createSecretFileNoReplace publishes a fully synced secret without replacing
// an existing identity. Never inspect or clean up another creator's staging file.
func createSecretFileNoReplace(dir, name string, data []byte) (created bool, err error) {
	f, err := os.CreateTemp(dir, "."+name+".tmp-")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	dst := filepath.Join(dir, name)
	linked := false
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if tmp != "" {
			if e := os.Remove(tmp); e != nil {
				err = errors.Join(err, e)
			}
		}
		if linked && err != nil {
			err = errors.Join(err, os.Remove(dst))
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0600); err != nil {
			return false, err
		}
		st, err := f.Stat()
		if err != nil {
			return false, err
		}
		if st.Mode().Perm() != 0600 {
			return false, ErrInsecureKeyFilePermissions
		}
	}
	if _, err := f.Write(data); err != nil {
		return false, err
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	err = f.Close()
	f = nil
	if err != nil {
		return false, err
	}
	if hook := beforeSecretPublishForTest; hook != nil {
		if err := hook(); err != nil {
			return false, err
		}
	}
	if err := os.Link(tmp, dst); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, err
	}
	linked = true
	if err := os.Remove(tmp); err != nil {
		return false, err
	}
	tmp = ""
	if err := syncPersistDir(dir); err != nil {
		return false, err
	}
	return true, nil
}
