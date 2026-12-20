package node

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// Set only by serial tests to fail a publication step before its filesystem call.
var secretPublishHookForTest func(stage string) error

// createSecretFileNoReplace publishes a fully synced secret without replacing
// an existing identity. Never inspect or clean up another creator's staging file.
// Once linked, another creator may have loaded the identity. Keep the target
// and report created=true even if cleanup or directory sync fails.
func createSecretFileNoReplace(dir, name string, data []byte) (created bool, err error) {
	f, err := os.CreateTemp(dir, "."+name+".tmp-")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	dst := filepath.Join(dir, name)
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if tmp != "" {
			if e := os.Remove(tmp); e != nil {
				err = errors.Join(err, e)
			}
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
	run := func(stage string, op func() error) error {
		if hook := secretPublishHookForTest; hook != nil {
			if err := hook(stage); err != nil {
				return err
			}
		}
		return op()
	}
	if err := run("link", func() error { return os.Link(tmp, dst) }); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, err
	}
	if err := run("unlink", func() error { return os.Remove(tmp) }); err != nil {
		return true, err
	}
	tmp = ""
	return true, run("sync", func() error { return syncPersistDir(dir) })
}
