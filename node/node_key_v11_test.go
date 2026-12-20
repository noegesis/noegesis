package node

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestV11_19_NodeKeyRestart(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	a, err := LoadOrCreateNodeKeyV11("")
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateNodeKeyV11("")
	if err != nil || a.Address == b.Address {
		t.Fatalf("ephemeral identities: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected files: %v %v", entries, err)
	}
	k, err := LoadOrCreateNodeKeyV11(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != NodeKeyFileV11 {
		t.Fatalf("unexpected files: %v %v", entries, err)
	}
	st, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
	again, err := LoadOrCreateNodeKeyV11(dir)
	if err != nil || k.Address != again.Address || k.Seed() != again.Seed() {
		t.Fatalf("restart: %v", err)
	}
}

func TestV11_19_NodeKeyAtomicPublish(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, NodeKeyFileV11)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte("in progress"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateNodeKeyV11(dir); !errors.Is(err, os.ErrExist) {
		t.Fatalf("concurrent creation: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published prematurely: %v", err)
	}
	if raw, err := os.ReadFile(tmp); err != nil || string(raw) != "in progress" {
		t.Fatalf("staging file changed: %v", err)
	}
}

func TestV11_19_NodeKeyStrict(t *testing.T) {
	seed := strings.Repeat("ab", 32)
	valid := fmt.Sprintf(`{"type":"noegesis/v1/node-key","seed":"%s"}`, seed)
	for i, s := range []string{"", "{", "null", "[]", "{}", `{"type":"noegesis/v1/node-key"}`, `{"seed":"` + seed + `"}`,
		strings.Replace(valid, "node-key", "validator", 1), strings.Replace(valid, "seed", "Seed", 1),
		strings.Replace(valid, seed, strings.ToUpper(seed), 1), strings.Replace(valid, seed, seed[:63], 1),
		strings.Replace(valid, seed, seed+"00", 1), strings.Replace(valid, seed, strings.Repeat("z", 64), 1),
		valid + " x", valid + "{}", valid + strings.Repeat(" ", 4096), `{"x":1,` + valid[1:], `{"seed":"` + seed + `",` + valid[1:]} {
		dir := t.TempDir()
		path := filepath.Join(dir, NodeKeyFileV11)
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if k, err := LoadOrCreateNodeKeyV11(dir); err == nil || k != nil {
			t.Fatalf("invalid case %d accepted", i)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, []byte(s)) {
			t.Fatalf("case %d overwritten: %v", i, err)
		}
	}
}

func TestV11_19_NodeKeyFileSecurity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, NodeKeyFileV11)
	if _, err := LoadOrCreateNodeKeyV11(dir); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0644, 0640} {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadOrCreateNodeKeyV11(dir); !errors.Is(err, ErrInsecureKeyFilePermissions) {
				t.Fatalf("mode %o: %v", mode, err)
			}
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{"directory", "symlink", "fifo", "owner"} {
		t.Run(kind, func(t *testing.T) {
			other := t.TempDir()
			dst := filepath.Join(other, NodeKeyFileV11)
			switch kind {
			case "directory":
				if err := os.Mkdir(dst, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(path, dst); err != nil {
					t.Skipf("cannot create link: %v", err)
				}
			case "fifo":
				if err := createTestFIFO(dst); err != nil {
					t.Skipf("cannot create FIFO: %v", err)
				}
			case "owner":
				if runtime.GOOS == "windows" {
					t.Skip("no Unix UID check")
				}
				if _, err := LoadOrCreateNodeKeyV11(other); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(dst, os.Geteuid()+1, -1); err != nil {
					t.Skipf("cannot change owner of fixture: %v", err)
				}
			}
			if _, err := LoadOrCreateNodeKeyV11(other); !errors.Is(err, ErrInsecureKeyFileOwner) {
				t.Fatalf("unsafe %s: %v", kind, err)
			}
		})
	}
}
