package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
	testSecretPublish(t, NodeKeyFileV11, func(dir string) (string, error) {
		k, err := LoadOrCreateNodeKeyV11(dir)
		if err != nil {
			return "", err
		}
		return k.Address.String(), nil
	})
}

func TestNodeIdentityAtomicPublish(t *testing.T) {
	testSecretPublish(t, nodeIdentityFile, func(dir string) (string, error) {
		acc, _, err := (&DiskStore{Dir: dir}).LoadOrCreateNodeIdentity()
		if err != nil {
			return "", err
		}
		return acc.Address.String(), nil
	})
	dir := t.TempDir()
	acc, path, err := (&DiskStore{Dir: dir}).LoadOrCreateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wf NodeIdentityFile
	if err := json.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(wf.MasterSeedHex)
	if err != nil || len(seed) != 32 {
		t.Fatal("invalid master seed")
	}
	want := NodeIdentityFile{Version: 1, MasterSeedHex: wf.MasterSeedHex, HashTreeHeight: 4, HashNextIndex: 0,
		P2MRAddress: acc.Address.String(), P2MRAddressHex: acc.Address.Hex(),
		MLDSAAddress: acc.LatticeKey.Address.String(), MLDSAAddressHex: acc.LatticeKey.Address.Hex()}
	formatted, err := json.MarshalIndent(want, "", "  ")
	if err != nil || wf != want || !bytes.Equal(raw, append(formatted, '\n')) {
		t.Fatal("unexpected identity fields or formatting")
	}
}

func testSecretPublish(t *testing.T, name string, load func(string) (string, error)) {
	t.Helper()
	t.Run("residue", func(t *testing.T) {
		dir := t.TempDir()
		stale := []string{name + ".tmp", "." + name + ".tmp-123", "." + name + ".tmp-456"}
		for _, s := range stale {
			if err := os.WriteFile(filepath.Join(dir, s), []byte(s), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := load(dir); err != nil {
			t.Fatal(err)
		}
		for _, s := range stale {
			if b, err := os.ReadFile(filepath.Join(dir, s)); err != nil || string(b) != s {
				t.Fatalf("residue %s changed: %v", s, err)
			}
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		dir := t.TempDir()
		const n = 16
		// All creators must finish staging before any can publish. Otherwise a
		// fast first writer could turn the other 15 calls into ordinary loads.
		ready, release := make(chan struct{}, n), make(chan struct{})
		secretPublishHookForTest = func(stage string) error {
			if stage == "link" {
				ready <- struct{}{}
				<-release
			}
			return nil
		}
		defer func() { secretPublishHookForTest = nil }()
		type result struct {
			addr string
			err  error
		}
		done := make(chan result, n)
		for range n {
			go func() { a, e := load(dir); done <- result{a, e} }()
		}
		results := make([]result, 0, n)
		for range n {
			select {
			case <-ready:
			case r := <-done:
				results = append(results, r)
			}
		}
		close(release)
		early := len(results)
		for len(results) < n {
			results = append(results, <-done)
		}
		if early != 0 {
			t.Fatalf("%d creators bypassed staging: %v", early, results[0].err)
		}
		for _, r := range results {
			if r.err != nil || r.addr == "" || r.addr != results[0].addr {
				t.Fatalf("creators did not converge: %v", r.err)
			}
		}
		if a, err := load(dir); err != nil || a != results[0].addr {
			t.Fatalf("restart diverged: %v", err)
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 || files[0].Name() != name {
			t.Fatalf("expected only %s: %v %v", name, files, err)
		}
		st, err := files[0].Info()
		if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
			t.Fatalf("unexpected mode: %v %v", st, err)
		}
	})
	t.Run("before_publish", func(t *testing.T) {
		dir := t.TempDir()
		injected := errors.New("stop before link")
		secretPublishHookForTest = func(stage string) error {
			if stage != "link" {
				return nil
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 || !strings.HasPrefix(files[0].Name(), "."+name+".tmp-") {
				t.Fatalf("unexpected staging: %v %v", files, err)
			}
			st, err := files[0].Info()
			if err != nil || st.Size() == 0 || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
				t.Fatalf("invalid staging file: %v %v", st, err)
			}
			return injected
		}
		defer func() { secretPublishHookForTest = nil }()
		if _, err := load(dir); !errors.Is(err, injected) {
			t.Fatalf("got %v, want injected error", err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatalf("failed publish left %v: %v", files, err)
		}
	})
	t.Run("after_publish", func(t *testing.T) {
		for _, stage := range []string{"unlink", "sync"} {
			t.Run(stage, func(t *testing.T) {
				dir := t.TempDir()
				injected := errors.New("failed " + stage)
				var observed string
				secretPublishHookForTest = func(step string) error {
					if step != stage {
						return nil
					}
					// Another creator can load the target as soon as the link exists.
					if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
						t.Fatal(err)
					}
					addr, err := load(dir)
					if err != nil || addr == "" {
						t.Fatalf("concurrent load: %v", err)
					}
					observed = addr
					return injected
				}
				defer func() { secretPublishHookForTest = nil }()
				if _, err := load(dir); !errors.Is(err, injected) {
					t.Fatalf("got %v, want injected error", err)
				}
				secretPublishHookForTest = nil
				files, err := os.ReadDir(dir)
				if err != nil || len(files) != 1 || files[0].Name() != name {
					t.Fatalf("expected only %s: %v %v", name, files, err)
				}
				st, err := files[0].Info()
				if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
					t.Fatalf("unexpected mode: %v %v", st, err)
				}
				if addr, err := load(dir); err != nil || addr != observed {
					t.Fatalf("restart got %q, want %q: %v", addr, observed, err)
				}
			})
		}
	})
}

// The loaders propagate errors before inspecting created, so check both
// return values directly at the publication boundary.
func TestNodeIdentityAtomicPublishResult(t *testing.T) {
	for _, stage := range []string{"link", "unlink", "sync"} {
		t.Run(stage, func(t *testing.T) {
			injected := errors.New("failed " + stage)
			secretPublishHookForTest = func(step string) error {
				if step == stage {
					return injected
				}
				return nil
			}
			defer func() { secretPublishHookForTest = nil }()
			created, err := createSecretFileNoReplace(t.TempDir(), "identity", []byte("test"))
			if created != (stage != "link") || !errors.Is(err, injected) {
				t.Fatalf("created=%t err=%v on %s failure", created, err, stage)
			}
		})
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
