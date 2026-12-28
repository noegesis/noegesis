package node

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func openD3(t *testing.T, dir string) *BrainChunkStore {
	t.Helper()
	s, err := OpenBrainChunkStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}
func requireD3(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func checkD3(t *testing.T, s *BrainChunkStore, root ncrypto.Hash, idx uint64, want []byte) {
	t.Helper()
	got, err := s.Get(root, 0, idx)
	if want == nil {
		if !errors.Is(err, os.ErrNotExist) || got != nil {
			t.Fatalf("expected missing chunk %d, got %d bytes, %v", idx, len(got), err)
		}
	} else if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("chunk %d: got %d bytes, err=%v", idx, len(got), err)
	}
}

func TestD3ResumeAndBounds(t *testing.T) {
	dir := t.TempDir()
	s := openD3(t, dir)
	if other, err := OpenBrainChunkStore(dir); !errors.Is(err, ErrDataDirLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatal("second writer", err)
	}
	root := ncrypto.Hash{1}
	block := bytes.Repeat([]byte{7}, chunkSize)
	tail := []byte{1, 2, 3, 4}
	for _, n := range []int{0, 1, 4095, 4097, 8192} {
		if s.Put(root, 0, 0, make([]byte, n)) == nil {
			t.Fatal("accepted size", n)
		}
	}
	if s.Put(root, 65536, 0, tail) == nil || s.Put(root, 0, 1<<22, tail) == nil || s.Put(root, 0, ^uint64(0), tail) == nil {
		t.Fatal("invalid coordinate")
	}
	requireD3(t, s.Put(root, 65535, 1<<22-1, tail))
	requireD3(t, s.Put(root, 0, 1, tail))
	requireD3(t, s.Sync())
	requireD3(t, s.Close())
	if _, err := s.Get(root, 0, 1); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	if !errors.Is(s.Put(root, 0, 0, block), os.ErrClosed) || !errors.Is(s.Sync(), os.ErrClosed) {
		t.Fatal("write on closed store")
	}
	s = openD3(t, dir)
	maxChunk, err := s.Get(root, 65535, 1<<22-1)
	if err != nil || !bytes.Equal(maxChunk, tail) {
		t.Fatal(err)
	}
	checkD3(t, s, root, 0, nil)
	checkD3(t, s, root, 1, tail)
	requireD3(t, s.Put(root, 0, 0, block))
	size := s.pack.end
	requireD3(t, s.Put(root, 0, 0, block))
	if !errors.Is(s.Put(root, 0, 0, tail), ErrBrainChunkConflict) || s.pack.end != size {
		t.Fatal("duplicate appended or conflicting replacement accepted")
	}
	got, err := s.Get(root, 0, 0)
	requireD3(t, err)
	got[0] ^= 1
	var out bytes.Buffer
	requireD3(t, s.WriteTensor(&out, root, 0, uint64(chunkSize+4)))
	if !bytes.Equal(out.Bytes(), append(block, tail...)) {
		t.Fatal("stream mismatch")
	}
	for _, n := range []uint64{0, 1, 8, chunkSize + 8, 1 << 34} {
		if s.WriteTensor(io.Discard, root, 0, n) == nil {
			t.Fatalf("accepted invalid length %d", n)
		}
	}
}

func TestD3InterruptedAppend(t *testing.T) {
	root := ncrypto.Hash{2}
	data := make([]byte, chunkSize)
	for _, cut := range []int64{1, packHeader - 1, packHeader, packHeader + 125, packHeader + chunkSize - 1} {
		dir := t.TempDir()
		s := openD3(t, dir)
		requireD3(t, s.Put(root, 0, 0, data))
		good := s.pack.end
		requireD3(t, s.Put(root, 0, 1, bytes.Repeat([]byte{2}, chunkSize)))
		requireD3(t, s.Close())
		path := filepath.Join(dir, brainPackName)
		requireD3(t, os.Truncate(path, good+cut))
		requireD3(t, os.WriteFile(filepath.Join(dir, brainPackTemp), []byte("aborted compaction"), 0600))
		s = openD3(t, dir)
		if s.pack.end != good {
			t.Fatal("did not preserve complete prefix")
		}
		checkD3(t, s, root, 0, data)
		checkD3(t, s, root, 1, nil)
		requireD3(t, s.Put(root, 0, 1, data))
		requireD3(t, s.Close())
		checkD3(t, openD3(t, dir), root, 1, data)
	}
}

func TestD3CorruptSharedPayloadAndHeader(t *testing.T) {
	dir := t.TempDir()
	s := openD3(t, dir)
	a, b := ncrypto.Hash{3}, ncrypto.Hash{4}
	data := []byte{1, 2, 3, 4}
	requireD3(t, s.Put(a, 0, 0, data))
	requireD3(t, s.Put(b, 0, 4, data))
	if s.pack.end != packHeader*2+4 {
		t.Fatal("shared chunk stored twice")
	}
	_, err := s.pack.file.WriteAt([]byte{0}, packHeader)
	requireD3(t, err)
	requireD3(t, s.Close())
	s = openD3(t, dir)
	if got, err := s.Get(b, 0, 4); got != nil || !errors.Is(err, ErrBrainChunkCorrupt) || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("corruption masked", err)
	}
	if !errors.Is(s.Prune([]ncrypto.Hash{b}), ErrBrainChunkCorrupt) {
		t.Fatal("published corrupt copy")
	}
	requireD3(t, s.Put(b, 0, 4, data))
	requireD3(t, s.Close())
	s = openD3(t, dir)
	checkD3(t, s, a, 0, data)
	checkD3(t, s, b, 4, data)
	_, err = s.pack.file.WriteAt([]byte{0xff}, 79)
	requireD3(t, err)
	size := s.pack.end
	requireD3(t, s.Close())
	if _, err = OpenBrainChunkStore(dir); !errors.Is(err, ErrBrainChunkCorrupt) {
		t.Fatal("invalid header treated as torn tail", err)
	}
	st, err := os.Stat(filepath.Join(dir, brainPackName))
	requireD3(t, err)
	if st.Size() != size {
		t.Fatal("truncated through corrupted metadata")
	}
}

func TestD3DiskFull(t *testing.T) {
	dir := t.TempDir()
	s := openD3(t, dir)
	a, b := ncrypto.Hash{5}, ncrypto.Hash{6}
	data := []byte{4, 3, 2, 1}
	requireD3(t, s.Put(a, 0, 0, data))
	requireD3(t, s.Put(b, 0, 0, data))
	good := s.pack.end
	s.writeAt = func(f *os.File, b []byte, off int64) (int, error) {
		n, err := f.WriteAt(b[:len(b)/2], off)
		if err != nil {
			return n, err
		}
		return n, syscall.ENOSPC
	}
	if !errors.Is(s.Put(a, 0, 1, data), syscall.ENOSPC) || !errors.Is(s.Prune([]ncrypto.Hash{b}), syscall.ENOSPC) {
		t.Fatal("disk full not propagated")
	}
	if st, err := s.pack.file.Stat(); err != nil || st.Size() != good {
		t.Fatal("failed append changed live file")
	}
	checkD3(t, s, a, 1, nil)
	requireD3(t, s.Close())
	s = openD3(t, dir)
	checkD3(t, s, a, 0, data)
	checkD3(t, s, b, 0, data)
	requireD3(t, s.Put(a, 0, 1, data))
	requireD3(t, s.Prune([]ncrypto.Hash{b}))
	checkD3(t, s, a, 0, nil)
	checkD3(t, s, b, 0, data)
}

func TestD3ConcurrentRetention(t *testing.T) {
	dir := t.TempDir()
	s := openD3(t, dir)
	live, other, active := ncrypto.Hash{7}, ncrypto.Hash{8}, ncrypto.Hash{9}
	release, err := s.Pin(active)
	requireD3(t, err)
	if s.Prune(nil) == nil {
		t.Fatal("missing retention snapshot allowed")
	}
	const count = 64
	var wg sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		wg.Go(func() {
			for i := range uint64(count) {
				data := []byte{byte(i), 3, 2, 1}
				for _, root := range []ncrypto.Hash{live, active, other} {
					if err := s.Put(root, 0, i, data); err != nil {
						t.Error(err)
						return
					}
				}
				if worker == 0 && i%8 == 0 {
					if err := s.Prune([]ncrypto.Hash{live}); err != nil {
						t.Error(err)
						return
					}
				}
				for _, root := range []ncrypto.Hash{live, active} {
					if got, err := s.Get(root, 0, i); err != nil || !bytes.Equal(got, data) {
						t.Errorf("lost live position %d: %v", i, err)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	second, err := s.Pin(active)
	requireD3(t, err)
	release()
	release()
	requireD3(t, s.Prune([]ncrypto.Hash{live}))
	checkD3(t, s, active, 0, []byte{0, 3, 2, 1})
	second()
	requireD3(t, s.Prune([]ncrypto.Hash{live}))
	requireD3(t, s.Close())
	s = openD3(t, dir)
	if s.pack.end != (packHeader+4)*count {
		t.Fatal("dead references not reclaimed")
	}
	for i := range uint64(count) {
		checkD3(t, s, live, i, []byte{byte(i), 3, 2, 1})
		checkD3(t, s, active, i, nil)
		checkD3(t, s, other, i, nil)
	}
}

// Leave the file and lock open. The parent must resume the synced prefix
// after process exit even when no application shutdown code ran.
func TestD3ProcessExit(t *testing.T) {
	const key = "NOEGESIS_TEST_D3_CHILD_DIR"
	root := ncrypto.Hash{11}
	b := bytes.Repeat([]byte{17}, chunkSize)
	if dir := os.Getenv(key); dir != "" {
		s, err := OpenBrainChunkStore(dir)
		requireD3(t, err)
		requireD3(t, s.Put(root, 0, 0, b))
		requireD3(t, s.Sync())
		os.Exit(27)
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestD3ProcessExit$")
	cmd.Env = append(os.Environ(), key+"="+dir)
	out, err := cmd.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ExitCode() != 27 {
		t.Fatalf("child: %v %s", err, out)
	}
	s := openD3(t, dir)
	checkD3(t, s, root, 0, b)
	checkD3(t, s, root, 1, nil)
	requireD3(t, s.Put(root, 0, 1, b))
	requireD3(t, s.WriteTensor(io.Discard, root, 0, chunkSize*2))
}
