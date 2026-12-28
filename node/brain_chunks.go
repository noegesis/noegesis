// Disk cache for SPEC-006 §6.4.2 and §6.4.8. Until the v12 cutover
// (§6.4.11), only tests open this store. No ledger code accesses it.
package node

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// The private pack uses a position-independent content digest for deduplication.
// Only the downloader authenticates (root, tensor, chunk) via the table and
// WeightRootV2. The digest here detects disk damage, not proof validity.
const (
	brainPackName = "weights-v1.pack"
	brainPackTemp = "weights-v1.compact"
	// root[32] | tensor:u32 | index:u64 | digest[32] | size:u32 | crc32[4]
	// Size zero references a prior payload. Other sizes include a payload
	// immediately after the header. The checksum covers the header fields.
	packHeader = 84
	chunkSize  = evalvm.WeightChunkBytes
)

var (
	ErrBrainChunkCorrupt  = errors.New("node: corrupted weight chunk")
	ErrBrainChunkConflict = errors.New("node: conflicting verified chunk for the same position")
)

type weightLocation struct {
	digest ncrypto.Hash
	offset int64
	size   int
}

type chunkPack struct {
	file    *os.File
	end     int64
	objects map[ncrypto.Hash]*weightLocation
	refs    map[ncrypto.Hash]map[uint64]*weightLocation
}

// BrainChunkStore owns a dedicated, single-writer directory. Concurrent reads
// are allowed. Only the index is resident; I/O is bounded to one chunk at a time.
type BrainChunkStore struct {
	mu      sync.RWMutex
	lock    *DataDirLock
	dir     string
	pack    chunkPack
	pins    map[ncrypto.Hash]int
	writeAt func(*os.File, []byte, int64) (int, error)
}

// OpenBrainChunkStore recovers complete records and drops only an incomplete
// tail. A damaged header cannot be used to infer a safe truncation boundary.
func OpenBrainChunkStore(dir string) (*BrainChunkStore, error) {
	if dir == "" {
		return nil, errors.New("node: missing chunk directory")
	}
	path, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	lock, err := AcquireDataDirLock(path)
	if err != nil {
		return nil, err
	}
	s := &BrainChunkStore{lock: lock, dir: path, pins: make(map[ncrypto.Hash]int), writeAt: (*os.File).WriteAt}
	// A previous compaction only commits by renaming the fully synced file.
	if err = os.Remove(filepath.Join(path, brainPackTemp)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(err, lock.Close())
	}
	if err = s.openPack(true); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *BrainChunkStore) openPack(create bool) error {
	path := filepath.Join(s.dir, brainPackName)
	flags := os.O_RDWR
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("node: weight pack must be a regular file")
		}
	} else if create && errors.Is(err, os.ErrNotExist) {
		flags |= os.O_CREATE | os.O_EXCL
	} else {
		return err
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return err
	}
	p := newChunkPack(f)
	if err = p.scan(); err != nil {
		return errors.Join(err, f.Close())
	}
	s.pack = p
	return syncPersistDir(s.dir)
}

func newChunkPack(f *os.File) chunkPack {
	return chunkPack{file: f, objects: make(map[ncrypto.Hash]*weightLocation), refs: make(map[ncrypto.Hash]map[uint64]*weightLocation)}
}

func chunkPosition(tensor uint32, index uint64) (uint64, error) {
	// SPEC-006 §6.4.10: 16-bit tensor index, at most 2^32-1 words.
	if tensor >= 1<<16 || index >= 1<<22 {
		return 0, errors.New("node: weight chunk position out of range")
	}
	return uint64(tensor)<<32 | index, nil
}

func validChunkSize(n int) bool { return n > 0 && n <= chunkSize && n%4 == 0 }

func (p *chunkPack) install(root ncrypto.Hash, pos uint64, digest ncrypto.Hash, n int) {
	loc := p.objects[digest]
	if n > 0 {
		if loc == nil {
			loc = new(weightLocation)
			p.objects[digest] = loc
		}
		// A replacement repairs every existing reference to the same bytes.
		*loc = weightLocation{digest, p.end + packHeader, n}
	}
	if p.refs[root] == nil {
		p.refs[root] = make(map[uint64]*weightLocation)
	}
	p.refs[root][pos] = loc
	p.end += int64(packHeader + n)
}

func (p *chunkPack) scan() error {
	info, err := p.file.Stat()
	if err != nil {
		return err
	}
	var b [packHeader]byte
	for info.Size()-p.end >= packHeader {
		if _, err = p.file.ReadAt(b[:], p.end); err != nil {
			return err
		}
		root, digest := ncrypto.Hash(b[:32]), ncrypto.Hash(b[44:76])
		pos, err := chunkPosition(binary.BigEndian.Uint32(b[32:36]), binary.BigEndian.Uint64(b[36:44]))
		n := int(binary.BigEndian.Uint32(b[76:80]))
		if crc32.ChecksumIEEE(b[:80]) != binary.BigEndian.Uint32(b[80:]) || err != nil ||
			(n != 0 && !validChunkSize(n)) || (n == 0 && p.objects[digest] == nil) {
			return fmt.Errorf("%w: invalid pack header at %d", ErrBrainChunkCorrupt, p.end)
		}
		if prev := p.refs[root][pos]; prev != nil && prev.digest != digest {
			return ErrBrainChunkConflict
		}
		if info.Size()-p.end < int64(packHeader+n) {
			break
		}
		p.install(root, pos, digest, n)
	}
	if p.end == info.Size() {
		return nil
	}
	if err := p.file.Truncate(p.end); err != nil {
		return err
	}
	return p.file.Sync()
}

func (p *chunkPack) read(loc *weightLocation, buf []byte) error {
	if _, err := p.file.ReadAt(buf, loc.offset); err != nil {
		return err
	}
	if sha256.Sum256(buf) != loc.digest {
		return ErrBrainChunkCorrupt
	}
	return nil
}

// Get returns a private copy. A corrupt payload is a cache miss that also
// matches ErrBrainChunkCorrupt. Ordinary I/O errors must not trigger refetch.
func (s *BrainChunkStore) Get(root ncrypto.Hash, tensor uint32, index uint64) ([]byte, error) {
	pos, err := chunkPosition(tensor, index)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pack.file == nil {
		return nil, os.ErrClosed
	}
	loc := s.pack.refs[root][pos]
	if loc == nil {
		return nil, os.ErrNotExist
	}
	buf := make([]byte, loc.size)
	if err = s.pack.read(loc, buf); err != nil {
		if errors.Is(err, ErrBrainChunkCorrupt) {
			return nil, errors.Join(err, os.ErrNotExist)
		}
		return nil, err
	}
	return buf, nil
}

// Put takes a chunk from an already verified response. Sync at a batch
// boundary and before announcing completion. Repeated puts are idempotent.
func (s *BrainChunkStore) Put(root ncrypto.Hash, tensor uint32, index uint64, data []byte) error {
	pos, err := chunkPosition(tensor, index)
	if err != nil {
		return err
	}
	if !validChunkSize(len(data)) {
		return errors.New("node: invalid weight chunk length")
	}
	digest := ncrypto.Hash(sha256.Sum256(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &s.pack
	if p.file == nil {
		return os.ErrClosed
	}
	old := p.refs[root][pos]
	if old != nil && old.digest != digest {
		return ErrBrainChunkConflict
	}
	if loc := p.objects[digest]; loc != nil {
		var scratch [chunkSize]byte
		switch err := p.read(loc, scratch[:loc.size]); {
		case err == nil:
			if old != nil {
				return nil
			}
			data = nil
		case !errors.Is(err, ErrBrainChunkCorrupt):
			return err
		}
	}
	return s.appendRecord(p, root, pos, digest, data)
}

func (s *BrainChunkStore) appendRecord(p *chunkPack, root ncrypto.Hash, pos uint64, digest ncrypto.Hash, data []byte) error {
	b := make([]byte, packHeader+len(data))
	copy(b, root[:])
	binary.BigEndian.PutUint32(b[32:], uint32(pos>>32))
	binary.BigEndian.PutUint64(b[36:], uint64(uint32(pos)))
	copy(b[44:], digest[:])
	binary.BigEndian.PutUint32(b[76:], uint32(len(data)))
	binary.BigEndian.PutUint32(b[80:], crc32.ChecksumIEEE(b[:80]))
	copy(b[packHeader:], data)
	n, err := s.writeAt(p.file, b, p.end)
	if n != len(b) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		if rollback := p.file.Truncate(p.end); rollback != nil {
			// Force reopen before accepting any more writes to this file.
			closeErr := p.file.Close()
			p.file = nil
			return errors.Join(err, rollback, closeErr)
		}
		return err
	}
	// A staging pack has no live index. Rebuild it from the published
	// file after releasing the old index rather than keeping two copies.
	if p.refs == nil {
		p.end += int64(len(b))
	} else {
		p.install(root, pos, digest, len(data))
	}
	return nil
}

// Sync commits all previous writes. Callers must propagate a sync failure.
func (s *BrainChunkStore) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pack.file == nil {
		return os.ErrClosed
	}
	return s.pack.file.Sync()
}

func (s *BrainChunkStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if f := s.pack.file; f != nil {
		err = errors.Join(f.Sync(), f.Close())
		s.pack = chunkPack{}
	}
	return errors.Join(err, s.lock.Close())
}

// Pin protects an active download or stream from concurrent collection.
// The returned release is idempotent. Persistent retention comes from the
// caller's chain snapshot, not from process-local pins.
func (s *BrainChunkStore) Pin(root ncrypto.Hash) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pack.file == nil {
		return nil, os.ErrClosed
	}
	s.pins[root]++
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pins[root]--
		if s.pins[root] == 0 {
			delete(s.pins, root)
		}
	}), nil
}

// WriteTensor streams exactly byteLen bytes from an authenticated tensor
// descriptor. It never holds the store mutex across a caller's Write.
func (s *BrainChunkStore) WriteTensor(w io.Writer, root ncrypto.Hash, tensor uint32, byteLen uint64) error {
	if byteLen == 0 || byteLen%4 != 0 || byteLen >= 1<<34 {
		return errors.New("node: invalid tensor length")
	}
	release, err := s.Pin(root)
	if err != nil {
		return err
	}
	defer release()
	for i := uint64(0); byteLen > 0; i++ {
		buf, err := s.Get(root, tensor, i)
		if err != nil {
			return err
		}
		if uint64(len(buf)) != min(byteLen, uint64(chunkSize)) {
			return ErrBrainChunkCorrupt
		}
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n != len(buf) {
			return io.ErrShortWrite
		}
		byteLen -= uint64(n)
	}
	return nil
}

// Prune keeps every root required by SPEC-006 §6.4.8 (the caller supplies
// the baseline, active admissions and eligible candidates of both retained
// epochs) plus all pinned roots. The only publication point is the rename.
// If compaction runs out of space the old pack stays authoritative.
func (s *BrainChunkStore) Prune(retain []ncrypto.Hash) error {
	if retain == nil {
		return errors.New("node: missing retention snapshot")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &s.pack
	if p.file == nil {
		return os.ErrClosed
	}
	keep := make(map[ncrypto.Hash]bool)
	for _, root := range retain {
		keep[root] = true
	}
	for root := range s.pins {
		keep[root] = true
	}
	prune := false
	for root := range p.refs {
		if !keep[root] {
			prune = true
			break
		}
	}
	if !prune {
		return nil
	}
	tmp := filepath.Join(s.dir, brainPackTemp)
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmp)
		}
	}()
	next := chunkPack{file: f}
	if err = s.compact(&next, keep); err != nil {
		if next.file != nil {
			err = errors.Join(err, f.Close())
		}
		return err
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	// Windows requires both handles closed before replacement. If rename
	// fails, reopen the original without ever creating an empty replacement.
	err = errors.Join(p.file.Sync(), p.file.Close())
	*p = chunkPack{}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(s.dir, brainPackName))
		published = err == nil
	}
	return errors.Join(err, s.openPack(false))
}

func (s *BrainChunkStore) compact(next *chunkPack, keep map[ncrypto.Hash]bool) error {
	copied := make(map[*weightLocation]bool)
	var scratch [chunkSize]byte
	for root, slots := range s.pack.refs {
		if !keep[root] {
			continue
		}
		for pos, loc := range slots {
			var data []byte
			if !copied[loc] {
				data = scratch[:loc.size]
				if err := s.pack.read(loc, data); err != nil {
					return err
				}
				copied[loc] = true
			}
			if err := s.appendRecord(next, root, pos, loc.digest, data); err != nil {
				return err
			}
		}
	}
	return nil
}
