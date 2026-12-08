// Package storage implements content-addressed, cross-generation deduplicating
// storage, epoch-end garbage collection, and Merkle Data Availability Sampling
// (DAS) anti-withholding verification for Noegesis .noe brains.
package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	DomainCASChunk = "noegesis/v0/cas-tensor"
	DomainManifest = "noegesis/v0/brain-manifest"
)

var (
	ErrChunkNotFound    = errors.New("storage: content-addressed tensor chunk missing")
	ErrDataWithholding  = errors.New("storage: data availability audit failed (miner withheld chunk)")
	ErrCorruptedChunk   = errors.New("storage: chunk content hash mismatch")
	ErrManifestMismatch = errors.New("storage: reconstructed brain hashes disagree with manifest")
)

// BrainManifest is the tiny metadata descriptor (~hundreds of bytes) referencing
// a brain's architecture bytecode and its content-addressed weight tensor chunks.
type BrainManifest struct {
	Name            string
	ArchHash        ncrypto.Hash
	WeightRoot      ncrypto.Hash
	ChunkMerkleRoot ncrypto.Hash   // Binary SHA-256 Merkle root over ChunkHashes for DAS proofs
	Program         *evalvm.Program
	ChunkHashes     []ncrypto.Hash // Ordered content hashes of each WeightTensor
}

// PutStats reports exact deduplication savings when storing a new brain generation.
type PutStats struct {
	TotalChunks      int
	NewChunksStored  int
	DedupedChunks    int
	TotalWeightBytes uint64
	NewBytesWritten  uint64
	DedupSavedBytes  uint64
}

// StoredChunk holds a single immutable, content-addressed WeightTensor.
type StoredChunk struct {
	Hash   ncrypto.Hash
	Tensor evalvm.WeightTensor
}

// HashTensorContent computes the content-addressed digest of a WeightTensor
// (independent of tensor index so unchanged layers deduplicate across generations).
func HashTensorContent(t evalvm.WeightTensor) ncrypto.Hash {
	buf := make([]byte, 8+len(t.Values)*4)
	binary.BigEndian.PutUint32(buf[0:4], t.Rows)
	binary.BigEndian.PutUint32(buf[4:8], t.Cols)
	off := 8
	for _, v := range t.Values {
		binary.LittleEndian.PutUint32(buf[off:off+4], uint32(v))
		off += 4
	}
	return ncrypto.DomainHash(DomainCASChunk, buf)
}

// CASStore is an in-memory content-addressed chunk store demonstrating:
//   - Cross-generation Delta deduplication (shared layers stored once),
//   - Immediate epoch-end garbage collection of losing/spam candidates,
//   - Verifiable chunk reconstruction and Merkle DAS proofs.
type CASStore struct {
	mu     sync.RWMutex
	chunks map[ncrypto.Hash]evalvm.WeightTensor
}

// NewCASStore initializes an empty content-addressed tensor store.
func NewCASStore() *CASStore {
	return &CASStore{
		chunks: make(map[ncrypto.Hash]evalvm.WeightTensor),
	}
}

// PutBrain stores all weight tensors of brain with content-addressed deduplication
// and returns its compact BrainManifest + exact byte-savings statistics.
func (s *CASStore) PutBrain(brain *evalvm.Brain) (*BrainManifest, PutStats, error) {
	if brain == nil || brain.Program == nil || brain.Weights == nil {
		return nil, PutStats{}, evalvm.ErrNilBrain
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(brain.Weights.Tensors)
	chunkHashes := make([]ncrypto.Hash, n)
	stats := PutStats{TotalChunks: n}

	for i, t := range brain.Weights.Tensors {
		h := HashTensorContent(t)
		chunkHashes[i] = h
		sz := t.ByteSize()
		stats.TotalWeightBytes += sz

		if _, exists := s.chunks[h]; exists {
			stats.DedupedChunks++
			stats.DedupSavedBytes += sz
		} else {
			cpVals := make([]int32, len(t.Values))
			copy(cpVals, t.Values)
			s.chunks[h] = evalvm.WeightTensor{
				Rows:   t.Rows,
				Cols:   t.Cols,
				Format: t.Format,
				Values: cpVals,
			}
			stats.NewChunksStored++
			stats.NewBytesWritten += sz
		}
	}

	manifest := &BrainManifest{
		Name:            brain.Name,
		ArchHash:        brain.ArchHash(),
		WeightRoot:      brain.WeightRoot(),
		ChunkMerkleRoot: ncrypto.ComputeMerkleRoot(chunkHashes),
		Program:         brain.Program,
		ChunkHashes:     chunkHashes,
	}
	return manifest, stats, nil
}

// GetBrain reconstructs a complete executable evalvm.Brain from manifest chunks
// and verifies ArchHash and WeightRoot bit-for-bit.
func (s *CASStore) GetBrain(m *BrainManifest) (*evalvm.Brain, error) {
	if m == nil || m.Program == nil {
		return nil, evalvm.ErrNilBrain
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	tensors := make([]evalvm.WeightTensor, len(m.ChunkHashes))
	for i, h := range m.ChunkHashes {
		t, ok := s.chunks[h]
		if !ok {
			return nil, fmt.Errorf("%w: chunk %d (%s)", ErrChunkNotFound, i, h.Short())
		}
		if HashTensorContent(t) != h {
			return nil, fmt.Errorf("%w: chunk %d (%s)", ErrCorruptedChunk, i, h.Short())
		}
		cpVals := make([]int32, len(t.Values))
		copy(cpVals, t.Values)
		tensors[i] = evalvm.WeightTensor{
			Rows:   t.Rows,
			Cols:   t.Cols,
			Format: t.Format,
			Values: cpVals,
		}
	}

	brain := &evalvm.Brain{
		Name:    m.Name,
		Program: m.Program,
		Weights: &evalvm.Weights{Tensors: tensors},
	}
	if brain.ArchHash() != m.ArchHash || brain.WeightRoot() != m.WeightRoot {
		return nil, ErrManifestMismatch
	}
	return brain, nil
}

// HasChunk reports whether content-addressed chunk h is already stored locally.
func (s *CASStore) HasChunk(h ncrypto.Hash) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.chunks[h]
	return ok
}

// PutChunk verifies that t hashes exactly to h (rejecting any 1-bit tamper)
// and stores an immutable copy in the local CASStore.
func (s *CASStore) PutChunk(h ncrypto.Hash, t evalvm.WeightTensor) error {
	if HashTensorContent(t) != h {
		return fmt.Errorf("%w: got %s, want %s", ErrCorruptedChunk, HashTensorContent(t).Short(), h.Short())
	}
	cpVals := make([]int32, len(t.Values))
	copy(cpVals, t.Values)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chunks[h] = evalvm.WeightTensor{Rows: t.Rows, Cols: t.Cols, Format: t.Format, Values: cpVals}
	return nil
}

// GetChunk fetches a single immutable content-addressed WeightTensor copy by hash.
func (s *CASStore) GetChunk(h ncrypto.Hash) (evalvm.WeightTensor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.chunks[h]
	if !ok {
		return evalvm.WeightTensor{}, false
	}
	cpVals := make([]int32, len(t.Values))
	copy(cpVals, t.Values)
	return evalvm.WeightTensor{Rows: t.Rows, Cols: t.Cols, Format: t.Format, Values: cpVals}, true
}

// DeleteChunk removes a single chunk (used in tests to simulate a Data Withholding attack).
func (s *CASStore) DeleteChunk(h ncrypto.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.chunks, h)
}

// TotalBytes returns the total weight bytes currently held in the store.
func (s *CASStore) TotalBytes() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var total uint64
	for _, t := range s.chunks {
		total += t.ByteSize()
	}
	return total
}

// ChunkCount returns the number of unique deduplicated chunks currently stored.
func (s *CASStore) ChunkCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.chunks)
}

// GarbageCollect retains ONLY chunks referenced by pinned active winning
// manifests (e.g., current Edge / Desktop / Flagship baselines), reclaiming all
// losing and spam candidate submissions immediately at epoch end.
func (s *CASStore) GarbageCollect(pinned []*BrainManifest) (reclaimedChunks int, reclaimedBytes uint64) {
	keep := make(map[ncrypto.Hash]bool)
	for _, m := range pinned {
		if m == nil {
			continue
		}
		for _, h := range m.ChunkHashes {
			keep[h] = true
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for h, t := range s.chunks {
		if !keep[h] {
			reclaimedBytes += t.ByteSize()
			reclaimedChunks++
			delete(s.chunks, h)
		}
	}
	return reclaimedChunks, reclaimedBytes
}
