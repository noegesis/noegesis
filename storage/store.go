// Package storage implements content-addressed, cross-generation deduplicating
// tensor storage (keyed by SPEC-006 §6.1 TensorLeaf hashes), epoch-end garbage
// collection, and on-demand 4 KiB chunk-level Merkle Data Availability Sampling
// (DAS) verification against WeightRootV2.
package storage

import (
	"errors"
	"fmt"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

var (
	ErrChunkNotFound    = errors.New("storage: content-addressed tensor missing")
	ErrDataWithholding  = errors.New("storage: data availability audit failed (miner withheld chunk)")
	ErrCorruptedChunk   = errors.New("storage: tensor leaf hash mismatch")
	ErrManifestMismatch = errors.New("storage: reconstructed brain hashes disagree with manifest")
)

// BrainManifest is the compact metadata descriptor referencing a brain's
// architecture bytecode, SPEC-006 §6.1 TensorLeaf hashes, and per-tensor
// metadata for on-demand 4 KiB chunk addressing without storing chunks separately.
type BrainManifest struct {
	Name            string
	ArchHash        ncrypto.Hash
	WeightRoot      ncrypto.Hash // SPEC-006 §6.1 WeightRootV2 == Merkle(ChunkHashes)
	ChunkMerkleRoot ncrypto.Hash // Identical to WeightRoot (Merkle root over TensorLeaf hashes)
	Program         *evalvm.Program
	ChunkHashes     []ncrypto.Hash            // Ordered SPEC-006 §6.1 TensorLeaf(idx) hashes
	TensorMeta      []evalvm.TensorLeafFields // Per-tensor shape, format, and byte_len metadata
}

// TotalDataChunks returns the total number of 4 KiB payload chunks across all
// tensors committed in m.
func (m *BrainManifest) TotalDataChunks() int {
	if m == nil {
		return 0
	}
	total := 0
	for _, meta := range m.TensorMeta {
		if meta.ByteLen == 0 {
			continue
		}
		total += int((meta.ByteLen + evalvm.WeightChunkBytes - 1) / evalvm.WeightChunkBytes)
	}
	return total
}

// LocateDataChunk maps a global 4 KiB chunk index in [0, TotalDataChunks())
// to its (tensorIdx, localChunkIdx) coordinates.
func (m *BrainManifest) LocateDataChunk(globalChunkIdx int) (tensorIdx uint32, localChunkIdx uint64, ok bool) {
	if m == nil || globalChunkIdx < 0 {
		return 0, 0, false
	}
	rem := globalChunkIdx
	for i, meta := range m.TensorMeta {
		if meta.ByteLen == 0 {
			continue
		}
		n := int((meta.ByteLen + evalvm.WeightChunkBytes - 1) / evalvm.WeightChunkBytes)
		if rem < n {
			return uint32(i), uint64(rem), true
		}
		rem -= n
	}
	return 0, 0, false
}

// PutStats reports exact tensor-level deduplication savings when storing a new brain generation.
type PutStats struct {
	TotalChunks      int
	NewChunksStored  int
	DedupedChunks    int
	TotalWeightBytes uint64
	NewBytesWritten  uint64
	DedupSavedBytes  uint64
}

// StoredChunk holds a single immutable WeightTensor keyed by its SPEC-006 §6.1
// TensorLeaf(TensorIndex) hash.
type StoredChunk struct {
	Hash        ncrypto.Hash
	TensorIndex uint32
	Tensor      evalvm.WeightTensor
}

// HashTensorLeaf computes the SPEC-006 §6.1 TensorLeaf(idx) digest used as the
// deduplication key in CASStore.
func HashTensorLeaf(idx uint32, t evalvm.WeightTensor) ncrypto.Hash {
	return t.LeafHash(idx)
}

type storedTensorEntry struct {
	index  uint32
	tensor evalvm.WeightTensor
}

// CASStore is an in-memory content-addressed tensor store keyed by TensorLeaf
// hashes. Deduplication operates at tensor granularity; 4 KiB data chunks and
// Merkle proofs are derived on demand from stored tensors without duplicating
// chunk storage.
type CASStore struct {
	mu      sync.RWMutex
	tensors map[ncrypto.Hash]storedTensorEntry
}

// NewCASStore initializes an empty content-addressed tensor store.
func NewCASStore() *CASStore {
	return &CASStore{
		tensors: make(map[ncrypto.Hash]storedTensorEntry),
	}
}

// PutBrain stores all weight tensors of brain deduplicated by SPEC-006 §6.1
// TensorLeaf(idx) hash and returns its compact BrainManifest + byte-savings stats.
func (s *CASStore) PutBrain(brain *evalvm.Brain) (*BrainManifest, PutStats, error) {
	if brain == nil || brain.Program == nil || brain.Weights == nil {
		return nil, PutStats{}, evalvm.ErrNilBrain
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(brain.Weights.Tensors)
	tensorLeaves := make([]ncrypto.Hash, n)
	tensorMeta := make([]evalvm.TensorLeafFields, n)
	stats := PutStats{TotalChunks: n}

	for i, t := range brain.Weights.Tensors {
		if !t.Format.Valid() {
			return nil, PutStats{}, fmt.Errorf("%w: tensor %d format %s", evalvm.ErrInvalidTensorFormat, i, t.Format)
		}
		if t.Rows == 0 || t.Cols == 0 || len(t.Values) == 0 || uint64(len(t.Values)) != uint64(t.Rows)*uint64(t.Cols) {
			return nil, PutStats{}, fmt.Errorf("%w: tensor %d", evalvm.ErrEmptyTensor, i)
		}
		idx := uint32(i)
		h := HashTensorLeaf(idx, t)
		tensorLeaves[i] = h
		tensorMeta[i] = t.LeafFields(idx)
		sz := t.ByteSize()
		stats.TotalWeightBytes += sz

		if _, exists := s.tensors[h]; exists {
			stats.DedupedChunks++
			stats.DedupSavedBytes += sz
		} else {
			cpVals := make([]int32, len(t.Values))
			copy(cpVals, t.Values)
			s.tensors[h] = storedTensorEntry{
				index: idx,
				tensor: evalvm.WeightTensor{
					Rows:   t.Rows,
					Cols:   t.Cols,
					Format: t.Format,
					Values: cpVals,
				},
			}
			stats.NewChunksStored++
			stats.NewBytesWritten += sz
		}
	}

	wroot := ncrypto.ComputeMerkleRoot(tensorLeaves)
	manifest := &BrainManifest{
		Name:            brain.Name,
		ArchHash:        brain.ArchHash(),
		WeightRoot:      wroot,
		ChunkMerkleRoot: wroot,
		Program:         brain.Program,
		ChunkHashes:     tensorLeaves,
		TensorMeta:      tensorMeta,
	}
	return manifest, stats, nil
}

// GetBrain reconstructs a complete executable evalvm.Brain from manifest tensors
// and verifies ArchHash and WeightRootV2 bit-for-bit.
func (s *CASStore) GetBrain(m *BrainManifest) (*evalvm.Brain, error) {
	if m == nil || m.Program == nil {
		return nil, evalvm.ErrNilBrain
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	tensors := make([]evalvm.WeightTensor, len(m.ChunkHashes))
	for i, h := range m.ChunkHashes {
		entry, ok := s.tensors[h]
		if !ok {
			return nil, fmt.Errorf("%w: tensor %d (%s)", ErrChunkNotFound, i, h.Short())
		}
		t := entry.tensor
		if HashTensorLeaf(uint32(i), t) != h {
			return nil, fmt.Errorf("%w: tensor %d (%s)", ErrCorruptedChunk, i, h.Short())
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

// HasChunk reports whether TensorLeaf hash h is already stored locally.
func (s *CASStore) HasChunk(h ncrypto.Hash) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.tensors[h]
	return ok
}

// PutChunk verifies that t hashes exactly to TensorLeaf(idx) == h (rejecting any
// 1-bit tamper or format/index mismatch) and stores an immutable copy in CASStore.
func (s *CASStore) PutChunk(idx uint32, h ncrypto.Hash, t evalvm.WeightTensor) error {
	if !t.Format.Valid() {
		return fmt.Errorf("%w: invalid tensor format %s", ErrCorruptedChunk, t.Format)
	}
	if len(t.Values) == 0 {
		return fmt.Errorf("%w: empty tensor", ErrCorruptedChunk)
	}
	got := HashTensorLeaf(idx, t)
	if got != h {
		return fmt.Errorf("%w: got %s, want %s", ErrCorruptedChunk, got.Short(), h.Short())
	}
	cpVals := make([]int32, len(t.Values))
	copy(cpVals, t.Values)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tensors[h] = storedTensorEntry{
		index:  idx,
		tensor: evalvm.WeightTensor{Rows: t.Rows, Cols: t.Cols, Format: t.Format, Values: cpVals},
	}
	return nil
}

// GetChunk fetches a single immutable WeightTensor copy by its TensorLeaf hash.
func (s *CASStore) GetChunk(h ncrypto.Hash) (evalvm.WeightTensor, bool) {
	_, t, ok := s.GetChunkWithIndex(h)
	return t, ok
}

// GetChunkWithIndex fetches a stored WeightTensor copy along with its committed TensorIndex.
func (s *CASStore) GetChunkWithIndex(h ncrypto.Hash) (uint32, evalvm.WeightTensor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.tensors[h]
	if !ok {
		return 0, evalvm.WeightTensor{}, false
	}
	cpVals := make([]int32, len(entry.tensor.Values))
	copy(cpVals, entry.tensor.Values)
	return entry.index, evalvm.WeightTensor{
		Rows:   entry.tensor.Rows,
		Cols:   entry.tensor.Cols,
		Format: entry.tensor.Format,
		Values: cpVals,
	}, true
}

// DeleteChunk removes a single tensor by its TensorLeaf hash (used to simulate Data Withholding).
func (s *CASStore) DeleteChunk(h ncrypto.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tensors, h)
}

// TotalBytes returns the total weight bytes currently held in the store.
func (s *CASStore) TotalBytes() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var total uint64
	for _, entry := range s.tensors {
		total += entry.tensor.ByteSize()
	}
	return total
}

// ChunkCount returns the number of unique deduplicated tensors currently stored.
func (s *CASStore) ChunkCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.tensors)
}

// GarbageCollect retains ONLY tensors referenced by pinned active winning
// manifests, reclaiming all losing and spam candidate tensors at epoch end.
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
	for h, entry := range s.tensors {
		if !keep[h] {
			reclaimedBytes += entry.tensor.ByteSize()
			reclaimedChunks++
			delete(s.tensors, h)
		}
	}
	return reclaimedChunks, reclaimedBytes
}
