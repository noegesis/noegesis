// Package storage implements an IN-MEMORY content-addressed, cross-generation
// tensor store with position-independent payload deduplication, dry-run overlay
// isolation, epoch-end garbage collection, and on-demand 4 KiB chunk-level
// Merkle Data Availability Sampling (DAS) verification against WeightRootV2.
//
// Persistence boundary: CASStore lives strictly in RAM and is NOT durable across
// restarts; on-disk persistence of .noe brains, blocks.log, and exam bundles is
// handled separately by node/persist.go.
//
// DAS status (v0.9): RunDASAudit currently executes in DASModeLocalSelfCheck
// mode (a local self-check stub against the same in-memory CASStore populated
// during TxReveal). Network-level P2P chunked reveal and anti-withholding DAS
// audits against remote miners are scheduled for Phase C (SPEC-006).
package storage

import (
	"encoding/binary"
	"fmt"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	// DomainTensorContent is the position-independent content deduplication hash
	// domain (excluding tensor index) used internally by CASStore.
	DomainTensorContent = "noegesis/v1/tensor-content"

	ErrChunkNotFound    = ncrypto.SentinelError("storage: content-addressed tensor missing")
	ErrDataWithholding  = ncrypto.SentinelError("storage: data availability audit failed (miner withheld chunk)")
	ErrCorruptedChunk   = ncrypto.SentinelError("storage: tensor leaf hash mismatch")
	ErrManifestMismatch = ncrypto.SentinelError("storage: reconstructed brain hashes disagree with manifest")
)

// BrainManifest is the compact metadata descriptor referencing a brain's
// architecture bytecode, SPEC-006 §6.1 TensorLeaf hashes, per-tensor chunk
// roots, and per-tensor metadata for on-demand 4 KiB chunk addressing without
// storing chunks separately.
type BrainManifest struct {
	Name             string
	ArchHash         ncrypto.Hash
	WeightRoot       ncrypto.Hash // SPEC-006 §6.1 WeightRootV2 == Merkle(ChunkHashes)
	ChunkMerkleRoot  ncrypto.Hash // Identical to WeightRoot (Merkle root over TensorLeaf hashes)
	Program          *evalvm.Program
	ChunkHashes      []ncrypto.Hash            // Ordered SPEC-006 §6.1 TensorLeaf(idx) hashes
	TensorChunkRoots []ncrypto.Hash            // Per-tensor 4 KiB ChunkRoot_i binding TensorMeta[i] to ChunkHashes[i]
	TensorMeta       []evalvm.TensorLeafFields // Per-tensor shape, format, and byte_len metadata
}

// expectedTensorByteLen computes the exact serialized payload byte length for a
// tensor descriptor according to its SPEC-006 §6.1 / SPEC-002 format:
//   - TensorFormatDenseQ16: 4 bytes per int32 element (Rows * Cols * 4).
//   - TensorFormatQ8B32:    Cols is stored int32 words per row and MUST be a
//     positive multiple of evalvm.Q8BlockWords (9 words = 36 bytes per 32-lane
//     Q8Block32); ByteLen = Rows * (Cols / 9) * 36.
//   - TensorFormatQ4B32:    Cols is stored int32 words per row and MUST be a
//     positive multiple of evalvm.Q4BlockWords (5 words = 20 bytes per 32-lane
//     Q4Block32); ByteLen = Rows * (Cols / 5) * 20.
func expectedTensorByteLen(meta evalvm.TensorLeafFields) (uint64, error) {
	if meta.Rows == 0 || meta.Cols == 0 {
		return 0, fmt.Errorf("%w: zero tensor dimension rows=%d cols=%d", ErrManifestMismatch, meta.Rows, meta.Cols)
	}
	rows := uint64(meta.Rows)
	cols := uint64(meta.Cols)
	var rowBytes uint64
	switch meta.Format {
	case evalvm.TensorFormatDenseQ16:
		rowBytes = cols * 4
	case evalvm.TensorFormatQ8B32:
		if cols%evalvm.Q8BlockWords != 0 {
			return 0, fmt.Errorf("%w: Q8_B32 cols=%d not a multiple of %d", ErrManifestMismatch, meta.Cols, evalvm.Q8BlockWords)
		}
		blocksPerRow := cols / evalvm.Q8BlockWords
		rowBytes = blocksPerRow * (evalvm.Q8BlockWords * 4)
	case evalvm.TensorFormatQ4B32:
		if cols%evalvm.Q4BlockWords != 0 {
			return 0, fmt.Errorf("%w: Q4_B32 cols=%d not a multiple of %d", ErrManifestMismatch, meta.Cols, evalvm.Q4BlockWords)
		}
		blocksPerRow := cols / evalvm.Q4BlockWords
		rowBytes = blocksPerRow * (evalvm.Q4BlockWords * 4)
	default:
		return 0, fmt.Errorf("%w: unknown tensor format 0x%02x", ErrManifestMismatch, byte(meta.Format))
	}
	if rowBytes == 0 || rows > (^uint64(0))/rowBytes {
		return 0, fmt.Errorf("%w: tensor byte length overflow rows=%d cols=%d", ErrManifestMismatch, meta.Rows, meta.Cols)
	}
	return rows * rowBytes, nil
}

// Validate verifies full manifest integrity across ALL tensors (both sampled
// and unsampled, Round-8 P2 #11 & Round-9 P2 #8) anchored against the external
// committed expectedWeightRoot:
//  1. expectedWeightRoot is non-zero AND m.WeightRoot == expectedWeightRoot.
//  2. Non-empty ChunkHashes, matching lengths of TensorMeta & TensorChunkRoots.
//  3. WeightRoot == ComputeMerkleRoot(ChunkHashes) AND ChunkMerkleRoot == WeightRoot.
//  4. For every tensor i, TensorMeta[i] has valid index/shape/format/format-aware
//     ByteLen AND evalvm.ComputeTensorLeaf(TensorMeta[i], TensorChunkRoots[i]) == ChunkHashes[i],
//     preventing unsampled TensorMeta tampering or whole-manifest root forgery.
func (m *BrainManifest) Validate(expectedWeightRoot ncrypto.Hash) error {
	if m == nil {
		return ErrManifestMismatch
	}
	if expectedWeightRoot.IsZero() {
		return fmt.Errorf("%w: expectedWeightRoot must be non-zero", ErrManifestMismatch)
	}
	if m.WeightRoot != expectedWeightRoot {
		return fmt.Errorf("%w: WeightRoot %s != expected committed root %s",
			ErrManifestMismatch, m.WeightRoot.Short(), expectedWeightRoot.Short())
	}
	n := len(m.ChunkHashes)
	if n == 0 || len(m.TensorMeta) != n || len(m.TensorChunkRoots) != n {
		return fmt.Errorf("%w: manifest tensor count mismatch (chunks=%d meta=%d chunkRoots=%d)",
			ErrManifestMismatch, n, len(m.TensorMeta), len(m.TensorChunkRoots))
	}
	if m.WeightRoot != ncrypto.ComputeMerkleRoot(m.ChunkHashes) {
		return fmt.Errorf("%w: WeightRoot does not match Merkle(ChunkHashes)", ErrManifestMismatch)
	}
	if m.ChunkMerkleRoot != m.WeightRoot {
		return fmt.Errorf("%w: ChunkMerkleRoot does not match WeightRoot", ErrManifestMismatch)
	}
	for i := 0; i < n; i++ {
		meta := m.TensorMeta[i]
		if meta.Index != uint32(i) {
			return fmt.Errorf("%w: TensorMeta[%d].Index=%d != %d", ErrManifestMismatch, i, meta.Index, i)
		}
		wantByteLen, err := expectedTensorByteLen(meta)
		if err != nil {
			return fmt.Errorf("%w: TensorMeta[%d]: %v", ErrManifestMismatch, i, err)
		}
		if meta.ByteLen != wantByteLen {
			return fmt.Errorf("%w: TensorMeta[%d] ByteLen %d != format-expected %d (%s)",
				ErrManifestMismatch, i, meta.ByteLen, wantByteLen, meta.Format)
		}
		if got := evalvm.ComputeTensorLeaf(meta, m.TensorChunkRoots[i]); got != m.ChunkHashes[i] {
			return fmt.Errorf("%w: TensorMeta[%d] + TensorChunkRoots[%d] hash %s != ChunkHashes[%d] %s",
				ErrManifestMismatch, i, i, got.Short(), i, m.ChunkHashes[i].Short())
		}
	}
	return nil
}

// Clone returns a deep copy of BrainManifest so callers cannot mutate
// consensus-owned manifests or their slices/program (Consensus Invariant #5).
func (m *BrainManifest) Clone() *BrainManifest {
	if m == nil {
		return nil
	}
	cp := *m
	cp.Program = m.Program.Clone()
	if m.ChunkHashes != nil {
		cp.ChunkHashes = append([]ncrypto.Hash(nil), m.ChunkHashes...)
	}
	if m.TensorChunkRoots != nil {
		cp.TensorChunkRoots = append([]ncrypto.Hash(nil), m.TensorChunkRoots...)
	}
	if m.TensorMeta != nil {
		cp.TensorMeta = append([]evalvm.TensorLeafFields(nil), m.TensorMeta...)
	}
	return &cp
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

// HashTensorLeaf computes the SPEC-006 §6.1 TensorLeaf(idx) protocol commitment
// digest (which commits tensor index idx into WeightRootV2).
func HashTensorLeaf(idx uint32, t evalvm.WeightTensor) ncrypto.Hash {
	return t.LeafHash(idx)
}

// HashTensorContent computes a position-independent content hash over a tensor's
// shape, format, byte length, and 4 KiB ChunkRoot (excluding tensor index).
// CASStore deduplicates physical weight payloads by HashTensorContent so
// unchanged tensors deduplicate across generations even if inserted layers
// shift their tensor index.
func HashTensorContent(t evalvm.WeightTensor) ncrypto.Hash {
	var hdr [17]byte
	binary.BigEndian.PutUint32(hdr[0:4], t.Rows)
	binary.BigEndian.PutUint32(hdr[4:8], t.Cols)
	hdr[8] = byte(t.Format)
	binary.BigEndian.PutUint64(hdr[9:17], t.ByteSize())
	chunkRoot := t.ChunkRoot()
	return ncrypto.DomainHash(DomainTensorContent, hdr[:], chunkRoot[:])
}

type leafBinding struct {
	index       uint32
	contentHash ncrypto.Hash
}

// CASStore is an IN-MEMORY content-addressed tensor store. Protocol lookups are
// indexed by SPEC-006 §6.1 TensorLeaf(idx) hashes while underlying weight blobs
// are deduplicated by position-independent HashTensorContent(t) hashes.
// On-disk persistence is handled externally by node/persist.go.
//
// Dry-run clones should call NewOverlay() so rejected candidate blocks never
// pollute the live store, and call FlushIntoParent() only upon block commit.
type CASStore struct {
	mu            sync.RWMutex
	parent        *CASStore
	leafToContent map[ncrypto.Hash]leafBinding
	blobs         map[ncrypto.Hash]evalvm.WeightTensor
}

// NewCASStore initializes an empty in-memory content-addressed tensor store.
func NewCASStore() *CASStore {
	return &CASStore{
		leafToContent: make(map[ncrypto.Hash]leafBinding),
		blobs:         make(map[ncrypto.Hash]evalvm.WeightTensor),
	}
}

// NewOverlay returns an isolated in-memory write overlay backed read-only by s.
// Writes to the overlay never mutate s until FlushIntoParent is called.
func (s *CASStore) NewOverlay() *CASStore {
	if s == nil {
		return nil
	}
	return &CASStore{
		parent:        s,
		leafToContent: make(map[ncrypto.Hash]leafBinding),
		blobs:         make(map[ncrypto.Hash]evalvm.WeightTensor),
	}
}

// FlushIntoParent atomically merges all blobs and leaf bindings written into
// this overlay into its parent CASStore. No-op if s is nil or has no parent.
func (s *CASStore) FlushIntoParent() {
	if s == nil || s.parent == nil {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	p := s.parent
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ch := range ncrypto.SortedHashKeys(s.blobs) {
		if _, exists := p.blobs[ch]; !exists {
			p.blobs[ch] = s.blobs[ch]
		}
	}
	for _, lh := range ncrypto.SortedHashKeys(s.leafToContent) {
		p.leafToContent[lh] = s.leafToContent[lh]
	}
}

func (s *CASStore) hasBlobLocked(contentHash ncrypto.Hash) bool {
	if _, ok := s.blobs[contentHash]; ok {
		return true
	}
	if s.parent != nil {
		return s.parent.hasBlob(contentHash)
	}
	return false
}

func (s *CASStore) hasBlob(contentHash ncrypto.Hash) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasBlobLocked(contentHash)
}

func (s *CASStore) getBlob(contentHash ncrypto.Hash) (evalvm.WeightTensor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t, ok := s.blobs[contentHash]; ok {
		return t, true
	}
	if s.parent != nil {
		return s.parent.getBlob(contentHash)
	}
	return evalvm.WeightTensor{}, false
}

func (s *CASStore) lookupLeafLocked(h ncrypto.Hash) (leafBinding, evalvm.WeightTensor, bool) {
	if bind, ok := s.leafToContent[h]; ok {
		if t, ok := s.blobs[bind.contentHash]; ok {
			return bind, t, true
		}
		if s.parent != nil {
			if t, ok := s.parent.getBlob(bind.contentHash); ok {
				return bind, t, true
			}
		}
		return leafBinding{}, evalvm.WeightTensor{}, false
	}
	if s.parent != nil {
		return s.parent.lookupLeaf(h)
	}
	return leafBinding{}, evalvm.WeightTensor{}, false
}

func (s *CASStore) lookupLeaf(h ncrypto.Hash) (leafBinding, evalvm.WeightTensor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lookupLeafLocked(h)
}

// PutBrain stores all weight tensors of brain deduplicated by position-independent
// HashTensorContent(t), indexed by SPEC-006 §6.1 TensorLeaf(idx), and returns
// its compact BrainManifest + byte-savings stats.
func (s *CASStore) PutBrain(brain *evalvm.Brain) (*BrainManifest, PutStats, error) {
	if brain == nil || brain.Program == nil || brain.Weights == nil {
		return nil, PutStats{}, evalvm.ErrNilBrain
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(brain.Weights.Tensors)
	tensorLeaves := make([]ncrypto.Hash, n)
	tensorChunkRoots := make([]ncrypto.Hash, n)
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
		meta := t.LeafFields(idx)
		chunkRoot := t.ChunkRoot()
		leafH := evalvm.ComputeTensorLeaf(meta, chunkRoot)
		contentH := HashTensorContent(t)
		tensorLeaves[i] = leafH
		tensorChunkRoots[i] = chunkRoot
		tensorMeta[i] = meta
		sz := t.ByteSize()
		stats.TotalWeightBytes += sz

		if s.hasBlobLocked(contentH) {
			stats.DedupedChunks++
			stats.DedupSavedBytes += sz
		} else {
			cpVals := make([]int32, len(t.Values))
			copy(cpVals, t.Values)
			s.blobs[contentH] = evalvm.WeightTensor{
				Rows:   t.Rows,
				Cols:   t.Cols,
				Format: t.Format,
				Values: cpVals,
			}
			stats.NewChunksStored++
			stats.NewBytesWritten += sz
		}
		s.leafToContent[leafH] = leafBinding{
			index:       idx,
			contentHash: contentH,
		}
	}

	wroot := ncrypto.ComputeMerkleRoot(tensorLeaves)
	manifest := &BrainManifest{
		Name:             brain.Name,
		ArchHash:         brain.ArchHash(),
		WeightRoot:       wroot,
		ChunkMerkleRoot:  wroot,
		Program:          brain.Program,
		ChunkHashes:      tensorLeaves,
		TensorChunkRoots: tensorChunkRoots,
		TensorMeta:       tensorMeta,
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
		_, t, ok := s.lookupLeafLocked(h)
		if !ok {
			return nil, fmt.Errorf("%w: tensor %d (%s)", ErrChunkNotFound, i, h.Short())
		}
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

// HasChunk reports whether TensorLeaf hash h is already stored locally (or in parent).
func (s *CASStore) HasChunk(h ncrypto.Hash) bool {
	_, _, ok := s.lookupLeaf(h)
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
	contentH := HashTensorContent(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasBlobLocked(contentH) {
		cpVals := make([]int32, len(t.Values))
		copy(cpVals, t.Values)
		s.blobs[contentH] = evalvm.WeightTensor{Rows: t.Rows, Cols: t.Cols, Format: t.Format, Values: cpVals}
	}
	s.leafToContent[h] = leafBinding{
		index:       idx,
		contentHash: contentH,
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
	bind, t, ok := s.lookupLeaf(h)
	if !ok {
		return 0, evalvm.WeightTensor{}, false
	}
	cpVals := make([]int32, len(t.Values))
	copy(cpVals, t.Values)
	return bind.index, evalvm.WeightTensor{
		Rows:   t.Rows,
		Cols:   t.Cols,
		Format: t.Format,
		Values: cpVals,
	}, true
}

// DeleteChunk removes a single tensor leaf binding (and its underlying blob if
// no other leaf references it). Used in tests to simulate Data Withholding.
func (s *CASStore) DeleteChunk(h ncrypto.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	bind, ok := s.leafToContent[h]
	if !ok {
		return
	}
	delete(s.leafToContent, h)
	stillReferenced := false
	for _, lh := range ncrypto.SortedHashKeys(s.leafToContent) {
		if s.leafToContent[lh].contentHash == bind.contentHash {
			stillReferenced = true
		}
	}
	if !stillReferenced {
		delete(s.blobs, bind.contentHash)
	}
}

func (s *CASStore) collectBlobSizes(seen map[ncrypto.Hash]uint64) {
	s.mu.RLock()
	for _, ch := range ncrypto.SortedHashKeys(s.blobs) {
		if _, ok := seen[ch]; !ok {
			seen[ch] = s.blobs[ch].ByteSize()
		}
	}
	p := s.parent
	s.mu.RUnlock()
	if p != nil {
		p.collectBlobSizes(seen)
	}
}

// TotalBytes returns the total unique deduplicated weight bytes currently held in the store.
func (s *CASStore) TotalBytes() uint64 {
	if s.parent == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var total uint64
		for _, ch := range ncrypto.SortedHashKeys(s.blobs) {
			total += s.blobs[ch].ByteSize()
		}
		return total
	}
	seen := make(map[ncrypto.Hash]uint64)
	s.collectBlobSizes(seen)
	var total uint64
	for _, ch := range ncrypto.SortedHashKeys(seen) {
		total += seen[ch]
	}
	return total
}

// ChunkCount returns the number of unique deduplicated tensor blobs currently stored.
func (s *CASStore) ChunkCount() int {
	if s.parent == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return len(s.blobs)
	}
	seen := make(map[ncrypto.Hash]uint64)
	s.collectBlobSizes(seen)
	return len(seen)
}

// GarbageCollect retains ONLY tensors referenced by pinned active winning
// manifests, reclaiming all losing and spam candidate tensors at epoch end.
func (s *CASStore) GarbageCollect(pinned []*BrainManifest) (reclaimedChunks int, reclaimedBytes uint64) {
	keepLeaves := make(map[ncrypto.Hash]bool)
	for _, m := range pinned {
		if m == nil {
			continue
		}
		for _, h := range m.ChunkHashes {
			keepLeaves[h] = true
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	keepBlobs := make(map[ncrypto.Hash]bool)
	for _, lh := range ncrypto.SortedHashKeys(s.leafToContent) {
		bind := s.leafToContent[lh]
		if keepLeaves[lh] {
			keepBlobs[bind.contentHash] = true
		} else {
			delete(s.leafToContent, lh)
		}
	}
	for _, ch := range ncrypto.SortedHashKeys(s.blobs) {
		if !keepBlobs[ch] {
			reclaimedBytes += s.blobs[ch].ByteSize()
			reclaimedChunks++
			delete(s.blobs, ch)
		}
	}
	return reclaimedChunks, reclaimedBytes
}
