package storage

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// ChunkAvailabilityProof proves that a specific tensor chunk exists in the
// network and belongs to the committed ChunkMerkleRoot.
type ChunkAvailabilityProof struct {
	Index  int
	Tensor evalvm.WeightTensor
	Proof  *ncrypto.MerkleProof
}

// SampleIndices deterministically picks up to k unique chunk indices in
// [0, numChunks) seeded by challengeSeed (e.g., future blockhash + verifier addr).
func SampleIndices(challengeSeed ncrypto.Hash, numChunks, k int) []int {
	if numChunks <= 0 || k <= 0 {
		return nil
	}
	if k >= numChunks {
		out := make([]int, numChunks)
		for i := 0; i < numChunks; i++ {
			out[i] = i
		}
		return out
	}

	picked := make(map[int]bool, k)
	out := make([]int, 0, k)
	for step := uint64(0); len(out) < k; step++ {
		var sb [8]byte
		binary.BigEndian.PutUint64(sb[:], step)
		h := ncrypto.DomainHash("noegesis/v0/das-sample", challengeSeed[:], sb[:])
		idx := int(binary.BigEndian.Uint64(h[0:8]) % uint64(numChunks))
		if !picked[idx] {
			picked[idx] = true
			out = append(out, idx)
		}
	}
	return out
}

// ProveChunk builds a verifiable Merkle availability proof for chunk index idx.
func (s *CASStore) ProveChunk(m *BrainManifest, idx int) (*ChunkAvailabilityProof, error) {
	if m == nil || idx < 0 || idx >= len(m.ChunkHashes) {
		return nil, ncrypto.ErrMerkleIndexOutOfRange
	}
	h := m.ChunkHashes[idx]

	s.mu.RLock()
	t, ok := s.chunks[h]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: chunk %d (%s) missing from store", ErrDataWithholding, idx, h.Short())
	}

	proof, err := ncrypto.BuildMerkleProof(m.ChunkHashes, idx)
	if err != nil {
		return nil, err
	}
	cpVals := make([]int32, len(t.Values))
	copy(cpVals, t.Values)
	return &ChunkAvailabilityProof{
		Index:  idx,
		Tensor: evalvm.WeightTensor{Rows: t.Rows, Cols: t.Cols, Format: t.Format, Values: cpVals},
		Proof:  proof,
	}, nil
}

// VerifyChunkProof independently verifies a ChunkAvailabilityProof against chunkRoot.
func VerifyChunkProof(chunkRoot ncrypto.Hash, p *ChunkAvailabilityProof) bool {
	if p == nil || p.Proof == nil {
		return false
	}
	leaf := HashTensorContent(p.Tensor)
	return ncrypto.VerifyMerkleProof(chunkRoot, leaf, p.Proof)
}

// RunDASAudit executes a randomized Data Availability Sampling audit of k chunks
// against store. Any missing or tampered chunk fails immediately with ErrDataWithholding.
func RunDASAudit(store *CASStore, m *BrainManifest, challengeSeed ncrypto.Hash, samples int) error {
	if m == nil || len(m.ChunkHashes) == 0 {
		return ErrDataWithholding
	}
	indices := SampleIndices(challengeSeed, len(m.ChunkHashes), samples)
	for _, idx := range indices {
		cp, err := store.ProveChunk(m, idx)
		if err != nil {
			return err
		}
		if !VerifyChunkProof(m.ChunkMerkleRoot, cp) {
			return fmt.Errorf("%w: invalid merkle proof for chunk %d", ErrDataWithholding, idx)
		}
	}
	return nil
}
