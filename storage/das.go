package storage

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// DASMode identifies the operational verification mode of RunDASAudit.
type DASMode string

const (
	// DASModeLocalSelfCheck is the v0.9 stub mode: TxReveal embeds the full Brain
	// directly and populates the local in-memory CASStore before RunDASAudit samples
	// that same local store. It verifies 4 KiB proof plumbing ONLY and cannot catch
	// network data withholding in v0.9. Real network DAS (where TxReveal posts a
	// manifest commitment only and peers sample chunks from miners over P2P) is
	// gated on Phase C (SPEC-006).
	DASModeLocalSelfCheck DASMode = "local-self-check-stub"
)

// CurrentDASMode reports the active DAS mode in v0.9 (local self-check stub).
const CurrentDASMode = DASModeLocalSelfCheck

// ChunkAvailabilityProof proves that a specific 4 KiB weight chunk (derived on
// demand from a stored tensor) exists and opens cleanly against WeightRootV2.
type ChunkAvailabilityProof struct {
	GlobalChunkIndex int
	Tensor           evalvm.TensorLeafFields
	Chunk            evalvm.ChunkOpening
	TensorProof      *ncrypto.MerkleProof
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

// ProveChunk builds a 4 KiB chunk availability proof on demand from the stored
// tensor covering globalChunkIdx (chunks are never stored separately).
func (s *CASStore) ProveChunk(m *BrainManifest, globalChunkIdx int) (*ChunkAvailabilityProof, error) {
	if m == nil {
		return nil, ErrManifestMismatch
	}
	if err := m.Validate(m.WeightRoot); err != nil {
		return nil, err
	}
	tensorIdx, localChunkIdx, ok := m.LocateDataChunk(globalChunkIdx)
	if !ok || int(tensorIdx) >= len(m.ChunkHashes) {
		return nil, ncrypto.ErrMerkleIndexOutOfRange
	}
	h := m.ChunkHashes[tensorIdx]

	_, t, exists := s.lookupLeaf(h)
	if !exists {
		return nil, fmt.Errorf("%w: tensor %d (%s) missing from store", ErrDataWithholding, tensorIdx, h.Short())
	}

	chunkLeaves := t.ChunkLeaves()
	if localChunkIdx >= uint64(len(chunkLeaves)) {
		return nil, ncrypto.ErrMerkleIndexOutOfRange
	}
	chunkData, err := t.ChunkBytes(localChunkIdx)
	if err != nil {
		return nil, err
	}
	chunkProof, err := ncrypto.BuildMerkleProof(chunkLeaves, int(localChunkIdx))
	if err != nil {
		return nil, err
	}
	tensorProof, err := ncrypto.BuildMerkleProof(m.ChunkHashes, int(tensorIdx))
	if err != nil {
		return nil, err
	}

	return &ChunkAvailabilityProof{
		GlobalChunkIndex: globalChunkIdx,
		Tensor:           t.LeafFields(tensorIdx),
		Chunk: evalvm.ChunkOpening{
			ChunkIndex: localChunkIdx,
			Data:       chunkData,
			Proof:      chunkProof,
		},
		TensorProof: tensorProof,
	}, nil
}

// VerifyChunkProofAgainstRoot independently verifies a 4 KiB
// ChunkAvailabilityProof against manifest m anchored to an external committed
// expectedWeightRoot for the exact requested expectedGlobalChunkIndex (P1 #8,
// Round-9 P2 #8):
//  1. m.Validate(expectedWeightRoot) MUST pass across ALL tensors and match expectedWeightRoot.
//  2. p.GlobalChunkIndex MUST equal expectedGlobalChunkIndex.
//  3. m.LocateDataChunk(expectedGlobalChunkIndex) MUST map to the exact
//     (p.Tensor.Index, p.Chunk.ChunkIndex) coordinates committed in m.TensorMeta.
//  4. Both chunk and tensor Merkle proofs MUST bind those exact indices and
//     open cleanly against expectedWeightRoot via evalvm.VerifyChunkOpening.
func VerifyChunkProofAgainstRoot(expectedWeightRoot ncrypto.Hash, m *BrainManifest, expectedGlobalChunkIndex int, p *ChunkAvailabilityProof) bool {
	if m == nil || p == nil || expectedGlobalChunkIndex < 0 {
		return false
	}
	// Round-7 P2 #15, Round-8 P2 #11, Round-9 P2 #8: verify full manifest
	// integrity across ALL tensors anchored to expectedWeightRoot so neither
	// unsampled tensors nor the entire manifest root can be forged.
	if err := m.Validate(expectedWeightRoot); err != nil {
		return false
	}
	if p.GlobalChunkIndex != expectedGlobalChunkIndex {
		return false
	}
	wantTensorIdx, wantLocalChunkIdx, ok := m.LocateDataChunk(expectedGlobalChunkIndex)
	if !ok || int(wantTensorIdx) >= len(m.TensorMeta) {
		return false
	}
	if p.Tensor.Index != wantTensorIdx || p.Chunk.ChunkIndex != wantLocalChunkIdx {
		return false
	}
	if p.Tensor != m.TensorMeta[wantTensorIdx] {
		return false
	}
	if p.Chunk.Proof == nil || p.Chunk.Proof.Index != int(wantLocalChunkIdx) {
		return false
	}
	if p.TensorProof == nil || p.TensorProof.Index != int(wantTensorIdx) {
		return false
	}
	if err := evalvm.VerifyChunkOpening(expectedWeightRoot, uint32(len(m.ChunkHashes)), p.Tensor, p.Chunk, p.TensorProof); err != nil {
		return false
	}
	// Also enforce RFC 6962 verifier-committed tensor leaf count (len(m.ChunkHashes))
	// against expectedWeightRoot so prover-supplied LeafCount is never trusted (Round-5 P1 #7).
	return ncrypto.VerifyMerkleProofAt(expectedWeightRoot, m.ChunkHashes[wantTensorIdx], int(wantTensorIdx), len(m.ChunkHashes), p.TensorProof)
}

// VerifyChunkProof verifies a ChunkAvailabilityProof against m using m.WeightRoot.
// Consensus and Phase C verifiers MUST call VerifyChunkProofAgainstRoot with the
// on-chain committed WeightRoot anchor instead of trusting a prover-supplied root.
func VerifyChunkProof(m *BrainManifest, expectedGlobalChunkIndex int, p *ChunkAvailabilityProof) bool {
	if m == nil {
		return false
	}
	return VerifyChunkProofAgainstRoot(m.WeightRoot, m, expectedGlobalChunkIndex, p)
}

// RunDASAuditAgainstRoot executes a randomized Data Availability Sampling audit
// of k 4 KiB chunks against store anchored to an external committed
// expectedWeightRoot. Any root mismatch, missing chunk, or tampered proof fails
// immediately with ErrDataWithholding.
//
// STUB NOTICE (v0.9 / DASModeLocalSelfCheck): when called on the same local
// CASStore that TxReveal just populated from an inline Brain, this audit is a
// local self-check of 4 KiB Merkle proof plumbing ONLY. Any failure in live v0.9
// consensus indicates a local node/CAS bug and is escalated as fatal
// protocol.ErrInternalDASInvariant (never slashing the miner;
// StatusDataWithholdingSlash is unreachable in v0.9). True network DAS over P2P
// chunked reveal lands in Phase C (SPEC-006).
func RunDASAuditAgainstRoot(store *CASStore, expectedWeightRoot ncrypto.Hash, m *BrainManifest, challengeSeed ncrypto.Hash, samples int) error {
	if err := m.Validate(expectedWeightRoot); err != nil {
		return fmt.Errorf("%w: %v", ErrDataWithholding, err)
	}
	totalChunks := m.TotalDataChunks()
	if totalChunks == 0 {
		return ErrDataWithholding
	}
	indices := SampleIndices(challengeSeed, totalChunks, samples)
	for _, globalIdx := range indices {
		cp, err := store.ProveChunk(m, globalIdx)
		if err != nil {
			return err
		}
		if !VerifyChunkProofAgainstRoot(expectedWeightRoot, m, globalIdx, cp) {
			return fmt.Errorf("%w: invalid 4 KiB chunk merkle proof for global chunk %d", ErrDataWithholding, globalIdx)
		}
	}
	return nil
}

// RunDASAudit executes RunDASAuditAgainstRoot anchored to m.WeightRoot.
// Consensus callers should prefer RunDASAuditAgainstRoot with the externally
// committed WeightRoot.
func RunDASAudit(store *CASStore, m *BrainManifest, challengeSeed ncrypto.Hash, samples int) error {
	if m == nil {
		return fmt.Errorf("%w: %v", ErrDataWithholding, ErrManifestMismatch)
	}
	return RunDASAuditAgainstRoot(store, m.WeightRoot, m, challengeSeed, samples)
}
