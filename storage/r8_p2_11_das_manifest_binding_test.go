package storage

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func buildMultiTensorBrainForDASTest() *evalvm.Brain {
	// Tensor 0: 1 chunk (16 bytes), Tensor 1: 4 chunks (16384 bytes), Tensor 2: 1 chunk (16 bytes) -> 6 chunks total.
	t0 := evalvm.WeightTensor{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1, 2, 3, 4}}
	v1 := make([]int32, 4*evalvm.WeightChunkWords)
	for i := range v1 {
		v1[i] = int32(i + 1)
	}
	t1 := evalvm.WeightTensor{Rows: 4, Cols: evalvm.WeightChunkWords, Format: evalvm.TensorFormatDenseQ16, Values: v1}
	t2 := evalvm.WeightTensor{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{9, 8, 7, 6}}
	return &evalvm.Brain{
		Name: "r8-p2-11-das-multi-tensor",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{t0, t1, t2},
		},
	}
}

// TestR8_P2_11_DASManifestBindsAllTensorMetaAndChunkMerkleRoot verifies Round-8
// P2 #11:
//  1. Every TensorMeta[i] (INCLUDING unsampled tensors) MUST match ChunkHashes[i]
//     via ComputeTensorLeaf(TensorMeta[i], TensorChunkRoots[i]) so an attacker
//     cannot shrink unsampled TensorMeta[j].ByteLen to shrink TotalDataChunks().
//  2. ChunkMerkleRoot MUST equal WeightRoot == Merkle(ChunkHashes).
func TestR8_P2_11_DASManifestBindsAllTensorMetaAndChunkMerkleRoot(t *testing.T) {
	store := NewCASStore()
	brain := buildMultiTensorBrainForDASTest()
	man, _, err := store.PutBrain(brain)
	if err != nil {
		t.Fatalf("PutBrain: %v", err)
	}
	if man.TotalDataChunks() != 6 {
		t.Fatalf("expected 6 total 4 KiB chunks (1+4+1), got %d", man.TotalDataChunks())
	}
	if err := man.Validate(man.WeightRoot); err != nil {
		t.Fatalf("clean manifest failed Validate: %v", err)
	}
	if err := man.Validate(ncrypto.Hash{}); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("zero expectedWeightRoot must fail Validate, got %v", err)
	}
	proof0, err := store.ProveChunk(man, 0)
	if err != nil {
		t.Fatalf("ProveChunk(0): %v", err)
	}
	if !VerifyChunkProofAgainstRoot(man.WeightRoot, man, 0, proof0) {
		t.Fatalf("clean VerifyChunkProofAgainstRoot(0) failed")
	}
	seed := ncrypto.DomainHash("test/r8-p2-11-das", []byte("seed"))
	if err := RunDASAuditAgainstRoot(store, man.WeightRoot, man, seed, 4); err != nil {
		t.Fatalf("clean RunDASAuditAgainstRoot failed: %v", err)
	}

	// Round-9 P2 #8: Adversarial whole-manifest root substitution attack —
	// attacker builds a completely self-consistent smaller manifest with its own
	// recomputed WeightRoot != committedWeightRoot. Validate(committedRoot),
	// VerifyChunkProofAgainstRoot, and RunDASAuditAgainstRoot MUST reject it.
	forgedBrain := &evalvm.Brain{
		Name:    "forged-tiny-brain",
		Program: brain.Program.Clone(),
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1, 2, 3, 4}}},
		},
	}
	forgedMan, _, err := store.PutBrain(forgedBrain)
	if err != nil {
		t.Fatalf("PutBrain(forgedBrain): %v", err)
	}
	forgedProof0, err := store.ProveChunk(forgedMan, 0)
	if err != nil {
		t.Fatalf("ProveChunk(forged, 0): %v", err)
	}
	if err := forgedMan.Validate(man.WeightRoot); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("forged self-consistent manifest with mismatched root MUST fail Validate(committedRoot), got %v", err)
	}
	if VerifyChunkProofAgainstRoot(man.WeightRoot, forgedMan, 0, forgedProof0) {
		t.Fatalf("VerifyChunkProofAgainstRoot MUST reject forged self-consistent manifest against committed root")
	}
	if err := RunDASAuditAgainstRoot(store, man.WeightRoot, forgedMan, seed, 1); !errors.Is(err, ErrDataWithholding) {
		t.Fatalf("RunDASAuditAgainstRoot MUST reject forged self-consistent manifest against committed root, got %v", err)
	}

	// Round-9 P2 #8: Format-aware ByteLen & block-word alignment checks for Q8_B32 and Q4_B32.
	q8Valid := &evalvm.Brain{
		Name:    "valid-q8-q4",
		Program: brain.Program.Clone(),
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 2, Cols: evalvm.Q8BlockWords * 2, Format: evalvm.TensorFormatQ8B32, Values: make([]int32, 2*evalvm.Q8BlockWords*2)},
				{Rows: 3, Cols: evalvm.Q4BlockWords * 2, Format: evalvm.TensorFormatQ4B32, Values: make([]int32, 3*evalvm.Q4BlockWords*2)},
			},
		},
	}
	qMan, _, err := store.PutBrain(q8Valid)
	if err != nil {
		t.Fatalf("PutBrain(q8/q4): %v", err)
	}
	if err := qMan.Validate(qMan.WeightRoot); err != nil {
		t.Fatalf("valid Q8_B32 + Q4_B32 manifest failed Validate: %v", err)
	}
	// Bad Q8_B32 cols (not multiple of Q8BlockWords=9) even with self-consistent recomputed leaf/root MUST fail.
	badQ8 := qMan.Clone()
	badQ8.TensorMeta[0].Cols = 4 // not divisible by 9
	badQ8.TensorMeta[0].ByteLen = 2 * 4 * 4
	badQ8.ChunkHashes[0] = evalvm.ComputeTensorLeaf(badQ8.TensorMeta[0], badQ8.TensorChunkRoots[0])
	badQ8.WeightRoot = ncrypto.ComputeMerkleRoot(badQ8.ChunkHashes)
	badQ8.ChunkMerkleRoot = badQ8.WeightRoot
	if err := badQ8.Validate(badQ8.WeightRoot); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("Q8_B32 tensor with cols=%d (not multiple of %d) MUST fail Validate, got %v", badQ8.TensorMeta[0].Cols, evalvm.Q8BlockWords, err)
	}
	// Bad Q4_B32 cols (not multiple of Q4BlockWords=5) even with self-consistent recomputed leaf/root MUST fail.
	badQ4 := qMan.Clone()
	badQ4.TensorMeta[1].Cols = 4 // not divisible by 5
	badQ4.TensorMeta[1].ByteLen = 3 * 4 * 4
	badQ4.ChunkHashes[1] = evalvm.ComputeTensorLeaf(badQ4.TensorMeta[1], badQ4.TensorChunkRoots[1])
	badQ4.WeightRoot = ncrypto.ComputeMerkleRoot(badQ4.ChunkHashes)
	badQ4.ChunkMerkleRoot = badQ4.WeightRoot
	if err := badQ4.Validate(badQ4.WeightRoot); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("Q4_B32 tensor with cols=%d (not multiple of %d) MUST fail Validate, got %v", badQ4.TensorMeta[1].Cols, evalvm.Q4BlockWords, err)
	}

	cases := []struct {
		name   string
		mutate func(m *BrainManifest)
	}{
		{
			name: "shrink_unsampled_tensor_meta_byte_len",
			mutate: func(m *BrainManifest) {
				// Attack: shrink unsampled tensor 1 from 4 chunks down to 1 chunk
				// without touching sampled tensor 0 or proof0!
				m.TensorMeta[1].Rows = 1
				m.TensorMeta[1].ByteLen = evalvm.WeightChunkBytes
			},
		},
		{
			name: "tamper_unsampled_tensor_meta_format",
			mutate: func(m *BrainManifest) {
				m.TensorMeta[2].Format = evalvm.TensorFormatQ8B32
			},
		},
		{
			name: "tamper_unsampled_tensor_chunk_root",
			mutate: func(m *BrainManifest) {
				m.TensorChunkRoots[2][0] ^= 0xFF
			},
		},
		{
			name: "missing_tensor_chunk_roots",
			mutate: func(m *BrainManifest) {
				m.TensorChunkRoots = nil
			},
		},
		{
			name: "tampered_chunk_merkle_root",
			mutate: func(m *BrainManifest) {
				m.ChunkMerkleRoot[0] ^= 0xAA
			},
		},
		{
			name: "zero_chunk_merkle_root",
			mutate: func(m *BrainManifest) {
				m.ChunkMerkleRoot = ncrypto.Hash{}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := man.Clone()
			tc.mutate(bad)
			if err := bad.Validate(man.WeightRoot); !errors.Is(err, ErrManifestMismatch) {
				t.Fatalf("%s: expected ErrManifestMismatch from Validate(), got %v", tc.name, err)
			}
			if VerifyChunkProofAgainstRoot(man.WeightRoot, bad, 0, proof0) {
				t.Fatalf("%s: VerifyChunkProofAgainstRoot MUST reject tampered manifest even for untouched chunk 0", tc.name)
			}
			if err := RunDASAuditAgainstRoot(store, man.WeightRoot, bad, seed, 1); !errors.Is(err, ErrDataWithholding) {
				t.Fatalf("%s: RunDASAuditAgainstRoot MUST fail with ErrDataWithholding, got %v", tc.name, err)
			}
		})
	}
}
