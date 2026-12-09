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
	if err := man.Validate(); err != nil {
		t.Fatalf("clean manifest failed Validate: %v", err)
	}
	proof0, err := store.ProveChunk(man, 0)
	if err != nil {
		t.Fatalf("ProveChunk(0): %v", err)
	}
	if !VerifyChunkProof(man, 0, proof0) {
		t.Fatalf("clean VerifyChunkProof(0) failed")
	}
	seed := ncrypto.DomainHash("test/r8-p2-11-das", []byte("seed"))
	if err := RunDASAudit(store, man, seed, 4); err != nil {
		t.Fatalf("clean RunDASAudit failed: %v", err)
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
			if err := bad.Validate(); !errors.Is(err, ErrManifestMismatch) {
				t.Fatalf("%s: expected ErrManifestMismatch from Validate(), got %v", tc.name, err)
			}
			if VerifyChunkProof(bad, 0, proof0) {
				t.Fatalf("%s: VerifyChunkProof MUST reject tampered manifest even for untouched chunk 0", tc.name)
			}
			if err := RunDASAudit(store, bad, seed, 1); !errors.Is(err, ErrDataWithholding) {
				t.Fatalf("%s: RunDASAudit MUST fail with ErrDataWithholding, got %v", tc.name, err)
			}
		})
	}
}
