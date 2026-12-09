package miner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

// TestNOEV2GoldenBytesCrossLanguage verifies Go miner.EncodeBrain/DecodeBrain
// matches the exact SPEC-006 §6.1.1 .noe v2 byte stream, header hex, ArchHash,
// and WeightRootV2 locked in evalvm/testdata/weight_root_v2_golden_vectors.json
// alongside Python (sdk/python/noegesis_miner.py) and JS (site/vm.js).
func TestNOEV2GoldenBytesCrossLanguage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "evalvm", "testdata", "weight_root_v2_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read golden json: %v", err)
	}
	var gf struct {
		WeightRootV2 string `json:"weight_root_v2"`
		GoldenNOEV2  struct {
			Name      string `json:"name"`
			ArchHash  string `json:"arch_hash"`
			ByteLen   int    `json:"byte_len"`
			SHA256    string `json:"sha256"`
			HeaderHex string `json:"header_hex"`
		} `json:"golden_noe_v2"`
		Tensors []struct {
			Rows   uint32 `json:"rows"`
			Cols   uint32 `json:"cols"`
			Format uint8  `json:"format"`
			Seed   uint32 `json:"seed"`
		} `json:"tensors"`
	}
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("parse golden json: %v", err)
	}

	tensors := make([]evalvm.WeightTensor, len(gf.Tensors))
	for i, sp := range gf.Tensors {
		vals := make([]int32, int(sp.Rows*sp.Cols))
		for k := range vals {
			vals[k] = int32(sp.Seed*2654435761 + uint32(k)*2246822519)
		}
		tensors[i] = evalvm.WeightTensor{
			Rows:   sp.Rows,
			Cols:   sp.Cols,
			Format: evalvm.TensorFormat(sp.Format),
			Values: vals,
		}
	}
	brain := &evalvm.Brain{
		Name: gf.GoldenNOEV2.Name,
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, SrcA: 0, SrcB: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{Tensors: tensors},
	}

	noeBytes, err := EncodeBrain(brain)
	if err != nil {
		t.Fatalf("EncodeBrain: %v", err)
	}
	if len(noeBytes) != gf.GoldenNOEV2.ByteLen {
		t.Fatalf(".noe v2 byte_len = %d, want %d", len(noeBytes), gf.GoldenNOEV2.ByteLen)
	}
	sum := sha256.Sum256(noeBytes)
	if hex.EncodeToString(sum[:]) != gf.GoldenNOEV2.SHA256 {
		t.Fatalf(".noe v2 sha256 = %s, want %s", hex.EncodeToString(sum[:]), gf.GoldenNOEV2.SHA256)
	}
	if hex.EncodeToString(noeBytes[:len(gf.GoldenNOEV2.HeaderHex)/2]) != gf.GoldenNOEV2.HeaderHex {
		t.Fatalf(".noe v2 header prefix mismatch")
	}
	if brain.ArchHash().Hex() != gf.GoldenNOEV2.ArchHash {
		t.Fatalf("ArchHash = %s, want %s", brain.ArchHash().Hex(), gf.GoldenNOEV2.ArchHash)
	}
	if brain.WeightRoot().Hex() != gf.WeightRootV2 {
		t.Fatalf("WeightRootV2 = %s, want %s", brain.WeightRoot().Hex(), gf.WeightRootV2)
	}

	dec, err := DecodeBrain(noeBytes)
	if err != nil {
		t.Fatalf("DecodeBrain: %v", err)
	}
	if dec.WeightRoot().Hex() != gf.WeightRootV2 {
		t.Fatalf("decoded WeightRootV2 mismatch")
	}
}
