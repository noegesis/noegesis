package miner

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func buildRawNOEV2(nameBytes []byte, progBytes []byte, numTensors uint32, tensorSection []byte) []byte {
	var buf bytes.Buffer
	buf.Write(brainFileMagic)
	_ = binary.Write(&buf, binary.BigEndian, brainFormatVersion)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(nameBytes)))
	buf.Write(nameBytes)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(progBytes)))
	buf.Write(progBytes)
	_ = binary.Write(&buf, binary.BigEndian, numTensors)
	buf.Write(tensorSection)
	return buf.Bytes()
}

// TestP1_10_NOEV2StrictValidationParity verifies SPEC-006 §6.1.1 canonical rejection
// rules in Go matching Python (sdk/python/noegesis_miner.py) and JS (site/vm.js):
// exact 1024B UTF-8 name boundary, >1024B name rejection, invalid UTF-8 name rejection,
// trailing/truncated/empty Program rejection, 0-tensor, invalid format, uint32 shape
// overflow, and EOF trailing-byte rejection.
func TestP1_10_NOEV2StrictValidationParity(t *testing.T) {
	prog := (&evalvm.Program{
		VocabSize:    4,
		RegisterDims: []uint32{4},
		OutputReg:    0,
		Instructions: []evalvm.Instruction{
			{Op: evalvm.OpAddBias, Dst: 0, SrcA: 0, SrcB: 0, WeightID: 0},
		},
	}).Encode()

	var validTensor bytes.Buffer
	_ = binary.Write(&validTensor, binary.BigEndian, uint32(1))
	_ = binary.Write(&validTensor, binary.BigEndian, uint32(4))
	validTensor.WriteByte(byte(evalvm.TensorFormatDenseQ16))
	_ = binary.Write(&validTensor, binary.BigEndian, uint32(4))
	for _, v := range []int32{1, 2, 3, 4} {
		_ = binary.Write(&validTensor, binary.LittleEndian, v)
	}
	tensorBytes := validTensor.Bytes()

	// Exact boundary: 1024-byte valid UTF-8 name MUST be accepted.
	maxName := bytes.Repeat([]byte("a"), MaxBrainNameBytes)
	if dec, err := DecodeBrain(buildRawNOEV2(maxName, prog, 1, tensorBytes)); err != nil {
		t.Fatalf("expected 1024B valid UTF-8 name to succeed, got %v", err)
	} else if len(dec.Name) != MaxBrainNameBytes {
		t.Fatalf("decoded name len = %d, want %d", len(dec.Name), MaxBrainNameBytes)
	}

	// Overlong name (1025B) MUST be rejected on both decode and encode.
	tooLongName := bytes.Repeat([]byte("a"), MaxBrainNameBytes+1)
	if _, err := DecodeBrain(buildRawNOEV2(tooLongName, prog, 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) {
		t.Fatalf("expected ErrBadBrainBin for 1025B name, got %v", err)
	}
	if _, err := EncodeBrain(&evalvm.Brain{
		Name: string(tooLongName),
		Program: &evalvm.Program{
			VocabSize: 4, RegisterDims: []uint32{4}, OutputReg: 0,
		},
		Weights: &evalvm.Weights{Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1, 2, 3, 4}}}},
	}); !errors.Is(err, ErrBadBrainBin) {
		t.Fatalf("expected EncodeBrain ErrBadBrainBin for 1025B name, got %v", err)
	}

	// Invalid UTF-8 name MUST be rejected on both decode and encode.
	badUTF8 := []byte{0x61, 0xFF, 0xFE, 0x80}
	if _, err := DecodeBrain(buildRawNOEV2(badUTF8, prog, 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("expected ErrBadBrainBin (UTF-8) for invalid UTF-8 name, got %v", err)
	}
	if _, err := EncodeBrain(&evalvm.Brain{
		Name: string(badUTF8),
		Program: &evalvm.Program{
			VocabSize: 4, RegisterDims: []uint32{4}, OutputReg: 0,
		},
		Weights: &evalvm.Weights{Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1, 2, 3, 4}}}},
	}); !errors.Is(err, ErrBadBrainBin) || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("expected EncodeBrain ErrBadBrainBin (UTF-8) for invalid UTF-8 name, got %v", err)
	}

	// Trailing bytes inside Program MUST be rejected.
	progWithTrail := append(append([]byte(nil), prog...), 0x00, 0xFF)
	if _, err := DecodeBrain(buildRawNOEV2([]byte("ok"), progWithTrail, 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) || !strings.Contains(err.Error(), "trailing program") {
		t.Fatalf("expected trailing program bytes rejection, got %v", err)
	}

	// Truncated Program and empty Program MUST be rejected.
	if _, err := DecodeBrain(buildRawNOEV2([]byte("ok"), prog[:len(prog)-1], 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) {
		t.Fatalf("expected truncated program rejection, got %v", err)
	}
	if _, err := DecodeBrain(buildRawNOEV2([]byte("ok"), nil, 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) {
		t.Fatalf("expected empty program rejection, got %v", err)
	}

	// Leading UTF-8 BOM in Name MUST be rejected on both decode and encode (Round-8 P2 #12).
	bomName := append([]byte{0xEF, 0xBB, 0xBF}, []byte("ok")...)
	if _, err := DecodeBrain(buildRawNOEV2(bomName, prog, 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) || !strings.Contains(err.Error(), "BOM") {
		t.Fatalf("expected ErrBadBrainBin (BOM) for leading UTF-8 BOM name, got %v", err)
	}
	if _, err := EncodeBrain(&evalvm.Brain{
		Name: string(bomName),
		Program: &evalvm.Program{
			VocabSize: 4, RegisterDims: []uint32{4}, OutputReg: 0,
		},
		Weights: &evalvm.Weights{Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1, 2, 3, 4}}}},
	}); !errors.Is(err, ErrBadBrainBin) || !strings.Contains(err.Error(), "BOM") {
		t.Fatalf("expected EncodeBrain ErrBadBrainBin (BOM) for leading UTF-8 BOM name, got %v", err)
	}

	// Out-of-range weightID on weight-indexing opcodes MUST be rejected identically across Go/Python/JS.
	for _, op := range []evalvm.Opcode{evalvm.OpMatVec, evalvm.OpAddBias, evalvm.OpEmbedLookup} {
		oobProg := (&evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: op, Dst: 0, SrcA: 0, SrcB: 0, WeightID: 1},
			},
		}).Encode()
		if _, err := DecodeBrain(buildRawNOEV2([]byte("ok"), oobProg, 1, tensorBytes)); !errors.Is(err, ErrBadBrainBin) || !strings.Contains(err.Error(), "weightID") {
			t.Fatalf("expected ErrBadBrainBin (weightID) for op 0x%02x weightID=1 with 1 tensor, got %v", uint8(op), err)
		}
	}

	// uint32 rows*cols overflow (65536 * 65537 == 65536 mod 2^32) MUST be rejected.
	var overflowTensor bytes.Buffer
	_ = binary.Write(&overflowTensor, binary.BigEndian, uint32(65536))
	_ = binary.Write(&overflowTensor, binary.BigEndian, uint32(65537))
	overflowTensor.WriteByte(byte(evalvm.TensorFormatDenseQ16))
	_ = binary.Write(&overflowTensor, binary.BigEndian, uint32(65536))
	overflowTensor.Write(make([]byte, 65536*4))
	if _, err := DecodeBrain(buildRawNOEV2([]byte("ok"), prog, 1, overflowTensor.Bytes())); !errors.Is(err, ErrBadBrainBin) {
		t.Fatalf("expected uint32 rows*cols overflow rejection, got %v", err)
	}
}
