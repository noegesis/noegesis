package miner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

func seedValidBrainBytes(t testing.TB) []byte {
	t.Helper()
	const (
		V = 4
		D = evalvm.BlockSize32
	)
	embedVals := make([]int32, V*D)
	for i := range embedVals {
		embedVals[i] = int32(i*17 - 100)
	}
	q8Blocks := make([]evalvm.Q8Block32, D)
	for i := range q8Blocks {
		q8Blocks[i].ScaleQ16 = evalvm.Scale / 2
		for j := 0; j < evalvm.BlockSize32; j++ {
			q8Blocks[i].Weights[j] = int8((i+j)%31 - 15)
		}
	}
	wQ8, err := evalvm.PackQ8Matrix(D, D, q8Blocks)
	if err != nil {
		t.Fatal(err)
	}
	q4Blocks := make([]evalvm.Q4Block32, V)
	for i := range q4Blocks {
		var w [evalvm.BlockSize32]int8
		for j := 0; j < evalvm.BlockSize32; j++ {
			w[j] = int8((i+j)%15 - 7)
		}
		q4Blocks[i] = evalvm.PackQ4Block32(evalvm.Scale, w)
	}
	wQ4, err := evalvm.PackQ4Matrix(V, D, q4Blocks)
	if err != nil {
		t.Fatal(err)
	}
	b := &evalvm.Brain{
		Name: "fuzz-seed-v2",
		Program: &evalvm.Program{
			VocabSize:    V,
			RegisterDims: []uint32{D, D, V},
			StateRegs:    []uint16{1},
			OutputReg:    2,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: evalvm.OpQMatVecQ8, Dst: 1, SrcA: 0, WeightID: 1},
				{Op: evalvm.OpQMatVecQ4, Dst: 2, SrcA: 1, WeightID: 2},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: V, Cols: D, Format: evalvm.TensorFormatDenseQ16, Values: embedVals},
				wQ8,
				wQ4,
			},
		},
	}
	raw, err := EncodeBrain(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func FuzzDecodeBrain(f *testing.F) {
	valid := seedValidBrainBytes(f)
	f.Add(valid)
	if len(valid) > 16 {
		f.Add(valid[:16])
		f.Add(append(append([]byte(nil), valid...), 0xDE, 0xAD, 0xBE, 0xEF))
	}

	// Legacy v1 header seed
	v1 := append([]byte(nil), brainFileMagic...)
	v1 = binary.BigEndian.AppendUint32(v1, 1)
	f.Add(v1)

	// Huge length / OOM bomb seed
	bomb := append([]byte(nil), brainFileMagic...)
	bomb = binary.BigEndian.AppendUint32(bomb, brainFormatVersion)
	bomb = binary.BigEndian.AppendUint32(bomb, 0xFFFFFFFF)
	f.Add(bomb)

	// Empty and bad-magic seeds
	f.Add([]byte{})
	f.Add([]byte("BADMAGIC\x00\x00\x00\x02"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Bounded decode must never panic on any untrusted byte stream.
		b, err := DecodeBrainWithLimit(data, 1<<20)
		if err != nil {
			return
		}
		if b == nil || b.Program == nil || b.Weights == nil {
			t.Fatalf("DecodeBrainWithLimit returned nil component without error")
		}

		// Strict canonical encoding: every accepted byte stream must round-trip bit-for-bit.
		reEncoded, err := EncodeBrain(b)
		if err != nil {
			t.Fatalf("EncodeBrain failed on decoded brain: %v", err)
		}
		if !bytes.Equal(reEncoded, data) {
			t.Fatalf("non-canonical .noe accepted: input len=%d re-encoded len=%d", len(data), len(reEncoded))
		}
		b2, err := DecodeBrainWithLimit(reEncoded, 1<<20)
		if err != nil {
			t.Fatalf("re-DecodeBrainWithLimit failed: %v", err)
		}
		if b.ArchHash() != b2.ArchHash() {
			t.Fatalf("ArchHash mismatch after round-trip: %s != %s", b.ArchHash().Hex(), b2.ArchHash().Hex())
		}
		if b.WeightRoot() != b2.WeightRoot() {
			t.Fatalf("WeightRoot mismatch after round-trip: %s != %s", b.WeightRoot().Hex(), b2.WeightRoot().Hex())
		}

		// Validation on untrusted decoded brains must never panic.
		_, _ = b.Validate(evalvm.TierFlagship())
	})
}

func TestDecodeBrainRejectsTrailingBytes(t *testing.T) {
	valid := seedValidBrainBytes(t)
	b, err := DecodeBrain(valid)
	if err != nil {
		t.Fatalf("valid brain decode failed: %v", err)
	}
	reEnc, err := EncodeBrain(b)
	if err != nil {
		t.Fatalf("valid brain re-encode failed: %v", err)
	}
	if !bytes.Equal(reEnc, valid) {
		t.Fatalf("canonical round-trip mismatch: got %d B want %d B", len(reEnc), len(valid))
	}

	for _, extra := range [][]byte{{0x00}, {0xDE, 0xAD, 0xBE, 0xEF}, bytes.Repeat([]byte{0x42}, 15)} {
		mut := append(append([]byte(nil), valid...), extra...)
		if _, err := DecodeBrain(mut); !errors.Is(err, ErrBadBrainBin) {
			t.Fatalf("expected ErrBadBrainBin for +%d trailing bytes, got %v", len(extra), err)
		}
	}
}
