package evalvm

import (
	"bytes"
	"errors"
	"testing"
	"unicode/utf8"
)

func makeMinimalValidBrainV11(name string) *Brain {
	return &Brain{
		Name: name,
		Program: &Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			StateRegs:    nil,
			OutputReg:    0,
			Instructions: []Instruction{
				{Op: OpAddBias, Dst: 0, SrcA: 0, SrcB: 0, WeightID: 0, MinQ16: 0, MaxQ16: 0, Shift: 0},
			},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				{Rows: 1, Cols: 1, Format: TensorFormatDenseQ16, Values: []int32{1}},
			},
		},
	}
}

func TestV11_02_IsValidUTF8MatchesStdlib(t *testing.T) {
	samples := [][]byte{
		{},
		[]byte("foo"),
		[]byte("hello 世界 🚀"),
		[]byte("\xEF\xBB\xBFfoo"), // valid UTF-8 (leading BOM rejected separately by ValidateBrainNameV11)
		[]byte{0x00, 0x7F},
		[]byte{0xC2, 0x80},             // min 2-byte U+0080
		[]byte{0xDF, 0xBF},             // max 2-byte U+07FF
		[]byte{0xE0, 0xA0, 0x80},       // min 3-byte U+0800
		[]byte{0xED, 0x9F, 0xBF},       // U+D7FF (just before surrogate)
		[]byte{0xEE, 0x80, 0x80},       // U+E000 (just after surrogate)
		[]byte{0xEF, 0xBF, 0xBF},       // U+FFFF
		[]byte{0xF0, 0x90, 0x80, 0x80}, // min 4-byte U+10000
		[]byte{0xF4, 0x8F, 0xBF, 0xBF}, // max Unicode U+10FFFF
		// Invalid sequences:
		[]byte{0x80},                   // stray continuation
		[]byte{0xC0, 0xAF},             // overlong 2-byte '/'
		[]byte{0xC1, 0xBF},             // overlong 2-byte
		[]byte{0xE0, 0x80, 0xAF},       // overlong 3-byte
		[]byte{0xE0, 0x9F, 0xBF},       // overlong 3-byte
		[]byte{0xED, 0xA0, 0x80},       // UTF-16 surrogate U+D800
		[]byte{0xED, 0xBF, 0xBF},       // UTF-16 surrogate U+DFFF
		[]byte{0xF0, 0x80, 0x80, 0x80}, // overlong 4-byte
		[]byte{0xF0, 0x8F, 0xBF, 0xBF}, // overlong 4-byte
		[]byte{0xF4, 0x90, 0x80, 0x80}, // > U+10FFFF (U+110000)
		[]byte{0xF5, 0x80, 0x80, 0x80}, // > U+10FFFF
		[]byte{0xC2},                   // truncated 2-byte
		[]byte{0xE1, 0x80},             // truncated 3-byte
		[]byte{0xF1, 0x80, 0x80},       // truncated 4-byte
		[]byte{0xFF},                   // invalid lead byte
	}

	for i, s := range samples {
		got := IsValidUTF8(s)
		want := utf8.Valid(s)
		if got != want {
			t.Fatalf("sample %d (%x): IsValidUTF8=%v != utf8.Valid=%v", i, s, got, want)
		}
	}
}

// TestV11_02_CanonicalNOEv2WeightFormatAffectsEncoding verifies that TensorFormat
// enters CanonicalNOEv2Bytes: identical 1x45 tensor values encoded under
// DENSE_Q16, Q8_B32 (45%9==0), and Q4_B32 (45%5==0) must produce pairwise
// distinct canonical byte sequences.
func TestV11_02_CanonicalNOEv2WeightFormatAffectsEncoding(t *testing.T) {
	vals := make([]int32, 45)
	for i := range vals {
		vals[i] = int32(i + 1)
	}
	formats := []struct {
		name   string
		format TensorFormat
	}{
		{"DENSE_Q16", TensorFormatDenseQ16},
		{"Q8_B32", TensorFormatQ8B32},
		{"Q4_B32", TensorFormatQ4B32},
	}

	encoded := make([][]byte, len(formats))
	for i, tc := range formats {
		b := makeMinimalValidBrainV11("fmt-test")
		b.Weights.Tensors = []WeightTensor{
			{Rows: 1, Cols: 45, Format: tc.format, Values: vals},
		}
		raw, err := CanonicalNOEv2Bytes(b)
		if err != nil {
			t.Fatalf("CanonicalNOEv2Bytes(%s): %v", tc.name, err)
		}
		encoded[i] = raw
	}

	for i := 0; i < len(formats); i++ {
		for j := i + 1; j < len(formats); j++ {
			if bytes.Equal(encoded[i], encoded[j]) {
				t.Fatalf("CanonicalNOEv2Bytes collided between %s and %s on identical 1x45 tensor",
					formats[i].name, formats[j].name)
			}
		}
	}
}

// TestV11_02_CanonicalNOEv2ShapeMultiplicationOverflowRejected verifies that
// Rows*Cols uses 64-bit arithmetic: Rows=65536, Cols=65537 wraps in uint32 to
// 65536 (matching len(Values)==65536), so 32-bit multiplication would accept it
// while exact 64-bit multiplication must reject it.
func TestV11_02_CanonicalNOEv2ShapeMultiplicationOverflowRejected(t *testing.T) {
	b := makeMinimalValidBrainV11("overflow-shape")
	b.Weights.Tensors = []WeightTensor{
		{
			Rows:   65536,
			Cols:   65537,
			Format: TensorFormatDenseQ16,
			Values: make([]int32, 65536),
		},
	}
	if _, err := CanonicalNOEv2Bytes(b); !errors.Is(err, ErrInvalidWeights) {
		t.Fatalf("CanonicalNOEv2Bytes(65536x65537 with 65536 values) err=%v, want ErrInvalidWeights", err)
	}
}

// TestV11_02_CanonicalNOEv2EmptyTensorWithZeroShapeRejected verifies that a
// tensor with Rows=0, Cols=4, and empty Values (where Rows*Cols == 0 == len(Values),
// so the shape-match check alone would pass) is rejected by the empty-tensor guard.
func TestV11_02_CanonicalNOEv2EmptyTensorWithZeroShapeRejected(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []int32
	}{
		{"NilValues", nil},
		{"EmptySlice", []int32{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := makeMinimalValidBrainV11("empty-tensor")
			b.Weights.Tensors = []WeightTensor{
				{Rows: 0, Cols: 4, Format: TensorFormatDenseQ16, Values: tc.values},
			}
			if _, err := CanonicalNOEv2Bytes(b); !errors.Is(err, ErrEmptyTensor) {
				t.Fatalf("CanonicalNOEv2Bytes(0x4 %s) err=%v, want ErrEmptyTensor", tc.name, err)
			}
		})
	}
}

// TestV11_02_CanonicalNOEv2BoundsExactAndOverflow exercises the three Wire v11
// container upper bounds (MaxBrainTensorsV11, MaxProgramBytesV11,
// MaxBrainFileBytesV11) at exact limit (must pass) and immediately above limit
// (must reject).
func TestV11_02_CanonicalNOEv2BoundsExactAndOverflow(t *testing.T) {
	t.Run("TensorCount_65536Pass_65537Reject", func(t *testing.T) {
		unit := WeightTensor{Rows: 1, Cols: 1, Format: TensorFormatDenseQ16, Values: []int32{1}}

		atLimit := makeMinimalValidBrainV11("b")
		atLimit.Weights.Tensors = make([]WeightTensor, MaxBrainTensorsV11)
		for i := range atLimit.Weights.Tensors {
			atLimit.Weights.Tensors[i] = unit
		}
		raw, err := CanonicalNOEv2Bytes(atLimit)
		if err != nil {
			t.Fatalf("CanonicalNOEv2Bytes(%d tensors) unexpectedly failed: %v", MaxBrainTensorsV11, err)
		}
		// 8(magic)+4(ver)+4+1(name)+4+40(prog)+4(numTensors)+65536*(13+4) = 1,114,177
		wantLen := 65 + MaxBrainTensorsV11*17
		if len(raw) != wantLen {
			t.Fatalf("len(CanonicalNOEv2Bytes(%d tensors)) = %d, want %d", MaxBrainTensorsV11, len(raw), wantLen)
		}

		overLimit := makeMinimalValidBrainV11("b")
		overLimit.Weights.Tensors = append(atLimit.Weights.Tensors, unit)
		if _, err := CanonicalNOEv2Bytes(overLimit); !errors.Is(err, ErrInvalidWeights) {
			t.Fatalf("CanonicalNOEv2Bytes(%d tensors) err=%v, want ErrInvalidWeights", MaxBrainTensorsV11+1, err)
		}
	})

	t.Run("ProgramBytes_4MiBExactPass_PlusOneInstReject", func(t *testing.T) {
		// Program byte length = 18 + 4*len(RegisterDims) + 2*len(StateRegs) + 18*len(Instructions).
		// With 4 RegisterDims (16 B) and 0 StateRegs: fixed header = 34 B.
		// (4*1024*1024 - 34) = 4,194,270 = 233,015 * 18 -> exact 4 MiB (4,194,304 B).
		const exactInsts = (MaxProgramBytesV11 - (18 + 4*4)) / 18
		if 18+4*4+exactInsts*18 != MaxProgramBytesV11 {
			t.Fatalf("test arithmetic error: progLen=%d != MaxProgramBytesV11=%d", 18+4*4+exactInsts*18, MaxProgramBytesV11)
		}

		insts := make([]Instruction, exactInsts)
		atLimit := makeMinimalValidBrainV11("prog-limit")
		atLimit.Program.RegisterDims = []uint32{4, 4, 4, 4}
		atLimit.Program.Instructions = insts
		raw, err := CanonicalNOEv2Bytes(atLimit)
		if err != nil {
			t.Fatalf("CanonicalNOEv2Bytes(program=%d B) unexpectedly failed: %v", MaxProgramBytesV11, err)
		}
		if len(raw) == 0 {
			t.Fatal("expected non-empty canonical bytes at exact 4 MiB program limit")
		}

		overLimit := makeMinimalValidBrainV11("prog-limit")
		overLimit.Program.RegisterDims = []uint32{4, 4, 4, 4}
		overLimit.Program.Instructions = make([]Instruction, exactInsts+1)
		if _, err := CanonicalNOEv2Bytes(overLimit); !errors.Is(err, ErrInvalidProgram) {
			t.Fatalf("CanonicalNOEv2Bytes(program=%d B) err=%v, want ErrInvalidProgram", MaxProgramBytesV11+18, err)
		}
	})

	t.Run("ContainerBytes_64MiBExactPass_PlusOneValueReject", func(t *testing.T) {
		// Fixed overhead for Name="foo" (3 B), 1-dim 1-inst program (40 B), 1 tensor:
		// 8(magic)+4(ver)+4+3(name)+4+40(prog)+4(numTensors)+13(tensor hdr) = 80 B.
		// Remaining for int32 values: 67,108,864 - 80 = 67,108,784 = 16,777,196 * 4 B.
		const overhead = 8 + 4 + 4 + 3 + 4 + 40 + 4 + 13
		const exactVals = (MaxBrainFileBytesV11 - overhead) / 4
		if overhead+exactVals*4 != MaxBrainFileBytesV11 {
			t.Fatalf("test arithmetic error: total=%d != MaxBrainFileBytesV11=%d", overhead+exactVals*4, MaxBrainFileBytesV11)
		}

		atLimit := makeMinimalValidBrainV11("foo")
		atLimit.Weights.Tensors = []WeightTensor{
			{Rows: 1, Cols: exactVals, Format: TensorFormatDenseQ16, Values: make([]int32, exactVals)},
		}
		raw, err := CanonicalNOEv2Bytes(atLimit)
		if err != nil {
			t.Fatalf("CanonicalNOEv2Bytes(container=%d B) unexpectedly failed: %v", MaxBrainFileBytesV11, err)
		}
		if len(raw) != MaxBrainFileBytesV11 {
			t.Fatalf("len(CanonicalNOEv2Bytes(64 MiB)) = %d, want %d", len(raw), MaxBrainFileBytesV11)
		}
		raw = nil // release 64 MiB before allocating +1 value case

		overLimit := makeMinimalValidBrainV11("foo")
		overLimit.Weights.Tensors = []WeightTensor{
			{Rows: 1, Cols: exactVals + 1, Format: TensorFormatDenseQ16, Values: make([]int32, exactVals+1)},
		}
		if _, err := CanonicalNOEv2Bytes(overLimit); !errors.Is(err, ErrInvalidWeights) {
			t.Fatalf("CanonicalNOEv2Bytes(container=%d B) err=%v, want ErrInvalidWeights", MaxBrainFileBytesV11+4, err)
		}
	})
}
