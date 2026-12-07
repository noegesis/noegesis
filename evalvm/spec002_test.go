package evalvm

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func TestOracleFreeLayer2FormalExamDeterminism(t *testing.T) {
	bh1 := ncrypto.DomainHash("blockhash", []byte("height-1005"))
	bh2 := ncrypto.DomainHash("blockhash", []byte("height-1006"))

	e1a := GenerateOracleFreeFormalExam(1, bh1, 16)
	e1b := GenerateOracleFreeFormalExam(1, bh1, 16)
	e2 := GenerateOracleFreeFormalExam(1, bh2, 16)

	if e1a.Hash() != e1b.Hash() {
		t.Fatalf("oracle-free formal exam is not deterministic for identical blockhash")
	}
	if e1a.Hash() == e2.Hash() {
		t.Fatalf("different future blockhashes must produce distinct formal exams")
	}
	if e1a.Steps() < 200 {
		t.Fatalf("expected substantial formal exam byte stream, got %d steps", e1a.Steps())
	}

	// Lock exact cross-platform ExamHash for bh1
	const wantExamHash = "13a22802fa43fb3ac9f5fe74dda1260a1bcd7258ad7f1238e41b7e8edd97fd0a"
	if e1a.Hash().Hex() != wantExamHash {
		t.Fatalf("Layer 2 formal exam golden hash mismatch: got %s, want %s", e1a.Hash().Hex(), wantExamHash)
	}
	t.Logf("Layer 2 Oracle-Free Exam: steps=%d hash=%s", e1a.Steps(), e1a.Hash().Hex())
}

func TestSPEC002BlockQuantizedDotRMSNormAndSSM(t *testing.T) {
	// 1. Exact ISqrt64 edge cases
	cases := [][2]uint64{
		{0, 0}, {1, 1}, {4, 2}, {15, 3}, {16, 4},
		{65536, 256}, {1 << 32, 1 << 16}, {1_000_000_000_000, 1_000_000},
	}
	for _, tc := range cases {
		if got := ISqrt64(tc[0]); got != tc[1] {
			t.Fatalf("ISqrt64(%d) = %d, want %d", tc[0], got, tc[1])
		}
	}

	// 2. Q4_B32 pack/unpack round-trip across full signed 4-bit range [-8, 7]
	var vals [BlockSize32]int8
	for i := 0; i < BlockSize32; i++ {
		vals[i] = int8((i % 16) - 8)
	}
	packed := PackQ4Block32(Scale, vals)
	unpacked := UnpackQ4Block32(packed)
	if unpacked != vals {
		t.Fatalf("Q4Block32 pack/unpack mismatch: got %v, want %v", unpacked, vals)
	}

	// 3. Q8_B32 & Q4_B32 BDOT32 deterministic outputs
	x := make([]int32, BlockSize32)
	for i := range x {
		x[i] = int32(i-16) * (Scale / 8)
	}
	var w8 Q8Block32
	w8.ScaleQ16 = Scale
	for i := 0; i < BlockSize32; i++ {
		w8.Weights[i] = int8((i*7)%127 - 63)
	}
	d8, err := BDot32Q8([]Q8Block32{w8}, x)
	if err != nil {
		t.Fatal(err)
	}
	d4, err := BDot32Q4([]Q4Block32{packed}, x)
	if err != nil {
		t.Fatal(err)
	}

	// 4. RMSNormQ16 preserves unit RMS on constant vector [2.0, 2.0, 2.0, 2.0] with gain=1.0 -> ~1.0 (65536)
	normOut, err := RMSNormQ16(
		[]int32{2 * Scale, 2 * Scale, 2 * Scale, 2 * Scale},
		[]int32{Scale, Scale, Scale, Scale},
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range normOut {
		if v < Scale-16 || v > Scale+16 {
			t.Fatalf("RMSNormQ16[%d] = %d, expected ~%d (1.0)", i, v, Scale)
		}
	}

	// 5. SSMScanStep exact recurrence: 0.5*2.0 + 0.25*4.0 = 2.0
	ssmOut, err := SSMScanStep(
		[]int32{2 * Scale, -2 * Scale},
		[]int32{Scale / 2, Scale / 2},
		[]int32{Scale / 4, Scale / 4},
		[]int32{4 * Scale, 4 * Scale},
	)
	if err != nil {
		t.Fatal(err)
	}
	if ssmOut[0] != 2*Scale || ssmOut[1] != 0 {
		t.Fatalf("SSMScanStep got %v, want [%d, 0]", ssmOut, 2*Scale)
	}

	if d8 != 1764 || d4 != 5544 {
		t.Fatalf("SPEC-002 BDOT32 golden mismatch: got (%d, %d), want (1764, 5544)", d8, d4)
	}
	t.Logf("SPEC-002 GOLDEN: BDot32Q8=%d BDot32Q4=%d RMSNorm=%v SSM=%v", d8, d4, normOut, ssmOut)
}
