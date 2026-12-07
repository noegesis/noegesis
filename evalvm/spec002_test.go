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

func TestSPEC002BytecodeBrainExecutionAndBisection(t *testing.T) {
	// End-to-end SPEC-002 Brain: Vocab=4, Hidden=32 (exact 1 block of 32 lanes)
	// Registers:
	//   r0: embed (32)
	//   r1: normed (32)
	//   r2: gate (32)
	//   r3: persistent SSM state h (32)
	//   r4: output logits (4)
	const V = 4
	const D = 32

	embedVals := make([]int32, V*D)
	for tok := 0; tok < V; tok++ {
		for j := 0; j < D; j++ {
			embedVals[tok*D+j] = int32(((tok+1)*(j+3))%17-8) * (Scale / 4)
		}
	}
	rmsGain := make([]int32, D)
	decay := make([]int32, D)
	for j := 0; j < D; j++ {
		rmsGain[j] = Scale
		decay[j] = Scale / 2
	}

	// W2: 32x32 Q8_B32 gate projection
	q8Blocks := make([]Q8Block32, D)
	for i := 0; i < D; i++ {
		q8Blocks[i].ScaleQ16 = Scale
		for j := 0; j < D; j++ {
			q8Blocks[i].Weights[j] = int8(((i+j)*5)%63 - 31)
		}
	}
	wGateQ8, err := PackQ8Matrix(D, D, q8Blocks)
	if err != nil {
		t.Fatal(err)
	}

	// W4: 4x32 Q4_B32 output head
	q4Blocks := make([]Q4Block32, V)
	for i := 0; i < V; i++ {
		var vals [BlockSize32]int8
		for j := 0; j < D; j++ {
			vals[j] = int8(((i+1)*(j+1))%15 - 7)
		}
		q4Blocks[i] = PackQ4Block32(Scale, vals)
	}
	wOutQ4, err := PackQ4Matrix(V, D, q4Blocks)
	if err != nil {
		t.Fatal(err)
	}

	brain := &Brain{
		Name: "SPEC002-Q8Q4-SSM-Golden",
		Program: &Program{
			VocabSize:    V,
			RegisterDims: []uint32{D, D, D, D, V},
			StateRegs:    []uint16{3},
			OutputReg:    4,
			Instructions: []Instruction{
				{Op: OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: OpRMSNormQ16, Dst: 1, SrcA: 0, WeightID: 1, MinQ16: 1},
				{Op: OpQMatVecQ8, Dst: 2, SrcA: 1, WeightID: 2},
				{Op: OpClamp, Dst: 2, MinQ16: 0, MaxQ16: Scale},
				{Op: OpSSMScanStep, Dst: 3, SrcA: 1, SrcB: 2, WeightID: 3},
				{Op: OpQMatVecQ4, Dst: 4, SrcA: 3, WeightID: 4},
			},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				{Rows: V, Cols: D, Values: embedVals},
				{Rows: 1, Cols: D, Values: rmsGain},
				wGateQ8,
				{Rows: 1, Cols: D, Values: decay},
				wOutQ4,
			},
		},
	}

	exam := &Exam{Name: "spec002-exam", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}
	res, err := Evaluate(brain, exam, TierEdge)
	if err != nil {
		t.Fatalf("SPEC-002 Evaluate failed: %v", err)
	}

	// Verify single-step bisection proof works identically on SPEC-002 opcodes!
	snap, err := CaptureStepSnapshot(brain, exam, TierEdge, 5)
	if err != nil {
		t.Fatal(err)
	}
	sLoss, nextH, _, err := VerifySingleStep(brain, TierEdge, snap)
	if err != nil {
		t.Fatal(err)
	}
	if sLoss != res.StepLosses[5] || nextH != res.StepCheckpoints[5] {
		t.Fatalf("SPEC-002 single-step bisection mismatch at step 5")
	}

	const (
		wantLoss      int64  = 1386235
		wantGas       uint64 = 597
		wantArchHash         = "1a3fbea7b46a3b3cb6844ebb7939dd72dd411b312fbcdead16cc7d56c6f0de4e"
		wantTraceRoot        = "7a1d4823a0d82875537d1926e01b15d264a3efac317e643ca4e8fcdd86825059"
	)
	if res.LossInt64 != wantLoss || res.GasPerToken != wantGas {
		t.Fatalf("SPEC-002 full brain golden mismatch: got (loss=%d, gas=%d), want (%d, %d)",
			res.LossInt64, res.GasPerToken, wantLoss, wantGas)
	}
	if brain.ArchHash().Hex() != wantArchHash || res.TraceRoot.Hex() != wantTraceRoot {
		t.Fatalf("SPEC-002 full brain hash mismatch: arch=%s trace=%s", brain.ArchHash().Hex(), res.TraceRoot.Hex())
	}

	t.Logf("SPEC-002 FULL BRAIN GOLDEN: Loss_int64=%d Gas/tok=%d ArchHash=%s TraceRoot=%s",
		res.LossInt64, res.GasPerToken, brain.ArchHash().Hex(), res.TraceRoot.Hex())
}
