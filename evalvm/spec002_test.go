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
				{Rows: V, Cols: D, Format: TensorFormatDenseQ16, Values: embedVals},
				{Rows: 1, Cols: D, Format: TensorFormatDenseQ16, Values: rmsGain},
				wGateQ8,
				{Rows: 1, Cols: D, Format: TensorFormatDenseQ16, Values: decay},
				wOutQ4,
			},
		},
	}

	exam := &Exam{Name: "spec002-exam", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}
	res, err := Evaluate(brain, exam, TierEdge())
	if err != nil {
		t.Fatalf("SPEC-002 Evaluate failed: %v", err)
	}

	// Verify single-step bisection proof works identically on SPEC-002 opcodes!
	snap, err := CaptureStepSnapshot(brain, exam, TierEdge(), 5)
	if err != nil {
		t.Fatal(err)
	}
	sLoss, nextH, _, err := VerifySingleStep(brain, TierEdge(), snap)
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
		wantTraceRoot        = "7a4701f3b3b9efce57659c0ebaf6e5a9e5b6d2c4d2f1247d37f2f2a996790f57"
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

func TestSPEC002TransformerRoPECausalAttnAndMoE(t *testing.T) {
	// 1. SiLUQ16 sanity: SiLU(0)=0, SiLU(2.0) ~= 1.7616, SiLU(-2.0) ~= -0.2384
	if got := SiLUQ16(0); got != 0 {
		t.Fatalf("SiLUQ16(0) = %d, want 0", got)
	}
	sPos := SiLUQ16(2 * Scale)
	if sPos < 114000 || sPos > 116500 { // 1.7616 * 65536 ~= 115447
		t.Fatalf("SiLUQ16(+2.0) = %d, expected ~115447", sPos)
	}
	sNeg := SiLUQ16(-2 * Scale)
	if sNeg < -16500 || sNeg > -14800 { // -0.2384 * 65536 ~= -15624
		t.Fatalf("SiLUQ16(-2.0) = %d, expected ~-15624", sNeg)
	}

	// 2. TopKRouteQ16 deterministic tie-breaking & sparsity
	// Ties at index 1 and 3 (both = Scale); K=2 must pick indices 1 and 3 (lowest indices), zeroing 0 & 2!
	routeOut := make([]int32, 4)
	TopKRouteQ16(routeOut, []int32{0, Scale, -Scale, Scale}, 2)
	if routeOut[0] != 0 || routeOut[2] != 0 {
		t.Fatalf("TopKRouteQ16 did not zero unselected experts: %v", routeOut)
	}
	if routeOut[1] != Scale/2 || routeOut[3] != Scale/2 {
		t.Fatalf("TopKRouteQ16 equal top-2 should split 50/50 (32768 each), got %v", routeOut)
	}

	// 3. Full pure-integer Causal Transformer + KV Ring + RoPE + SiLU + MoE TopKRoute Brain
	const V = 4
	const D = 32
	const Cap = 8 // 8-token KV cache ring

	embedVals := make([]int32, V*D)
	for tok := 0; tok < V; tok++ {
		for j := 0; j < D; j++ {
			embedVals[tok*D+j] = int32(((tok+2)*(j+5))%19-9) * (Scale / 4)
		}
	}
	rmsGain := make([]int32, D)
	for j := range rmsGain {
		rmsGain[j] = Scale
	}
	// RoPE table (16 positions x D): identity/90-deg deterministic integer rotation pairs
	ropeTable := make([]int32, 16*D)
	for pos := 0; pos < 16; pos++ {
		for k := 0; k < D; k += 2 {
			if (pos+k/2)%2 == 0 {
				ropeTable[pos*D+k] = Scale   // cos = 1
				ropeTable[pos*D+k+1] = 0     // sin = 0
			} else {
				ropeTable[pos*D+k] = 46341   // cos(45 deg) ~= 0.7071
				ropeTable[pos*D+k+1] = 46341 // sin(45 deg) ~= 0.7071
			}
		}
	}

	makeQ8 := func(rows, cols int, salt int) WeightTensor {
		blocks := make([]Q8Block32, rows*(cols/BlockSize32))
		for i := range blocks {
			blocks[i].ScaleQ16 = Scale / 2
			for j := 0; j < BlockSize32; j++ {
				blocks[i].Weights[j] = int8(((i+salt)*(j+3))%61 - 30)
			}
		}
		wt, err := PackQ8Matrix(rows, cols, blocks)
		if err != nil {
			t.Fatal(err)
		}
		return wt
	}
	q4Blocks := make([]Q4Block32, V)
	for i := 0; i < V; i++ {
		var vals [BlockSize32]int8
		for j := 0; j < D; j++ {
			vals[j] = int8(((i+1)*(j+2))%15 - 7)
		}
		q4Blocks[i] = PackQ4Block32(Scale, vals)
	}
	wHeadQ4, err := PackQ4Matrix(V, D, q4Blocks)
	if err != nil {
		t.Fatal(err)
	}

	// Registers:
	//  r0: x (32)
	//  r1: norm (32)
	//  r2: Q (32)
	//  r3: K (32)
	//  r4: V (32)
	//  r5: persistent K ring (Cap*D = 256)
	//  r6: persistent V ring (Cap*D = 256)
	//  r7: attn out (32)
	//  r8: router logits / weights (4)
	//  r9: output logits (4)
	invSqrt32 := int32(11585) // floor(65536 / sqrt(32))
	brain := &Brain{
		Name: "SPEC002-LlamaCausalAttn-MoE-Golden",
		Program: &Program{
			VocabSize:    V,
			RegisterDims: []uint32{D, D, D, D, D, Cap * D, Cap * D, D, 4, V},
			StateRegs:    []uint16{5, 6}, // Persistent KV cache rings!
			OutputReg:    9,
			Instructions: []Instruction{
				{Op: OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: OpRMSNormQ16, Dst: 1, SrcA: 0, WeightID: 1, MinQ16: 1},
				{Op: OpQMatVecQ8, Dst: 2, SrcA: 1, WeightID: 2},          // Q
				{Op: OpRoPEQ16, Dst: 2, SrcA: 2, WeightID: 3},            // RoPE(Q)
				{Op: OpQMatVecQ8, Dst: 3, SrcA: 1, WeightID: 4},          // K
				{Op: OpRoPEQ16, Dst: 3, SrcA: 3, WeightID: 3},            // RoPE(K)
				{Op: OpRingWrite, Dst: 5, SrcA: 3},                       // KV cache write K
				{Op: OpQMatVecQ8, Dst: 4, SrcA: 1, WeightID: 5},          // V
				{Op: OpRingWrite, Dst: 6, SrcA: 4},                       // KV cache write V
				{Op: OpCausalAttnQ16, Dst: 7, SrcA: 2, SrcB: 5, MinQ16: 6, MaxQ16: invSqrt32},
				{Op: OpSiLULUT, Dst: 7},
				{Op: OpVecAdd, Dst: 0, SrcA: 0, SrcB: 7},                 // Residual
				{Op: OpQMatVecQ8, Dst: 8, SrcA: 0, WeightID: 6},          // MoE router logits (4)
				{Op: OpTopKRoute, Dst: 8, SrcA: 8, Shift: 2},             // Top-2 sparse MoE weights
				{Op: OpQMatVecQ4, Dst: 9, SrcA: 0, WeightID: 7},          // Q4 LM Head
				{Op: OpVecAdd, Dst: 9, SrcA: 9, SrcB: 8},                 // Combine router bias
			},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				{Rows: V, Cols: D, Format: TensorFormatDenseQ16, Values: embedVals}, // W0
				{Rows: 1, Cols: D, Format: TensorFormatDenseQ16, Values: rmsGain},   // W1
				makeQ8(D, D, 1),                       // W2: Wq
				{Rows: 16, Cols: D, Format: TensorFormatDenseQ16, Values: ropeTable}, // W3: RoPE
				makeQ8(D, D, 2),                       // W4: Wk
				makeQ8(D, D, 3),                       // W5: Wv
				makeQ8(4, D, 4),                       // W6: MoE router
				wHeadQ4,                               // W7: Q4 lm_head
			},
		},
	}

	// Run 12 steps (> Cap=8 so KV ring wrap-around is also exercised!)
	exam := &Exam{Name: "llama-kv-ring-exam", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0}}
	res, err := Evaluate(brain, exam, TierEdge())
	if err != nil {
		t.Fatalf("SPEC-002 Transformer Evaluate failed: %v", err)
	}

	// Single-step bisection verification at step 10 (after KV ring wrap-around!)
	snap, err := CaptureStepSnapshot(brain, exam, TierEdge(), 10)
	if err != nil {
		t.Fatal(err)
	}
	sLoss, nextH, _, err := VerifySingleStep(brain, TierEdge(), snap)
	if err != nil {
		t.Fatal(err)
	}
	if sLoss != res.StepLosses[10] || nextH != res.StepCheckpoints[10] {
		t.Fatalf("KV-ring Transformer single-step bisection mismatch at step 10")
	}

	const (
		wantLoss      int64  = 1288196
		wantGas       uint64 = 1937
		wantTraceRoot        = "18eae1b75e6d4f8211100887af7abf373857350321f1c81b04b675614f2d631c"
	)
	if res.LossInt64 != wantLoss || res.GasPerToken != wantGas || res.TraceRoot.Hex() != wantTraceRoot {
		t.Fatalf("SPEC-002 Llama+KV+RoPE+MoE golden mismatch: got (loss=%d gas=%d trace=%s)",
			res.LossInt64, res.GasPerToken, res.TraceRoot.Hex())
	}
	t.Logf("SPEC-002 LLAMA+KV+ROPE+MOE GOLDEN: Loss_int64=%d Gas/tok=%d TraceRoot=%s",
		res.LossInt64, res.GasPerToken, res.TraceRoot.Hex())
}

func TestQMatVecParallelBitExactIdentity(t *testing.T) {
	const rows = 512
	const cols = 128 // 4 blocks/row -> 512*4 = 2048+ triggers parallel worker path
	const blocksPerRow = cols / BlockSize32

	x := make([]int32, cols)
	for j := 0; j < cols; j++ {
		x[j] = int32(((j*29)%97)-48) * (Scale / 16)
	}

	// Q8 matrix
	q8Blocks := make([]Q8Block32, rows*blocksPerRow)
	for i := range q8Blocks {
		q8Blocks[i].ScaleQ16 = Scale*64 + int32((i%19)*1024)
		for j := 0; j < BlockSize32; j++ {
			q8Blocks[i].Weights[j] = int8(((i*13 + j*7) % 251) - 125)
		}
	}
	wQ8, err := PackQ8Matrix(rows, cols, q8Blocks)
	if err != nil {
		t.Fatal(err)
	}

	gotQ8 := make([]int32, rows)
	QMatVecQ8Packed(gotQ8, wQ8.Values, rows, int(wQ8.Cols), x)
	for r := 0; r < rows; r++ {
		want := bdot32Q8PackedRow(wQ8.Values[r*int(wQ8.Cols):(r+1)*int(wQ8.Cols)], x)
		if gotQ8[r] != want {
			t.Fatalf("QMatVecQ8Packed row %d mismatch: parallel=%d serial=%d", r, gotQ8[r], want)
		}
	}

	// Q4 matrix
	q4Blocks := make([]Q4Block32, rows*blocksPerRow)
	for i := range q4Blocks {
		var vals [BlockSize32]int8
		for j := 0; j < BlockSize32; j++ {
			vals[j] = int8(((i*11 + j*5) % 16) - 8)
		}
		q4Blocks[i] = PackQ4Block32(Scale*64+int32((i%17)*1024), vals)
	}
	wQ4, err := PackQ4Matrix(rows, cols, q4Blocks)
	if err != nil {
		t.Fatal(err)
	}

	gotQ4 := make([]int32, rows)
	QMatVecQ4Packed(gotQ4, wQ4.Values, rows, int(wQ4.Cols), x)
	for r := 0; r < rows; r++ {
		want := bdot32Q4PackedRow(wQ4.Values[r*int(wQ4.Cols):(r+1)*int(wQ4.Cols)], x)
		if gotQ4[r] != want {
			t.Fatalf("QMatVecQ4Packed row %d mismatch: parallel=%d serial=%d", r, gotQ4[r], want)
		}
	}
}

func TestCausalAttnMultiHeadIsolation(t *testing.T) {
	// D=8, numHeads=2 (headDim=4), 2 slots in KV ring.
	// Head 0 queries match slot 0 strongly; Head 1 queries match slot 1 strongly.
	const D = 8
	q := []int32{
		4 * Scale, 0, 0, 0, // Head 0 query
		0, 4 * Scale, 0, 0, // Head 1 query
	}
	kRing := []int32{
		4 * Scale, 0, 0, 0, -4 * Scale, 0, 0, 0, // slot 0: Head 0 matches, Head 1 mismatches
		-4 * Scale, 0, 0, 0, 0, 4 * Scale, 0, 0, // slot 1: Head 0 mismatches, Head 1 matches
	}
	vRing := []int32{
		Scale, 0, 0, 0, 0, 0, 0, 0, // slot 0 value: Head 0 = 1.0, Head 1 = 0
		0, 0, 0, 0, 0, 2 * Scale, 0, 0, // slot 1 value: Head 0 = 0, Head 1 = 2.0
	}

	out := make([]int32, D)
	invSqrt4 := Scale / 2 // 1/sqrt(4) = 0.5
	CausalAttnMultiHeadQ16(out, q, kRing, vRing, 1, invSqrt4, 2)

	// Head 0 should attend almost 100% to slot 0 (-> out[0] ~= Scale),
	// Head 1 should attend almost 100% to slot 1 (-> out[5] ~= 2*Scale).
	if out[0] < Scale-256 || out[0] > Scale+256 {
		t.Fatalf("Head 0 failed to isolate slot 0: out[0]=%d want ~%d", out[0], Scale)
	}
	if out[5] < 2*Scale-256 || out[5] > 2*Scale+256 {
		t.Fatalf("Head 1 failed to isolate slot 1: out[5]=%d want ~%d", out[5], 2*Scale)
	}
}
