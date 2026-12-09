package evalvm

import (
	"runtime"
	"testing"
)

// makeLargeKVRingBrain constructs a SPEC-002 multi-layer KV-ring transformer-style
// brain whose persistent StateRegs exceed StateMerkleThresholdBytes (64 KiB),
// exercising OpRingWrite, OpCausalAttnQ16, and incremental State Merkle Tree hashing.
func makeLargeKVRingBrain(layers, dim, kvCap int) *Brain {
	vocab := 16
	// Reg layout:
	//   0: embed / hidden (dim)
	//   1: logits (vocab)
	//   2..2+2*layers-1: K/V ring state registers (kvCap * dim each)
	regDims := make([]uint32, 2+2*layers)
	regDims[0] = uint32(dim)
	regDims[1] = uint32(vocab)
	stateRegs := make([]uint16, 0, 2*layers)
	for l := 0; l < layers; l++ {
		kr := uint16(2 + 2*l)
		vr := uint16(2 + 2*l + 1)
		regDims[kr] = uint32(kvCap * dim)
		regDims[vr] = uint32(kvCap * dim)
		stateRegs = append(stateRegs, kr, vr)
	}

	embedVals := make([]int32, vocab*dim)
	for v := 0; v < vocab; v++ {
		for j := 0; j < dim; j++ {
			embedVals[v*dim+j] = int32(((v*31 + j*17) % 257) - 128) * 128
		}
	}
	outMat := make([]int32, vocab*dim)
	for v := 0; v < vocab; v++ {
		for j := 0; j < dim; j++ {
			outMat[v*dim+j] = int32(((v*13 + j*7) % 127) - 63) * 64
		}
	}

	insts := make([]Instruction, 0, 2+3*layers)
	insts = append(insts, Instruction{Op: OpEmbedLookup, Dst: 0, WeightID: 0})
	for l := 0; l < layers; l++ {
		kr := uint16(2 + 2*l)
		vr := uint16(2 + 2*l + 1)
		insts = append(insts,
			Instruction{Op: OpRingWrite, Dst: kr, SrcA: 0},
			Instruction{Op: OpRingWrite, Dst: vr, SrcA: 0},
			Instruction{Op: OpCausalAttnQ16, Dst: 0, SrcA: 0, SrcB: kr, MinQ16: int32(vr), MaxQ16: Scale / 4, Shift: 2},
		)
	}
	insts = append(insts, Instruction{Op: OpMatVec, Dst: 1, SrcA: 0, WeightID: 1})

	return &Brain{
		Name: "spec002-large-kv-merkle-test",
		Program: &Program{
			VocabSize:    uint32(vocab),
			RegisterDims: regDims,
			StateRegs:    stateRegs,
			OutputReg:    1,
			Instructions: insts,
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				{Rows: uint32(vocab), Cols: uint32(dim), Format: TensorFormatDenseQ16, Values: embedVals},
				{Rows: uint32(vocab), Cols: uint32(dim), Format: TensorFormatDenseQ16, Values: outMat},
			},
		},
	}
}

func TestStateMerkleIncrementalBitExactBisectionAndParallelism(t *testing.T) {
	// 4 layers * 2 rings * (256 * 64) * 4 bytes = 512 KiB persistent state (> 64 KiB threshold)
	brain := makeLargeKVRingBrain(4, 64, 256)
	if !useStateMerkle(brain.Program) {
		t.Fatalf("expected StateMerkle path for %d-byte persistent state", stateRegsByteLen(brain.Program))
	}

	exam := &Exam{
		Name:   "kv-merkle-exam",
		Tokens: []uint32{1, 4, 9, 2, 15, 7, 3, 11, 0, 8, 12, 5, 6, 14, 10, 13, 2, 9, 1, 7},
	}
	limits := TierFlagship()

	// 1. Evaluate with GOMAXPROCS=1 vs GOMAXPROCS=8 -> MUST be 100% bit-identical!
	prevProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prevProcs)

	res1, err := Evaluate(brain, exam, limits)
	if err != nil {
		t.Fatalf("Evaluate(GOMAXPROCS=1): %v", err)
	}

	runtime.GOMAXPROCS(8)
	res8, err := Evaluate(brain, exam, limits)
	if err != nil {
		t.Fatalf("Evaluate(GOMAXPROCS=8): %v", err)
	}

	if res1.LossInt64 != res8.LossInt64 || res1.TraceRoot != res8.TraceRoot {
		t.Fatalf("parallelism drift: P=1(loss=%d root=%s) != P=8(loss=%d root=%s)",
			res1.LossInt64, res1.TraceRoot.Short(), res8.LossInt64, res8.TraceRoot.Short())
	}
	for i := range res1.StepCheckpoints {
		if res1.StepCheckpoints[i] != res8.StepCheckpoints[i] {
			t.Fatalf("step %d checkpoint drift between P=1 and P=8", i)
		}
	}

	// 2. O(log T) Bisection: CaptureStepSnapshot + VerifySingleStep (from-scratch Merkle)
	// MUST match incremental Evaluate.StepCheckpoints[step] BIT-FOR-BIT at EVERY tested step!
	for _, step := range []uint64{0, 1, 5, 11, exam.Steps() - 1} {
		snap, err := CaptureStepSnapshot(brain, exam, limits, step)
		if err != nil {
			t.Fatalf("CaptureStepSnapshot(%d): %v", step, err)
		}
		sLoss, nextH, _, err := VerifySingleStep(brain, limits, snap)
		if err != nil {
			t.Fatalf("VerifySingleStep(%d): %v", step, err)
		}
		if sLoss != res1.StepLosses[step] {
			t.Fatalf("step %d loss mismatch: got %d want %d", step, sLoss, res1.StepLosses[step])
		}
		if nextH != res1.StepCheckpoints[step] {
			t.Fatalf("step %d incremental vs from-scratch Merkle checkpoint mismatch: got %s want %s",
				step, nextH.Short(), res1.StepCheckpoints[step].Short())
		}
	}

	// 3. 1-bit tamper detection in persistent KV-ring state MUST change StateMerkleRoot!
	snapLast, err := CaptureStepSnapshot(brain, exam, limits, exam.Steps()-1)
	if err != nil {
		t.Fatal(err)
	}
	_, cleanRoot, _, err := VerifySingleStep(brain, limits, snapLast)
	if err != nil {
		t.Fatal(err)
	}
	snapLast.StateBefore[len(snapLast.StateBefore)-1][123] ^= 1 // flip 1 bit in untouched KV slot!
	_, tamperedRoot, _, err := VerifySingleStep(brain, limits, snapLast)
	if err != nil {
		t.Fatal(err)
	}
	if tamperedRoot == cleanRoot {
		t.Fatalf("1-bit KV-ring tamper was NOT detected by StateMerkleRoot!")
	}
	t.Logf("SPEC-002 INCREMENTAL STATE MERKLE VERIFIED: state=%d KiB | Loss=%d | TraceRoot=%s | 1-bit tamper detected!",
		stateRegsByteLen(brain.Program)/1024, res1.LossInt64, res1.TraceRoot.Short())
}
