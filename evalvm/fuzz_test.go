package evalvm

import (
	"encoding/binary"
	"math"
	"testing"
)

type fuzzCursor struct {
	data []byte
	pos  int
}

func (c *fuzzCursor) u8() uint8 {
	if c.pos >= len(c.data) {
		return 0
	}
	b := c.data[c.pos]
	c.pos++
	return b
}

func (c *fuzzCursor) u16() uint16 {
	return uint16(c.u8())<<8 | uint16(c.u8())
}

func (c *fuzzCursor) i32() int32 {
	var b [4]byte
	for i := range b {
		b[i] = c.u8()
	}
	return int32(binary.LittleEndian.Uint32(b[:]))
}

func (c *fuzzCursor) edgeI32() int32 {
	switch c.u8() % 8 {
	case 0:
		return 0
	case 1:
		return Scale
	case 2:
		return -Scale
	case 3:
		return math.MaxInt32
	case 4:
		return math.MinInt32
	case 5:
		return 1
	case 6:
		return -1
	default:
		return c.i32()
	}
}

var allSpecOpcodes = []Opcode{
	OpEmbedLookup,
	OpMatVec,
	OpAddBias,
	OpVecAdd,
	OpVecMul,
	OpReLU,
	OpClamp,
	OpScaleShift,
	OpCopy,
	OpQMatVecQ8,
	OpQMatVecQ4,
	OpRMSNormQ16,
	OpSiLULUT,
	OpRoPEQ16,
	OpRingWrite,
	OpCausalAttnQ16,
	OpSSMScanStep,
	OpTopKRoute,
}

// buildValidBiasedBrain constructs a well-typed SPEC-001/002 Brain + Exam driven
// by raw fuzz bytes so FuzzEvaluate exercises all 18 opcodes, KV rings, state
// persistence, Q8/Q4 block quantization, and extreme int32 arithmetic without
// spending all executions stuck on trivial Validate errors.
func buildValidBiasedBrain(data []byte) (*Brain, *Exam) {
	c := &fuzzCursor{data: data}

	vocab := uint32(4 + int(c.u8()%5)*4) // 4, 8, 12, 16, 20
	dim := uint32(BlockSize32)           // 32: satisfies Q8/Q4 BlockSize32 & RoPE even-dim
	ringCap := uint32(2 + int(c.u8()%6)) // 2..7 KV ring slots

	// Fixed register layout:
	//  r0: x (dim)
	//  r1: tmpA (dim)
	//  r2: tmpB (dim)
	//  r3: persistent state h (dim)
	//  r4: persistent K ring (ringCap * dim)
	//  r5: persistent V ring (ringCap * dim)
	//  r6: output logits (vocab)
	regDims := []uint32{dim, dim, dim, dim, ringCap * dim, ringCap * dim, vocab}
	stateRegs := []uint16{3, 4, 5}

	fillDense := func(rows, cols uint32) WeightTensor {
		vals := make([]int32, int(rows*cols))
		for i := range vals {
			vals[i] = c.edgeI32()
		}
		return WeightTensor{
			Rows:   rows,
			Cols:   cols,
			Format: TensorFormatDenseQ16,
			Values: vals,
		}
	}

	makeQ8 := func(rows, cols uint32) WeightTensor {
		blocks := make([]Q8Block32, int(rows)*(int(cols)/BlockSize32))
		for i := range blocks {
			blocks[i].ScaleQ16 = c.edgeI32()
			for j := 0; j < BlockSize32; j++ {
				blocks[i].Weights[j] = int8(c.u8())
			}
		}
		wt, err := PackQ8Matrix(int(rows), int(cols), blocks)
		if err != nil {
			panic(err)
		}
		return wt
	}

	makeQ4 := func(rows, cols uint32) WeightTensor {
		blocks := make([]Q4Block32, int(rows)*(int(cols)/BlockSize32))
		for i := range blocks {
			var w [BlockSize32]int8
			for j := 0; j < BlockSize32; j++ {
				// 4-bit signed [-8, 7]
				w[j] = int8(c.u8()%16) - 8
			}
			blocks[i] = PackQ4Block32(c.edgeI32(), w)
		}
		wt, err := PackQ4Matrix(int(rows), int(cols), blocks)
		if err != nil {
			panic(err)
		}
		return wt
	}

	// Pre-populate tensors matching every opcode's exact shape contract:
	//  W0: embed [vocab x dim] (DENSE_Q16)
	//  W1: square [dim x dim] (DENSE_Q16)
	//  W2: bias/gain/decay [1 x dim] (DENSE_Q16)
	//  W3: Q8 [dim x dim] (Q8_B32)
	//  W4: Q4 [dim x dim] (Q4_B32)
	//  W5: RoPE table [8 x dim] (DENSE_Q16)
	//  W6: lm_head [vocab x dim] (Q4_B32)
	//  W7: lm_head dense [vocab x dim] (DENSE_Q16)
	tensors := []WeightTensor{
		fillDense(vocab, dim),
		fillDense(dim, dim),
		fillDense(1, dim),
		makeQ8(dim, dim),
		makeQ4(dim, dim),
		fillDense(8, dim),
		makeQ4(vocab, dim),
		fillDense(vocab, dim),
	}

	numOps := 2 + int(c.u8()%14) // 2..15 body ops + embed + output projection
	insts := make([]Instruction, 0, numOps+4)
	insts = append(insts, Instruction{Op: OpEmbedLookup, Dst: 0, WeightID: 0})

	dimRegs := []uint16{0, 1, 2, 3}
	pickDimReg := func() uint16 { return dimRegs[int(c.u8())%len(dimRegs)] }

	for i := 0; i < numOps; i++ {
		op := allSpecOpcodes[int(c.u8())%len(allSpecOpcodes)]
		dst := pickDimReg()
		srcA := pickDimReg()
		srcB := pickDimReg()

		switch op {
		case OpEmbedLookup:
			insts = append(insts, Instruction{Op: OpEmbedLookup, Dst: dst, WeightID: 0})
		case OpMatVec:
			insts = append(insts, Instruction{Op: OpMatVec, Dst: dst, SrcA: srcA, WeightID: 1})
		case OpAddBias:
			insts = append(insts, Instruction{Op: OpAddBias, Dst: dst, WeightID: 2})
		case OpVecAdd:
			insts = append(insts, Instruction{Op: OpVecAdd, Dst: dst, SrcA: srcA, SrcB: srcB})
		case OpVecMul:
			insts = append(insts, Instruction{Op: OpVecMul, Dst: dst, SrcA: srcA, SrcB: srcB})
		case OpReLU:
			insts = append(insts, Instruction{Op: OpReLU, Dst: dst})
		case OpClamp:
			lo := c.edgeI32()
			hi := c.edgeI32()
			if lo > hi {
				lo, hi = hi, lo
			}
			insts = append(insts, Instruction{Op: OpClamp, Dst: dst, MinQ16: lo, MaxQ16: hi})
		case OpScaleShift:
			insts = append(insts, Instruction{Op: OpScaleShift, Dst: dst, Shift: c.u8() % 32})
		case OpCopy:
			insts = append(insts, Instruction{Op: OpCopy, Dst: dst, SrcA: srcA})
		case OpQMatVecQ8:
			insts = append(insts, Instruction{Op: OpQMatVecQ8, Dst: dst, SrcA: srcA, WeightID: 3})
		case OpQMatVecQ4:
			insts = append(insts, Instruction{Op: OpQMatVecQ4, Dst: dst, SrcA: srcA, WeightID: 4})
		case OpRMSNormQ16:
			eps := c.edgeI32()
			if eps <= 0 {
				eps = 1
			}
			insts = append(insts, Instruction{Op: OpRMSNormQ16, Dst: dst, SrcA: srcA, WeightID: 2, MinQ16: eps})
		case OpSiLULUT:
			insts = append(insts, Instruction{Op: OpSiLULUT, Dst: dst})
		case OpRoPEQ16:
			insts = append(insts, Instruction{Op: OpRoPEQ16, Dst: dst, SrcA: srcA, WeightID: 5})
		case OpRingWrite:
			ringDst := uint16(4)
			if c.u8()%2 == 1 {
				ringDst = 5
			}
			insts = append(insts, Instruction{Op: OpRingWrite, Dst: ringDst, SrcA: srcA})
		case OpCausalAttnQ16:
			headsChoices := []uint8{0, 1, 2, 4, 8}
			invSqrt := c.edgeI32()
			if invSqrt <= 0 {
				invSqrt = 11585
			}
			insts = append(insts, Instruction{
				Op:     OpCausalAttnQ16,
				Dst:    dst,
				SrcA:   srcA,
				SrcB:   4,
				MinQ16: 5,
				MaxQ16: invSqrt,
				Shift:  headsChoices[int(c.u8())%len(headsChoices)],
			})
		case OpSSMScanStep:
			insts = append(insts, Instruction{Op: OpSSMScanStep, Dst: 3, SrcA: srcA, SrcB: srcB, WeightID: 2})
		case OpTopKRoute:
			k := uint8(1 + int(c.u8()%8))
			insts = append(insts, Instruction{Op: OpTopKRoute, Dst: dst, SrcA: srcA, Shift: k})
		}
	}

	// Project to output register r6 (vocab) via either Q4 or Dense MatVec.
	if c.u8()%2 == 0 {
		insts = append(insts, Instruction{Op: OpQMatVecQ4, Dst: 6, SrcA: 0, WeightID: 6})
	} else {
		insts = append(insts, Instruction{Op: OpMatVec, Dst: 6, SrcA: 0, WeightID: 7})
	}

	brain := &Brain{
		Name: "fuzz-valid-brain",
		Program: &Program{
			VocabSize:    vocab,
			RegisterDims: regDims,
			StateRegs:    stateRegs,
			OutputReg:    6,
			Instructions: insts,
		},
		Weights: &Weights{Tensors: tensors},
	}

	examLen := 2 + int(c.u8()%15) // 2..16 tokens (1..15 steps, covers KV wrap-around)
	toks := make([]uint32, examLen)
	for i := range toks {
		toks[i] = uint32(c.u8()) % vocab
	}
	return brain, &Exam{Name: "fuzz-exam", Tokens: toks}
}

// buildArbitraryBrain generates potentially malformed/adversarial Program and
// WeightTensor structures directly from raw bytes to stress Brain.Validate.
func buildArbitraryBrain(data []byte) *Brain {
	c := &fuzzCursor{data: data}
	vocab := uint32(c.u8())
	regCount := int(c.u8() % 10)
	regDims := make([]uint32, regCount)
	for i := range regDims {
		switch c.u8() % 4 {
		case 0:
			regDims[i] = 0
		case 1:
			regDims[i] = uint32(c.u8()%64) + 1
		case 2:
			regDims[i] = BlockSize32 * uint32(1+c.u8()%4)
		default:
			regDims[i] = uint32(c.u16())
		}
	}
	stateCount := int(c.u8() % 6)
	stateRegs := make([]uint16, stateCount)
	for i := range stateRegs {
		stateRegs[i] = uint16(c.u8() % 12)
	}
	instCount := int(c.u8() % 24)
	insts := make([]Instruction, instCount)
	for i := range insts {
		op := Opcode(c.u8())
		if c.u8()%4 != 0 {
			op = allSpecOpcodes[int(op)%len(allSpecOpcodes)]
		}
		insts[i] = Instruction{
			Op:       op,
			Dst:      uint16(c.u8() % 12),
			SrcA:     uint16(c.u8() % 12),
			SrcB:     uint16(c.u8() % 12),
			WeightID: uint16(c.u8() % 10),
			MinQ16:   c.edgeI32(),
			MaxQ16:   c.edgeI32(),
			Shift:    c.u8(),
		}
	}

	tensorCount := int(c.u8() % 8)
	tensors := make([]WeightTensor, tensorCount)
	for i := range tensors {
		rows := uint32(c.u8() % 16)
		cols := uint32(c.u8() % 40)
		valLen := int(rows * cols)
		if c.u8()%5 == 0 {
			// Intentionally mismatch Values length vs Rows*Cols
			valLen = int(c.u8() % 32)
		}
		vals := make([]int32, valLen)
		for j := range vals {
			vals[j] = c.edgeI32()
		}
		tensors[i] = WeightTensor{
			Rows:   rows,
			Cols:   cols,
			Format: TensorFormat(c.u8() % 5),
			Values: vals,
		}
	}

	return &Brain{
		Name: "fuzz-arb-brain",
		Program: &Program{
			VocabSize:    vocab,
			RegisterDims: regDims,
			StateRegs:    stateRegs,
			OutputReg:    uint16(c.u8() % 12),
			Instructions: insts,
		},
		Weights: &Weights{Tensors: tensors},
	}
}

func FuzzValidate(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{1, 255, 255, 255, 255, 255, 255, 255, 255})
	f.Add([]byte{0, 4, 5, 0x17, 0x16, 0x18, 0x19, 0x10, 0x11, 0x12, 0x13, 0x15})
	f.Add([]byte{})

	tiers := []TierLimits{TierEdge(), TierDesktop(), TierFlagship()}
	f.Fuzz(func(t *testing.T, data []byte) {
		var brain *Brain
		if len(data) > 0 && data[0]&1 == 0 {
			brain, _ = buildValidBiasedBrain(data[1:])
		} else {
			brain = buildArbitraryBrain(data)
		}
		for _, tier := range tiers {
			if _, err := brain.Validate(tier); err == nil {
				h1 := brain.ArchHash()
				h2 := brain.ArchHash()
				if h1 != h2 {
					t.Fatalf("non-deterministic ArchHash")
				}
				w1 := brain.WeightRoot()
				w2 := brain.WeightRoot()
				if w1 != w2 {
					t.Fatalf("non-deterministic WeightRoot")
				}
			}
		}
	})
}

func FuzzEvaluate(f *testing.F) {
	f.Add([]byte{0, 2, 10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17})
	f.Add([]byte{4, 5, 12, 15, 16, 17, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1})
	f.Add([]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255})
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		brain, exam := buildValidBiasedBrain(data)
		res1, err1 := Evaluate(brain, exam, TierDesktop())
		if err1 != nil {
			return
		}
		res2, err2 := Evaluate(brain, exam, TierDesktop())
		if err2 != nil {
			t.Fatalf("second Evaluate failed unexpectedly: %v", err2)
		}
		if res1.LossInt64 != res2.LossInt64 ||
			res1.TotalMicroNats != res2.TotalMicroNats ||
			res1.GasPerToken != res2.GasPerToken ||
			res1.TraceRoot != res2.TraceRoot {
			t.Fatalf("non-deterministic Evaluate: run1=(%d,%d,%s) run2=(%d,%d,%s)",
				res1.LossInt64, res1.GasPerToken, res1.TraceRoot.Hex(),
				res2.LossInt64, res2.GasPerToken, res2.TraceRoot.Hex())
		}
		if len(res1.FinalLogits) != len(res2.FinalLogits) {
			t.Fatalf("final logits length mismatch")
		}
		for i := range res1.FinalLogits {
			if res1.FinalLogits[i] != res2.FinalLogits[i] {
				t.Fatalf("final logits[%d] mismatch: %d != %d", i, res1.FinalLogits[i], res2.FinalLogits[i])
			}
		}

		// Verify single-step bisection agrees with full Evaluate on the final step.
		lastStep := res1.Steps - 1
		snap, err := CaptureStepSnapshot(brain, exam, TierDesktop(), lastStep)
		if err != nil {
			t.Fatalf("CaptureStepSnapshot(%d) failed: %v", lastStep, err)
		}
		sLoss, nextH, _, err := VerifySingleStep(brain, TierDesktop(), snap)
		if err != nil {
			t.Fatalf("VerifySingleStep(%d) failed: %v", lastStep, err)
		}
		if sLoss != res1.StepLosses[lastStep] || nextH != res1.StepCheckpoints[lastStep] {
			t.Fatalf("single-step bisection mismatch at step %d", lastStep)
		}
	})
}

func TestCausalAttnScratchBitExactAndReusable(t *testing.T) {
	const (
		d        = 64
		capSlots = 48
	)
	q := make([]int32, d)
	kRing := make([]int32, capSlots*d)
	vRing := make([]int32, capSlots*d)
	for i := range q {
		q[i] = int32(((i*37)%127)-63) * (Scale / 16)
	}
	for i := range kRing {
		kRing[i] = int32(((i*19+7)%131)-65) * (Scale / 16)
		vRing[i] = int32(((i*23+11)%113)-56) * (Scale / 16)
	}

	var scratch AttnScratch
	outRef := make([]int32, d)
	outReuse := make([]int32, d)

	// Exercise single-head, multi-head sequential, multi-head parallel (active >= 32),
	// and KV ring wrap-around (stepPos >= capSlots).
	for _, numHeads := range []int{1, 2, 4, 8} {
		for _, stepPos := range []uint64{0, 1, 15, 31, 32, 47, 48, 63} {
			CausalAttnMultiHeadQ16(outRef, q, kRing, vRing, stepPos, 11585, numHeads)
			causalAttnMultiHeadQ16WithScratch(outReuse, q, kRing, vRing, stepPos, 11585, numHeads, &scratch)
			for i := 0; i < d; i++ {
				if outRef[i] != outReuse[i] {
					t.Fatalf("heads=%d step=%d idx=%d: got %d want %d", numHeads, stepPos, i, outReuse[i], outRef[i])
				}
			}
		}
	}

	// Verify 0 heap allocations on sequential path once AttnScratch is pre-sized.
	scratch.ensure(4, capSlots, d)
	allocs := testing.AllocsPerRun(20, func() {
		causalAttnMultiHeadQ16WithScratch(outReuse, q, kRing, vRing, 15, 11585, 4, &scratch)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/call with reused AttnScratch, got %.2f", allocs)
	}
	allocsSingle := testing.AllocsPerRun(20, func() {
		causalAttnMultiHeadQ16WithScratch(outReuse, q, kRing, vRing, 60, 11585, 1, &scratch)
	})
	if allocsSingle != 0 {
		t.Fatalf("expected 0 allocs/call for single-head wrapped ring with reused AttnScratch, got %.2f", allocsSingle)
	}
}

func BenchmarkCausalAttnMultiHeadNoScratch(b *testing.B) {
	const (
		d        = 64
		capSlots = 64
		numHeads = 4
	)
	q := make([]int32, d)
	kRing := make([]int32, capSlots*d)
	vRing := make([]int32, capSlots*d)
	out := make([]int32, d)
	for i := range q {
		q[i] = int32(((i*37)%127)-63) * (Scale / 16)
	}
	for i := range kRing {
		kRing[i] = int32(((i*19+7)%131)-65) * (Scale / 16)
		vRing[i] = int32(((i*23+11)%113)-56) * (Scale / 16)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		CausalAttnMultiHeadQ16(out, q, kRing, vRing, uint64(i%capSlots), 11585, numHeads)
	}
}

func BenchmarkCausalAttnMultiHeadWithScratch(b *testing.B) {
	const (
		d        = 64
		capSlots = 64
		numHeads = 4
	)
	q := make([]int32, d)
	kRing := make([]int32, capSlots*d)
	vRing := make([]int32, capSlots*d)
	out := make([]int32, d)
	for i := range q {
		q[i] = int32(((i*37)%127)-63) * (Scale / 16)
	}
	for i := range kRing {
		kRing[i] = int32(((i*19+7)%131)-65) * (Scale / 16)
		vRing[i] = int32(((i*23+11)%113)-56) * (Scale / 16)
	}
	var scratch AttnScratch
	scratch.ensure(numHeads, capSlots, d)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		causalAttnMultiHeadQ16WithScratch(out, q, kRing, vRing, uint64(i%capSlots), 11585, numHeads, &scratch)
	}
}
