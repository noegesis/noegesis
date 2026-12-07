package evalvm

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestZeroFloatingPointInConsensusPath statically inspects all non-test Go files
// in package evalvm to enforce SPEC-001 section 1: zero float32/float64 types,
// zero float literals, and zero imports of package "math".
func TestZeroFloatingPointInConsensusPath(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			if imp.Path.Value == `"math"` {
				t.Fatalf("forbidden import \"math\" found in consensus file %s", name)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Ident:
				if node.Name == "float32" || node.Name == "float64" || node.Name == "complex64" || node.Name == "complex128" {
					t.Fatalf("forbidden floating-point identifier %q in %s:%d", node.Name, name, fset.Position(node.Pos()).Line)
				}
			case *ast.BasicLit:
				if node.Kind == token.FLOAT || node.Kind == token.IMAG {
					t.Fatalf("forbidden float literal %q in %s:%d", node.Value, name, fset.Position(node.Pos()).Line)
				}
			}
			return true
		})
	}
}

func TestFixedPointPrimitivesAndAccuracy(t *testing.T) {
	// Saturation bounds
	if got := Sat32(MaxInt32 + 999); got != int32(MaxInt32) {
		t.Fatalf("Sat32 upper clamp failed: %d", got)
	}
	if got := Sat32(MinInt32 - 999); got != int32(MinInt32) {
		t.Fatalf("Sat32 lower clamp failed: %d", got)
	}

	// QMul floor toward -infinity on negative fractional values
	if got := QMul(Scale/2, Scale/2); got != Scale/4 {
		t.Fatalf("QMul(0.5, 0.5) = %d, want %d", got, Scale/4)
	}
	if got := QMul(-1, 1); got != -1 {
		t.Fatalf("QMul(-1/65536, 1/65536) = %d, want -1 (floor toward -inf)", got)
	}

	// ExpQ16 accuracy across [-10, 0] compared against reference float64 math.Exp
	for d := int64(0); d >= -10*Scale64; d -= Scale64 / 4 {
		got := float64(ExpQ16(d)) / float64(Scale64)
		want := math.Exp(float64(d) / float64(Scale64))
		if diff := math.Abs(got - want); diff > 0.002 {
			t.Fatalf("ExpQ16(%d) = %.6f, want %.6f (diff %.6f > 0.002)", d, got, want, diff)
		}
	}
	if got := ExpQ16(MinExpInputQ16); got != 0 {
		t.Fatalf("ExpQ16(-16.0) = %d, want 0", got)
	}

	// LnQ16 accuracy across [1, 1024] compared against reference float64 math.Log
	for _, s := range []int64{Scale64, Scale64 + 12345, 2 * Scale64, 5 * Scale64, 16 * Scale64, 100 * Scale64, 1024 * Scale64} {
		lnVal, err := LnQ16(s)
		if err != nil {
			t.Fatalf("LnQ16(%d) error: %v", s, err)
		}
		got := float64(lnVal) / float64(Scale64)
		want := math.Log(float64(s) / float64(Scale64))
		if diff := math.Abs(got - want); diff > 0.001 {
			t.Fatalf("LnQ16(%d) = %.6f, want %.6f (diff %.6f > 0.001)", s, got, want, diff)
		}
	}

	// Uniform logits over V=8 -> cross entropy should be very close to ln(8) * 1e6 = 2,079,441 micro-nats
	uniform8 := make([]int32, 8)
	ce, err := CrossEntropyMicroNats(uniform8, 3)
	if err != nil {
		t.Fatal(err)
	}
	wantUniform := int64(math.Log(8) * 1_000_000)
	if diff := ce - wantUniform; diff < -1000 || diff > 1000 {
		t.Fatalf("uniform V=8 cross-entropy = %d, want ~%d", ce, wantUniform)
	}

	// Extreme logits (no int32 overflow!)
	extreme := []int32{int32(MaxInt32), int32(MinInt32), 0, -Scale * 100}
	ceExt, err := CrossEntropyMicroNats(extreme, 0)
	if err != nil {
		t.Fatalf("extreme logits failed: %v", err)
	}
	if ceExt != 0 {
		t.Fatalf("expected 0 loss when target has overwhelming max logit, got %d", ceExt)
	}
}

func makeUniformBaselineBrain(vocab uint32) *Brain {
	return &Brain{
		Name: "uniform-baseline-v0",
		Program: &Program{
			VocabSize:    vocab,
			RegisterDims: []uint32{vocab},
			StateRegs:    nil,
			OutputReg:    0,
			Instructions: []Instruction{
				{Op: OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				{Rows: 1, Cols: vocab, Values: make([]int32, vocab)},
			},
		},
	}
}

func makeRecurrentGatedGoldenBrain() *Brain {
	// Vocab = 4, Embed/Hidden = 4
	// Registers:
	//   r0: embed (4)
	//   r1: persistent recurrent state h (4)
	//   r2: candidate / gate scratch (4)
	//   r3: output logits (4)
	return &Brain{
		Name: "recurrent-gated-golden-v1",
		Program: &Program{
			VocabSize:    4,
			RegisterDims: []uint32{4, 4, 4, 4},
			StateRegs:    []uint16{1},
			OutputReg:    3,
			Instructions: []Instruction{
				{Op: OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: OpScaleShift, Dst: 1, Shift: 1}, // decay state h = h >> 1
				{Op: OpVecAdd, Dst: 1, SrcA: 1, SrcB: 0},
				{Op: OpReLU, Dst: 1},
				{Op: OpMatVec, Dst: 2, SrcA: 1, WeightID: 1},
				{Op: OpAddBias, Dst: 2, WeightID: 2},
				{Op: OpClamp, Dst: 2, MinQ16: 0, MaxQ16: Scale}, // piecewise gate in [0, 1]
				{Op: OpVecMul, Dst: 2, SrcA: 1, SrcB: 2},
				{Op: OpMatVec, Dst: 3, SrcA: 2, WeightID: 3},
				{Op: OpAddBias, Dst: 3, WeightID: 4},
				{Op: OpCopy, Dst: 1, SrcA: 2},
			},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				// W0: 4x4 Embedding matrix
				{Rows: 4, Cols: 4, Values: []int32{
					65536, 16384, -8192, 0,
					0, 65536, 16384, -8192,
					-8192, 0, 65536, 16384,
					16384, -8192, 0, 65536,
				}},
				// W1: 4x4 Gate projection
				{Rows: 4, Cols: 4, Values: []int32{
					32768, 8192, 0, -4096,
					-4096, 32768, 8192, 0,
					0, -4096, 32768, 8192,
					8192, 0, -4096, 32768,
				}},
				// W2: Gate bias (4)
				{Rows: 1, Cols: 4, Values: []int32{16384, 16384, 16384, 16384}},
				// W3: 4x4 Output head predicting cyclic next token (0->1->2->3->0)
				{Rows: 4, Cols: 4, Values: []int32{
					-32768, 0, 0, 131072,
					131072, -32768, 0, 0,
					0, 131072, -32768, 0,
					0, 0, 131072, -32768,
				}},
				// W4: Output bias (4)
				{Rows: 1, Cols: 4, Values: []int32{4096, -2048, 1024, -1024}},
			},
		},
	}
}

// TestCrossPlatformGoldenVectors locks exact bit-identical Loss_int64, ArchHash,
// WeightRoot, and TraceRoot values for SPEC-001 across all ISAs and OSes.
func TestCrossPlatformGoldenVectors(t *testing.T) {
	exam := &Exam{
		Name:   "golden-cyclic-v0",
		Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0},
	}

	baseline := makeUniformBaselineBrain(4)
	baseRes, err := Evaluate(baseline, exam, TierEdge)
	if err != nil {
		t.Fatalf("baseline evaluate failed: %v", err)
	}

	recurrent := makeRecurrentGatedGoldenBrain()
	recRes, err := Evaluate(recurrent, exam, TierEdge)
	if err != nil {
		t.Fatalf("recurrent evaluate failed: %v", err)
	}

	// Verify strict determinism across repeated runs
	recRes2, err := Evaluate(recurrent, exam, TierEdge)
	if err != nil {
		t.Fatalf("second recurrent evaluate failed: %v", err)
	}
	if recRes.LossInt64 != recRes2.LossInt64 || recRes.TraceRoot != recRes2.TraceRoot {
		t.Fatalf("non-deterministic evaluation detected")
	}

	// Verify recurrent brain dramatically beats uniform baseline on cyclic sequence
	if recRes.LossInt64 >= baseRes.LossInt64 {
		t.Fatalf("expected recurrent brain (%d) to beat uniform baseline (%d)", recRes.LossInt64, baseRes.LossInt64)
	}

	// Hard-coded cross-platform SPEC-001 v0.1 golden assertions
	const (
		wantBaselineLoss int64  = 1386291 // floor((2*45426 * 1_000_000) >> 16) == 1386291 micro-nats (~ln 4)
		wantRecurrentGas uint64 = 72
	)
	if baseRes.LossInt64 != wantBaselineLoss {
		t.Fatalf("baseline golden Loss_int64 mismatch: got %d, want %d", baseRes.LossInt64, wantBaselineLoss)
	}
	if recRes.GasPerToken != wantRecurrentGas {
		t.Fatalf("recurrent gas/token mismatch: got %d, want %d", recRes.GasPerToken, wantRecurrentGas)
	}

	t.Logf("GOLDEN BASELINE : Loss_int64=%d ArchHash=%s WeightRoot=%s TraceRoot=%s",
		baseRes.LossInt64, baseline.ArchHash().Hex(), baseline.WeightRoot().Hex(), baseRes.TraceRoot.Hex())
	t.Logf("GOLDEN RECURRENT: Loss_int64=%d ArchHash=%s WeightRoot=%s TraceRoot=%s",
		recRes.LossInt64, recurrent.ArchHash().Hex(), recurrent.WeightRoot().Hex(), recRes.TraceRoot.Hex())

	// Verify golden hashes & loss match locked cross-platform SPEC-001 v0.1 constants
	const (
		wantBaselineArchHash    = "5bedee479b88b0560548cfae630c1eb129cafa4edcf8934e8baba0255e209dc0"
		wantBaselineWeightRoot  = "9a01dccb249704c8f6148fc6771790d1ad026a21121920877cc4387c84d836f7"
		wantBaselineTraceRoot   = "4eab5755e8d2d81627ae2ee4786e1d85c6d0a6796abdced1841fadcc7308a883"
		wantRecurrentLoss int64 = 498420
		wantRecurrentArchHash   = "1df78daab15bc19840684dd4dd9607c267afd0f43b115c7e1861735239d82b30"
		wantRecurrentWeightRoot = "16343cb8938700eeb4f5a712198facd411fedd42f92c7f82d18a8458fb6fb1a6"
		wantRecurrentTraceRoot  = "877e7f0b525d95feceff1dbac644c809f1d22e0b4d78226e8f148a96e61982ac"
	)
	if baseline.ArchHash().Hex() != wantBaselineArchHash {
		t.Fatalf("baseline ArchHash mismatch: got %s, want %s", baseline.ArchHash().Hex(), wantBaselineArchHash)
	}
	if baseline.WeightRoot().Hex() != wantBaselineWeightRoot {
		t.Fatalf("baseline WeightRoot mismatch: got %s, want %s", baseline.WeightRoot().Hex(), wantBaselineWeightRoot)
	}
	if baseRes.TraceRoot.Hex() != wantBaselineTraceRoot {
		t.Fatalf("baseline TraceRoot mismatch: got %s, want %s", baseRes.TraceRoot.Hex(), wantBaselineTraceRoot)
	}
	if recRes.LossInt64 != wantRecurrentLoss {
		t.Fatalf("recurrent Loss_int64 mismatch: got %d, want %d", recRes.LossInt64, wantRecurrentLoss)
	}
	if recurrent.ArchHash().Hex() != wantRecurrentArchHash {
		t.Fatalf("recurrent ArchHash mismatch: got %s, want %s", recurrent.ArchHash().Hex(), wantRecurrentArchHash)
	}
	if recurrent.WeightRoot().Hex() != wantRecurrentWeightRoot {
		t.Fatalf("recurrent WeightRoot mismatch: got %s, want %s", recurrent.WeightRoot().Hex(), wantRecurrentWeightRoot)
	}
	if recRes.TraceRoot.Hex() != wantRecurrentTraceRoot {
		t.Fatalf("recurrent TraceRoot mismatch: got %s, want %s", recRes.TraceRoot.Hex(), wantRecurrentTraceRoot)
	}
}

func TestSingleStepBisectionVerification(t *testing.T) {
	exam := &Exam{
		Name:   "bisection-exam",
		Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 1, 2, 3, 0},
	}
	brain := makeRecurrentGatedGoldenBrain()
	full, err := Evaluate(brain, exam, TierEdge)
	if err != nil {
		t.Fatal(err)
	}

	// Every single step t in [0, T-1] must verify independently in O(1)
	for step := uint64(0); step < full.Steps; step++ {
		snap, err := CaptureStepSnapshot(brain, exam, TierEdge, step)
		if err != nil {
			t.Fatalf("step %d CaptureStepSnapshot: %v", step, err)
		}
		stepLoss, nextH, _, err := VerifySingleStep(brain, TierEdge, snap)
		if err != nil {
			t.Fatalf("step %d VerifySingleStep: %v", step, err)
		}
		if stepLoss != full.StepLosses[step] {
			t.Fatalf("step %d loss mismatch: got %d, want %d", step, stepLoss, full.StepLosses[step])
		}
		if nextH != full.StepCheckpoints[step] {
			t.Fatalf("step %d checkpoint mismatch: got %s, want %s", step, nextH.Short(), full.StepCheckpoints[step].Short())
		}
	}
}

func TestResourceLimitsEnforced(t *testing.T) {
	brain := makeRecurrentGatedGoldenBrain()
	exam := &Exam{Name: "limit-exam", Tokens: []uint32{0, 1, 2, 3}}

	// Memory limit violation
	tinyMem := TierEdge
	tinyMem.MaxMemoryBytes = 32
	if _, err := Evaluate(brain, exam, tinyMem); !errors.Is(err, ErrMemoryLimitExceed) {
		t.Fatalf("expected ErrMemoryLimitExceed, got %v", err)
	}

	// Gas limit violation
	tinyGas := TierEdge
	tinyGas.MaxGasPerToken = 10
	if _, err := Evaluate(brain, exam, tinyGas); !errors.Is(err, ErrGasLimitExceed) {
		t.Fatalf("expected ErrGasLimitExceed, got %v", err)
	}

	// Program ops violation
	tinyOps := TierEdge
	tinyOps.MaxProgramOps = 3
	if _, err := Evaluate(brain, exam, tinyOps); !errors.Is(err, ErrProgramOpsExceed) {
		t.Fatalf("expected ErrProgramOpsExceed, got %v", err)
	}
}
