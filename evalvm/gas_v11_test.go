package evalvm

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"testing"
)

func TestV11_01b_GoldenGas(t *testing.T) {
	raw, err := os.ReadFile("testdata/golden_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden goldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	exam := &Exam{Name: golden.Exam.Name, Tokens: golden.Exam.Tokens}
	brains := map[string]*Brain{
		"uniform-baseline-v0":       makeUniformBaselineBrain(4),
		"recurrent-gated-golden-v1": makeRecurrentGatedGoldenBrain(),
	}
	wantGas := map[string]uint64{"uniform-baseline-v0": 12, "recurrent-gated-golden-v1": 84}
	for _, vec := range golden.Vectors {
		t.Run(vec.ID, func(t *testing.T) {
			brain := brains[vec.ID]
			legacyGas, err := brain.validate(TierEdge(), false)
			if err != nil {
				t.Fatal(err)
			}
			old, err := evaluateWithGas(brain, exam, legacyGas, false)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Evaluate(brain, exam, TierEdge())
			if err != nil {
				t.Fatal(err)
			}
			wantOld := map[string]uint64{"uniform-baseline-v0": 4, "recurrent-gated-golden-v1": 72}[vec.ID]
			if old.GasPerToken != wantOld || old.TotalGas != wantOld*vec.Steps {
				t.Fatalf("v10 gas changed: %+v", old)
			}
			if got.GasPerToken != wantGas[vec.ID] || got.TotalGas != wantGas[vec.ID]*vec.Steps {
				t.Fatalf("v11 gas/token=%d total=%d", got.GasPerToken, got.TotalGas)
			}
			if got.LossInt64 != vec.LossInt64 || got.TraceRoot.Hex() != vec.TraceRoot ||
				brain.ArchHash().Hex() != vec.ArchHash || brain.WeightRoot().Hex() != vec.WeightRoot {
				t.Fatal("golden loss or commitment changed")
			}
			old.GasPerToken, old.TotalGas = got.GasPerToken, got.TotalGas
			if !reflect.DeepEqual(old, got) {
				t.Fatal("evaluation changed beyond gas")
			}
		})
	}
}

func TestV11_01b_OverheadDeltasAndLimits(t *testing.T) {
	brain := makeUniformBaselineBrain(4)
	// Keep the instruction cost fixed while independently changing the
	// vocabulary and the dimensions of the persistent register.
	brain.Program.RegisterDims = []uint32{4, 7, 3}
	brain.Program.OutputReg = 1
	brain.Program.VocabSize = 7
	brain.Program.StateRegs = []uint16{2}
	check := func(want uint64) {
		t.Helper()
		got, err := brain.ValidateForV11(TierEdge())
		if err != nil || got != want {
			t.Fatalf("gas=%d, want %d, err=%v", got, want, err)
		}
	}
	check(21)
	brain.Program.VocabSize++
	brain.Program.RegisterDims[1]++
	check(23)
	brain.Program.RegisterDims[2]++
	check(24)
	brain.Program.StateRegs = []uint16{1, 2}
	check(32)
	limits := TierEdge()
	limits.MaxGasPerToken = 32
	if _, err := brain.ValidateForV11(limits); err != nil {
		t.Fatal(err)
	}
	limits.MaxGasPerToken--
	if _, err := EvaluateV11(brain, &Exam{Tokens: []uint32{0, 1}}, limits); !errors.Is(err, ErrGasLimitExceed) {
		t.Fatalf("one gas above limit: %v", err)
	}
	if gas, err := brain.validate(limits, false); err != nil || gas != 4 {
		t.Fatalf("v10 gas=%d err=%v", gas, err)
	}
}

func TestV11_01b_EdgeBoundary(t *testing.T) {
	brain := makeUniformBaselineBrain(4)
	limits := TierEdge()
	// Four instruction gas, eight for the logits, and the rest for state.
	brain.Program.RegisterDims = []uint32{4, uint32(limits.MaxGasPerToken - 12)}
	brain.Program.StateRegs = []uint16{1}
	if gas, err := brain.ValidateForV11(limits); err != nil || gas != limits.MaxGasPerToken {
		t.Fatalf("at Edge cap: gas=%d err=%v", gas, err)
	}
	brain.Program.RegisterDims[1]++
	if _, err := brain.ValidateForV11(limits); !errors.Is(err, ErrGasLimitExceed) {
		t.Fatalf("one above Edge cap: %v", err)
	}
}

func TestV11_01b_RejectUnmeteredStateAndOverflow(t *testing.T) {
	brain := makeUniformBaselineBrain(4)
	brain.Program.RegisterDims = []uint32{4, 16128}
	brain.Program.VocabSize = 16128
	brain.Program.OutputReg = 1
	brain.Program.StateRegs = []uint16{1}
	if _, err := brain.validate(TierEdge(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := brain.ValidateForV11(TierEdge()); !errors.Is(err, ErrGasLimitExceed) {
		t.Fatalf("oversized state output: %v", err)
	}
	brain.Program.StateRegs = []uint16{1, 1}
	if _, err := brain.ValidateForV11(TierEdge()); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("duplicate state register: %v", err)
	}
	brain.Program.StateRegs = []uint16{2}
	if _, err := brain.ValidateForV11(TierEdge()); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("invalid state register: %v", err)
	}
	if _, err := checkedTotalGas(math.MaxUint64, 2); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("total gas overflow: %v", err)
	}
	if got, err := checkedTotalGas(math.MaxUint64, 1); err != nil || got != math.MaxUint64 {
		t.Fatalf("maximum gas: %d, %v", got, err)
	}
}

func BenchmarkV11_01b_StepCosts(b *testing.B) {
	// Two one-dimensional attention heads, 4094 slots each. The two
	// transient rings and a two-element scratch register fill the Edge memory
	// envelope. Attention costs 16376 gas, two scratch ReLUs cost four,
	// and the two logits cost four.
	brain := makeUniformBaselineBrain(2)
	p := brain.Program
	p.RegisterDims = []uint32{2, 2, 8188, 8188, 2}
	p.Instructions = []Instruction{
		{Op: OpCausalAttnQ16, Dst: 0, SrcA: 1, SrcB: 2, MinQ16: 3, Shift: 2},
		{Op: OpReLU, Dst: 4},
		{Op: OpReLU, Dst: 4},
	}
	gas, err := brain.ValidateForV11(TierEdge())
	if err != nil || gas != TierEdge().MaxGasPerToken || p.RegisterBytes()+brain.Weights.TotalBytes() != TierEdge().MaxMemoryBytes {
		b.Fatalf("gas=%d memory=%d err=%v", gas, p.RegisterBytes()+brain.Weights.TotalBytes(), err)
	}
	regs, state := allocRegisters(p)
	scratch := make([]int32, 8188)
	attn := newAttnScratch(p)
	var prev [32]byte
	var running int64
	step := func(i uint64) {
		loss, err := CrossEntropyMicroNats(regs[0], 1)
		if err != nil {
			b.Fatal(err)
		}
		running += loss
		prev = stepCheckpoint(prev, i, running, nil)
	}
	b.Run("clear", func(b *testing.B) {
		for range b.N {
			zeroTransientRegisters(regs, state)
		}
	})
	b.Run("fixed", func(b *testing.B) {
		for i := range b.N {
			step(uint64(i))
		}
	})
	b.Run("full", func(b *testing.B) {
		for i := range b.N {
			zeroTransientRegisters(regs, state)
			executeTokenStep(brain, regs, scratch, attn, 0, 4093+uint64(i), nil)
			step(uint64(i))
		}
	})
	// Isolate the instruction work with nonuniform keys so ExpQ16 also
	// takes its nonzero path. Seed registers outside the timed loop.
	b.Run("attention-nonuniform", func(b *testing.B) {
		regs[1][0], regs[1][1] = Scale, Scale
		for i := range regs[2] {
			regs[2][i] = int32(i%256) * 256
			regs[3][i] = int32(i % 17)
		}
		b.ResetTimer()
		for i := range b.N {
			executeTokenStep(brain, regs, scratch, attn, 0, 4093+uint64(i), nil)
		}
	})
}
