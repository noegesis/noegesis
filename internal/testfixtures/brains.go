// Package testfixtures provides deterministic toy SPEC-001 Brain models
// (VocabSize=4) shared across unit tests and scenario harnesses without
// introducing a reverse dependency on package sim.
//
// TEST-ONLY: these small 4-token models are synthetic regression fixtures,
// never production language models.
package testfixtures

import "github.com/noegesis/noegesis/evalvm"

// NewGenesisUniformBrain constructs toy Brain M0: all-zero logits (Loss ~ ln(4) = 1.386 nats).
func NewGenesisUniformBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "M0-Genesis-Uniform",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{0, 0, 0, 0}},
			},
		},
	}
}

// NewBigramBrain constructs toy Brain M1: first-order Bigram/Embedding predictor
// that learns dominant cyclic transitions 0->1, 1->2, 2->3, 3->0.
func NewBigramBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "M1-Bigram-Linear",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 1},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				// Row t predicts logits for next token after seeing token t.
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					-32768, 98304, -32768, 0, // 0 -> strongly favors 1
					0, -32768, 98304, 16384, // 1 -> favors 2 (sometimes 3)
					-32768, 0, -32768, 98304, // 2 -> favors 3
					98304, 16384, -32768, 0, // 3 -> favors 0 (sometimes 1)
				}},
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{0, 0, 0, 0}},
			},
		},
	}
}

// NewRecurrentGatedBrain constructs toy Brain M2: a persistent-state gated
// residual network that beats stateless M1 on cyclic toy streams.
func NewRecurrentGatedBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "M2-Recurrent-Gated-StateSpace",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4, 4, 4, 4},
			StateRegs:    []uint16{1},
			OutputReg:    3,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: evalvm.OpScaleShift, Dst: 1, Shift: 1},
				{Op: evalvm.OpVecAdd, Dst: 1, SrcA: 1, SrcB: 0},
				{Op: evalvm.OpReLU, Dst: 1},
				{Op: evalvm.OpMatVec, Dst: 2, SrcA: 1, WeightID: 1},
				{Op: evalvm.OpAddBias, Dst: 2, WeightID: 2},
				{Op: evalvm.OpClamp, Dst: 2, MinQ16: 0, MaxQ16: evalvm.Scale},
				{Op: evalvm.OpVecMul, Dst: 2, SrcA: 1, SrcB: 2},
				{Op: evalvm.OpMatVec, Dst: 3, SrcA: 2, WeightID: 3},
				{Op: evalvm.OpAddBias, Dst: 3, WeightID: 4},
				{Op: evalvm.OpCopy, Dst: 1, SrcA: 2},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					65536, 0, 0, 0,
					0, 65536, 0, 0,
					0, 0, 65536, 0,
					0, 0, 0, 65536,
				}},
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					65536, 0, 0, 0,
					0, 65536, 0, 0,
					0, 0, 65536, 0,
					0, 0, 0, 65536,
				}},
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{32768, 32768, 32768, 32768}},
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					-65536, -32768, -65536, 229376,
					229376, -65536, -32768, -65536,
					-65536, 229376, -65536, -32768,
					-32768, -65536, 229376, -65536,
				}},
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{0, 0, 0, 0}},
			},
		},
	}
}

// NewSpamGarbageBrain constructs an anti-correlated toy model that predicts
// the wrong token strongly, triggering Canary spam slashing.
func NewSpamGarbageBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "Spam-Garbage-AntiPredictor",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					196608, -196608, 0, 0,
					0, 196608, -196608, 0,
					0, 0, 196608, -196608,
					-196608, 0, 0, 196608,
				}},
			},
		},
	}
}

// NewTrivialTweakBrain constructs a negligible bias perturbation of M2 that
// fails to clear r_min_q16.
func NewTrivialTweakBrain() *evalvm.Brain {
	m2 := NewRecurrentGatedBrain()
	m2.Name = "M2-Trivial-Noise-Tweak"
	m2.Weights.Tensors[4].Values[0] = 64 // negligible 0.001 logit bias tweak
	return m2
}
