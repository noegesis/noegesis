package miner

import (
	"math"

	"github.com/noegesis/noegesis/evalvm"
)

// QuantizeQ16 converts an off-chain float64 parameter into a saturated Q16.16 int32.
func QuantizeQ16(x float64) int32 {
	if math.IsNaN(x) {
		return 0
	}
	scaled := math.Round(x * float64(evalvm.Scale64))
	if scaled > float64(evalvm.MaxInt32) {
		return int32(evalvm.MaxInt32)
	}
	if scaled < float64(evalvm.MinInt32) {
		return int32(evalvm.MinInt32)
	}
	return int32(scaled)
}

// MicroNatsToBitsPerByte converts SPEC-001 Loss_int64 (micro-nats) to Shannon bits/byte.
func MicroNatsToBitsPerByte(lossMicroNats int64) float64 {
	return (float64(lossMicroNats) / 1_000_000.0) / math.Ln2
}

// NewByteUniformBrain creates the Genesis M0 uniform byte baseline (8.00 bits/byte).
func NewByteUniformBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "ByteM0-Genesis-Uniform",
		Program: &evalvm.Program{
			VocabSize:    ByteVocabSize,
			RegisterDims: []uint32{ByteVocabSize},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: ByteVocabSize, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, ByteVocabSize)},
			},
		},
	}
}

// TrainByteUnigram trains a smoothed byte-frequency model in float64 and
// quantizes its log-probabilities into a Q16.16 SPEC-001 Brain (~2 KiB).
func TrainByteUnigram(name string, trainData []byte, smoothing float64) *evalvm.Brain {
	if smoothing <= 0 {
		smoothing = 0.5
	}
	counts := make([]float64, ByteVocabSize)
	total := float64(ByteVocabSize) * smoothing
	for i := range counts {
		counts[i] = smoothing
	}
	for _, b := range trainData {
		counts[b] += 1.0
		total += 1.0
	}

	bias := make([]int32, ByteVocabSize)
	for i := 0; i < int(ByteVocabSize); i++ {
		logProb := math.Log(counts[i] / total)
		bias[i] = QuantizeQ16(logProb)
	}

	return &evalvm.Brain{
		Name: name,
		Program: &evalvm.Program{
			VocabSize:    ByteVocabSize,
			RegisterDims: []uint32{ByteVocabSize},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: ByteVocabSize, Format: evalvm.TensorFormatDenseQ16, Values: bias},
			},
		},
	}
}

// TrainByteBigram trains a smoothed conditional bigram transition table
// P(x_t | x_{t-1}) with unigram backoff in float64 and quantizes it into a
// 256x256 Q16.16 SPEC-001 Brain (~258 KiB, fits inside TierDesktop).
func TrainByteBigram(name string, trainData []byte, alpha float64) *evalvm.Brain {
	if alpha <= 0 {
		alpha = 1.0
	}
	uni := make([]float64, ByteVocabSize)
	uniTotal := float64(ByteVocabSize) * 0.5
	for i := range uni {
		uni[i] = 0.5
	}
	for _, b := range trainData {
		uni[b] += 1.0
		uniTotal += 1.0
	}
	uniProb := make([]float64, ByteVocabSize)
	for i := range uni {
		uniProb[i] = uni[i] / uniTotal
	}

	rowCounts := make([]float64, ByteVocabSize)
	biCounts := make([]float64, int(ByteVocabSize)*int(ByteVocabSize))
	for i := 0; i+1 < len(trainData); i++ {
		prev := int(trainData[i])
		next := int(trainData[i+1])
		biCounts[prev*int(ByteVocabSize)+next] += 1.0
		rowCounts[prev] += 1.0
	}

	table := make([]int32, int(ByteVocabSize)*int(ByteVocabSize))
	for prev := 0; prev < int(ByteVocabSize); prev++ {
		denom := rowCounts[prev] + alpha
		base := prev * int(ByteVocabSize)
		for next := 0; next < int(ByteVocabSize); next++ {
			// Interpolated Dirichlet smoothing toward empirical unigram distribution
			p := (biCounts[base+next] + alpha*uniProb[next]) / denom
			table[base+next] = QuantizeQ16(math.Log(p))
		}
	}

	return &evalvm.Brain{
		Name: name,
		Program: &evalvm.Program{
			VocabSize:    ByteVocabSize,
			RegisterDims: []uint32{ByteVocabSize},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 1},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: ByteVocabSize, Cols: ByteVocabSize, Format: evalvm.TensorFormatDenseQ16, Values: table},
				{Rows: 1, Cols: ByteVocabSize, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, ByteVocabSize)},
			},
		},
	}
}

// RecurrentTrainConfig controls off-chain float64 SGD training of the recurrent
// residual state-space brain before Q16.16 quantization.
type RecurrentTrainConfig struct {
	StateDim     uint32  // Persistent recurrent state dimension (e.g., 24)
	Epochs       int     // Passes over trainData
	LearningRate float64 // Initial SGD step size
	L2Decay      float64 // Weight decay for generalization on unseen bytes
	MaxTrainPos  int     // Optional cap on training tokens per epoch for fast runs (0 = all)
}

// DefaultRecurrentConfig returns a fast, well-regularized TierDesktop config.
func DefaultRecurrentConfig() RecurrentTrainConfig {
	return RecurrentTrainConfig{
		StateDim:     24,
		Epochs:       5,
		LearningRate: 0.4,
		L2Decay:      5e-4,
		MaxTrainPos:  32_000,
	}
}

// TrainByteRecurrentResidual builds a genuinely recurrent state-space residual
// architecture:
//
//	logits_t = Bigram[x_t] + W_out * h_{t-1} + b_out
//	h_t      = clamp((h_{t-1} >> 1) + E[x_t], -2.0, 2.0)
//
// Because W_out reads h_{t-1} (multi-byte prior context orthogonal to x_t),
// the recurrent head captures trigrams, syntax nesting, and multi-byte UTF-8
// patterns that stateless bigrams cannot represent. Off-chain training uses
// mini-batch SGD with L2 regularization on trainData only, then quantizes all
// tensors to Q16.16 SPEC-001 bytecode (~315 KiB, fits well inside TierDesktop).
func TrainByteRecurrentResidual(name string, trainData []byte, cfg RecurrentTrainConfig) *evalvm.Brain {
	if cfg.StateDim == 0 {
		cfg.StateDim = 24
	}
	if cfg.Epochs <= 0 {
		cfg.Epochs = 4
	}
	if cfg.LearningRate <= 0 {
		cfg.LearningRate = 0.04
	}

	V := int(ByteVocabSize)
	D := int(cfg.StateDim)

	// 1. Initialize base bigram logits from smoothed counts
	bigramBrain := TrainByteBigram("tmp", trainData, 1.5)
	bigramQ16 := bigramBrain.Weights.Tensors[0].Values
	baseLogits := make([]float64, V*V)
	for i, q := range bigramQ16 {
		baseLogits[i] = float64(q) / float64(evalvm.Scale64)
	}

	// 2. Deterministic normalized random embeddings E (V x D) and zero-initialized
	// residual readout W_out (V x D) + bias b_out (V), so step 0 matches Bigram.
	E := make([]float64, V*D)
	var rng uint64 = 0x9E3779B97F4A7C15
	nextRand := func() float64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return (float64(rng&0xFFFFFF)/float64(0x1000000) - 0.5) * 2.0
	}
	scaleE := 1.0 / math.Sqrt(float64(D))
	for i := range E {
		E[i] = nextRand() * scaleE
	}

	Wout := make([]float64, V*D)
	bout := make([]float64, V)

	limit := len(trainData) - 1
	if cfg.MaxTrainPos > 0 && limit > cfg.MaxTrainPos {
		limit = cfg.MaxTrainPos
	}

	const batchSize = 32
	gWout := make([]float64, V*D)
	gBout := make([]float64, V)
	h := make([]float64, D)
	logits := make([]float64, V)
	probs := make([]float64, V)

	applyBatch := func(lr float64, count int) {
		if count == 0 {
			return
		}
		invN := 1.0 / float64(count)
		for k := 0; k < V; k++ {
			bout[k] -= lr * (gBout[k]*invN + cfg.L2Decay*bout[k])
			gBout[k] = 0
			wRow := k * D
			for j := 0; j < D; j++ {
				idx := wRow + j
				Wout[idx] -= lr * (gWout[idx]*invN + cfg.L2Decay*Wout[idx])
				gWout[idx] = 0
			}
		}
	}

	for ep := 0; ep < cfg.Epochs; ep++ {
		lr := cfg.LearningRate / (1.0 + 0.25*float64(ep))
		for j := range h {
			h[j] = 0
		}
		batchCount := 0

		for t := 0; t < limit; t++ {
			cur := int(trainData[t])
			target := int(trainData[t+1])

			// Forward logits = baseLogits[cur] + Wout * h_{t-1} + bout
			bRow := cur * V
			maxL := math.Inf(-1)
			for k := 0; k < V; k++ {
				dot := baseLogits[bRow+k] + bout[k]
				wRow := k * D
				for j := 0; j < D; j++ {
					dot += Wout[wRow+j] * h[j]
				}
				logits[k] = dot
				if dot > maxL {
					maxL = dot
				}
			}

			var sumExp float64
			for k := 0; k < V; k++ {
				e := math.Exp(logits[k] - maxL)
				probs[k] = e
				sumExp += e
			}
			invSum := 1.0 / sumExp
			for k := 0; k < V; k++ {
				g := probs[k] * invSum
				if k == target {
					g -= 1.0
				}
				if g > -1e-4 && g < 1e-4 {
					continue
				}
				gBout[k] += g
				wRow := k * D
				for j := 0; j < D; j++ {
					gWout[wRow+j] += g * h[j]
				}
			}

			batchCount++
			if batchCount == batchSize {
				applyBatch(lr, batchCount)
				batchCount = 0
			}

			// Update persistent state h_t = clamp(0.5*h_{t-1} + E[cur], -2, 2) for step t+1
			eRow := cur * D
			for j := 0; j < D; j++ {
				v := 0.5*h[j] + E[eRow+j]
				if v > 2.0 {
					v = 2.0
				} else if v < -2.0 {
					v = -2.0
				}
				h[j] = v
			}
		}
		applyBatch(lr, batchCount)
	}

	// 3. Quantize all trained float64 tensors to exact Q16.16 int32 weights
	eQ16 := make([]int32, V*D)
	for i, v := range E {
		eQ16[i] = QuantizeQ16(v)
	}
	wOutQ16 := make([]int32, V*D)
	for i, v := range Wout {
		wOutQ16[i] = QuantizeQ16(v)
	}
	bOutQ16 := make([]int32, V)
	for i, v := range bout {
		bOutQ16[i] = QuantizeQ16(v)
	}

	// Register layout:
	//   r0: embed[cur] (D)
	//   r1: persistent recurrent state h_{t-1} -> h_t (D)
	//   r2: base bigram logits (256)
	//   r3: recurrent residual logits W_out * h_{t-1} (256)
	//   r4: final output logits (256)
	return &evalvm.Brain{
		Name: name,
		Program: &evalvm.Program{
			VocabSize:    ByteVocabSize,
			RegisterDims: []uint32{cfg.StateDim, cfg.StateDim, ByteVocabSize, ByteVocabSize, ByteVocabSize},
			StateRegs:    []uint16{1},
			OutputReg:    4,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 2, WeightID: 0},     // r2 = Bigram[x_t]
				{Op: evalvm.OpMatVec, Dst: 3, SrcA: 1, WeightID: 2}, // r3 = W_out * h_{t-1}
				{Op: evalvm.OpVecAdd, Dst: 4, SrcA: 2, SrcB: 3},     // r4 = Bigram + Residual
				{Op: evalvm.OpAddBias, Dst: 4, WeightID: 3},         // r4 += b_out
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 1},     // r0 = E[x_t]
				{Op: evalvm.OpScaleShift, Dst: 1, Shift: 1},         // r1 = h_{t-1} >> 1
				{Op: evalvm.OpVecAdd, Dst: 1, SrcA: 1, SrcB: 0},     // r1 = (h_{t-1}>>1) + E[x_t]
				{Op: evalvm.OpClamp, Dst: 1, MinQ16: -2 * evalvm.Scale, MaxQ16: 2 * evalvm.Scale},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: ByteVocabSize, Cols: ByteVocabSize, Format: evalvm.TensorFormatDenseQ16, Values: bigramQ16},
				{Rows: ByteVocabSize, Cols: cfg.StateDim, Format: evalvm.TensorFormatDenseQ16, Values: eQ16},
				{Rows: ByteVocabSize, Cols: cfg.StateDim, Format: evalvm.TensorFormatDenseQ16, Values: wOutQ16},
				{Rows: 1, Cols: ByteVocabSize, Format: evalvm.TensorFormatDenseQ16, Values: bOutQ16},
			},
		},
	}
}
