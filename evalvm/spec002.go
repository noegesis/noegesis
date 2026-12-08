package evalvm

import (
	"errors"
	"math/bits"
	"runtime"
	"sync"
)

const (
	// BlockSize32 is the canonical SPEC-002 block quantization width (32 lanes).
	BlockSize32 = 32
	// Q8BlockWords is the packed int32 word count per Q8Block32 (1 scale + 8 int32 = 36 bytes).
	Q8BlockWords = 9
	// Q4BlockWords is the packed int32 word count per Q4Block32 (1 scale + 4 int32 = 20 bytes).
	Q4BlockWords = 5
)

var (
	ErrBadBlockDim = errors.New("evalvm: SPEC-002 inner dimension must be a positive multiple of 32")
)

// PackQ8Matrix encodes an (rows x innerCols) Q8_B32 matrix into a canonical
// WeightTensor with Rows=rows and Cols=(innerCols/32)*9 for zero-overhead .noe storage.
func PackQ8Matrix(rows, innerCols int, blocks []Q8Block32) (WeightTensor, error) {
	if rows <= 0 || innerCols <= 0 || innerCols%BlockSize32 != 0 {
		return WeightTensor{}, ErrBadBlockDim
	}
	blocksPerRow := innerCols / BlockSize32
	if len(blocks) != rows*blocksPerRow {
		return WeightTensor{}, ErrInvalidWeights
	}
	wordsPerRow := blocksPerRow * Q8BlockWords
	vals := make([]int32, rows*wordsPerRow)
	off := 0
	for _, blk := range blocks {
		vals[off] = blk.ScaleQ16
		off++
		for w := 0; w < 8; w++ {
			b0 := uint32(uint8(blk.Weights[4*w]))
			b1 := uint32(uint8(blk.Weights[4*w+1]))
			b2 := uint32(uint8(blk.Weights[4*w+2]))
			b3 := uint32(uint8(blk.Weights[4*w+3]))
			vals[off] = int32(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
			off++
		}
	}
	return WeightTensor{
		Rows:   uint32(rows),
		Cols:   uint32(wordsPerRow),
		Format: TensorFormatQ8B32,
		Values: vals,
	}, nil
}

// PackQ4Matrix encodes an (rows x innerCols) Q4_B32 matrix into a canonical
// WeightTensor with Rows=rows and Cols=(innerCols/32)*5.
func PackQ4Matrix(rows, innerCols int, blocks []Q4Block32) (WeightTensor, error) {
	if rows <= 0 || innerCols <= 0 || innerCols%BlockSize32 != 0 {
		return WeightTensor{}, ErrBadBlockDim
	}
	blocksPerRow := innerCols / BlockSize32
	if len(blocks) != rows*blocksPerRow {
		return WeightTensor{}, ErrInvalidWeights
	}
	wordsPerRow := blocksPerRow * Q4BlockWords
	vals := make([]int32, rows*wordsPerRow)
	off := 0
	for _, blk := range blocks {
		vals[off] = blk.ScaleQ16
		off++
		for w := 0; w < 4; w++ {
			b0 := uint32(blk.Packed[4*w])
			b1 := uint32(blk.Packed[4*w+1])
			b2 := uint32(blk.Packed[4*w+2])
			b3 := uint32(blk.Packed[4*w+3])
			vals[off] = int32(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
			off++
		}
	}
	return WeightTensor{
		Rows:   uint32(rows),
		Cols:   uint32(wordsPerRow),
		Format: TensorFormatQ4B32,
		Values: vals,
	}, nil
}

const (
	// qMatVecParallelThreshold is the minimum rows*blocks work count before
	// spawning deterministic row-partitioned worker goroutines.
	qMatVecParallelThreshold = 2048
)

func quantizeActivationVectorQ8(x []int32) []Q8Block32 {
	numBlocks := len(x) / BlockSize32
	xBlocks := make([]Q8Block32, numBlocks)
	for b := 0; b < numBlocks; b++ {
		xBlocks[b] = QuantizeActivationBlockQ8(x[b*BlockSize32 : (b+1)*BlockSize32])
	}
	return xBlocks
}

func bdot32Q8PreQuantizedRow(rowWords []int32, xBlocks []Q8Block32) int32 {
	var acc int64
	for b := range xBlocks {
		off := b * Q8BlockWords
		blk := rowWords[off : off+Q8BlockWords]
		wScale := blk[0]
		if wScale == 0 {
			continue
		}
		xb := &xBlocks[b]
		if xb.ScaleQ16 == 0 {
			continue
		}
		xw := &xb.Weights
		var dot int32
		u0 := uint32(blk[1])
		dot += int32(int8(u0))*int32(xw[0]) + int32(int8(u0>>8))*int32(xw[1]) + int32(int8(u0>>16))*int32(xw[2]) + int32(int8(u0>>24))*int32(xw[3])
		u1 := uint32(blk[2])
		dot += int32(int8(u1))*int32(xw[4]) + int32(int8(u1>>8))*int32(xw[5]) + int32(int8(u1>>16))*int32(xw[6]) + int32(int8(u1>>24))*int32(xw[7])
		u2 := uint32(blk[3])
		dot += int32(int8(u2))*int32(xw[8]) + int32(int8(u2>>8))*int32(xw[9]) + int32(int8(u2>>16))*int32(xw[10]) + int32(int8(u2>>24))*int32(xw[11])
		u3 := uint32(blk[4])
		dot += int32(int8(u3))*int32(xw[12]) + int32(int8(u3>>8))*int32(xw[13]) + int32(int8(u3>>16))*int32(xw[14]) + int32(int8(u3>>24))*int32(xw[15])
		u4 := uint32(blk[5])
		dot += int32(int8(u4))*int32(xw[16]) + int32(int8(u4>>8))*int32(xw[17]) + int32(int8(u4>>16))*int32(xw[18]) + int32(int8(u4>>24))*int32(xw[19])
		u5 := uint32(blk[6])
		dot += int32(int8(u5))*int32(xw[20]) + int32(int8(u5>>8))*int32(xw[21]) + int32(int8(u5>>16))*int32(xw[22]) + int32(int8(u5>>24))*int32(xw[23])
		u6 := uint32(blk[7])
		dot += int32(int8(u6))*int32(xw[24]) + int32(int8(u6>>8))*int32(xw[25]) + int32(int8(u6>>16))*int32(xw[26]) + int32(int8(u6>>24))*int32(xw[27])
		u7 := uint32(blk[8])
		dot += int32(int8(u7))*int32(xw[28]) + int32(int8(u7>>8))*int32(xw[29]) + int32(int8(u7>>16))*int32(xw[30]) + int32(int8(u7>>24))*int32(xw[31])
		combinedScale := (int64(wScale) * int64(xb.ScaleQ16)) >> FracBits
		acc += (int64(dot) * combinedScale) >> 14
	}
	return Sat32(acc)
}

func bdot32Q4PreQuantizedRow(rowWords []int32, xBlocks []Q8Block32) int32 {
	var acc int64
	for b := range xBlocks {
		off := b * Q4BlockWords
		blk := rowWords[off : off+Q4BlockWords]
		wScale := blk[0]
		if wScale == 0 {
			continue
		}
		xb := &xBlocks[b]
		if xb.ScaleQ16 == 0 {
			continue
		}
		xw := &xb.Weights
		var dot int32
		for w := 0; w < 4; w++ {
			u := uint32(blk[1+w])
			base := 8 * w
			p0 := uint8(u)
			dot += int32(int8(p0&0x0F)<<4>>4)*int32(xw[base]) + int32(int8(p0)>>4)*int32(xw[base+1])
			p1 := uint8(u >> 8)
			dot += int32(int8(p1&0x0F)<<4>>4)*int32(xw[base+2]) + int32(int8(p1)>>4)*int32(xw[base+3])
			p2 := uint8(u >> 16)
			dot += int32(int8(p2&0x0F)<<4>>4)*int32(xw[base+4]) + int32(int8(p2)>>4)*int32(xw[base+5])
			p3 := uint8(u >> 24)
			dot += int32(int8(p3&0x0F)<<4>>4)*int32(xw[base+6]) + int32(int8(p3)>>4)*int32(xw[base+7])
		}
		combinedScale := (int64(wScale) * int64(xb.ScaleQ16)) >> FracBits
		acc += (int64(dot) * combinedScale) >> 10
	}
	return Sat32(acc)
}

func bdot32Q8PackedRow(rowWords []int32, x []int32) int32 {
	return bdot32Q8PreQuantizedRow(rowWords, quantizeActivationVectorQ8(x))
}

func bdot32Q4PackedRow(rowWords []int32, x []int32) int32 {
	return bdot32Q4PreQuantizedRow(rowWords, quantizeActivationVectorQ8(x))
}

func qMatVecWorkers(rows, numBlocks int) int {
	workers := runtime.GOMAXPROCS(0)
	if workers <= 1 || rows < 8 || rows*numBlocks < qMatVecParallelThreshold {
		return 1
	}
	if maxW := rows / 4; workers > maxW {
		workers = maxW
	}
	// Cap worker count by compute volume (~2048 block-dots per worker) so small hidden
	// projections avoid spawning 36 goroutines for 5us of arithmetic.
	if volW := (rows * numBlocks) / 2048; volW < 2 {
		return 2
	} else if workers > volW {
		workers = volW
	}
	return workers
}

// QMatVecQ8Packed computes dst[r] = BDot32Q8(W[r], x) for all rows r in [0, rows).
// Activation quantization happens once per call, and large matrices are partitioned
// into disjoint row slices across GOMAXPROCS workers while preserving exact
// bit-for-bit identity with single-threaded execution.
func QMatVecQ8Packed(dst, wVals []int32, rows, rowWords int, x []int32) {
	xBlocks := quantizeActivationVectorQ8(x)
	workers := qMatVecWorkers(rows, len(xBlocks))
	if workers <= 1 {
		for r := 0; r < rows; r++ {
			off := r * rowWords
			dst[r] = bdot32Q8PreQuantizedRow(wVals[off:off+rowWords], xBlocks)
		}
		return
	}
	var wg sync.WaitGroup
	wg.Add(workers - 1)
	for w := 0; w < workers-1; w++ {
		start := (w * rows) / workers
		end := ((w + 1) * rows) / workers
		go func(s, e int) {
			defer wg.Done()
			for r := s; r < e; r++ {
				off := r * rowWords
				dst[r] = bdot32Q8PreQuantizedRow(wVals[off:off+rowWords], xBlocks)
			}
		}(start, end)
	}
	// Execute the final slice directly on the caller goroutine
	for r := ((workers - 1) * rows) / workers; r < rows; r++ {
		off := r * rowWords
		dst[r] = bdot32Q8PreQuantizedRow(wVals[off:off+rowWords], xBlocks)
	}
	wg.Wait()
}

// QMatVecQ4Packed computes dst[r] = BDot32Q4(W[r], x) for all rows r in [0, rows).
// Activation quantization happens once per call, and large matrices are partitioned
// into disjoint row slices across GOMAXPROCS workers while preserving exact
// bit-for-bit identity with single-threaded execution.
func QMatVecQ4Packed(dst, wVals []int32, rows, rowWords int, x []int32) {
	xBlocks := quantizeActivationVectorQ8(x)
	workers := qMatVecWorkers(rows, len(xBlocks))
	if workers <= 1 {
		for r := 0; r < rows; r++ {
			off := r * rowWords
			dst[r] = bdot32Q4PreQuantizedRow(wVals[off:off+rowWords], xBlocks)
		}
		return
	}
	var wg sync.WaitGroup
	wg.Add(workers - 1)
	for w := 0; w < workers-1; w++ {
		start := (w * rows) / workers
		end := ((w + 1) * rows) / workers
		go func(s, e int) {
			defer wg.Done()
			for r := s; r < e; r++ {
				off := r * rowWords
				dst[r] = bdot32Q4PreQuantizedRow(wVals[off:off+rowWords], xBlocks)
			}
		}(start, end)
	}
	for r := ((workers - 1) * rows) / workers; r < rows; r++ {
		off := r * rowWords
		dst[r] = bdot32Q4PreQuantizedRow(wVals[off:off+rowWords], xBlocks)
	}
	wg.Wait()
}

// Q8Block32 holds 32 symmetric int8 weights [-127, 127] sharing one Q16.16 scale.
// Canonical footprint: 36 bytes / 32 params (1.125 bytes/param).
type Q8Block32 struct {
	ScaleQ16 int32
	Weights  [BlockSize32]int8
}

// Q4Block32 holds 32 packed signed 4-bit weights [-8, +7] sharing one Q16.16 scale.
// Canonical footprint: 20 bytes / 32 params (0.625 bytes/param).
type Q4Block32 struct {
	ScaleQ16 int32
	Packed   [BlockSize32 / 2]uint8
}

// PackQ4Block32 encodes 32 signed 4-bit integers (clamped to [-8, 7]) into a Q4Block32.
func PackQ4Block32(scaleQ16 int32, vals [BlockSize32]int8) Q4Block32 {
	var blk Q4Block32
	blk.ScaleQ16 = scaleQ16
	for i := 0; i < BlockSize32/2; i++ {
		lo := clampInt8(vals[2*i], -8, 7)
		hi := clampInt8(vals[2*i+1], -8, 7)
		blk.Packed[i] = uint8(lo&0x0F) | (uint8(hi&0x0F) << 4)
	}
	return blk
}

// UnpackQ4Block32 decodes 32 signed 4-bit integers [-8, 7] from a Q4Block32.
func UnpackQ4Block32(blk Q4Block32) [BlockSize32]int8 {
	var out [BlockSize32]int8
	for i := 0; i < BlockSize32/2; i++ {
		p := blk.Packed[i]
		lo := int8(p&0x0F) << 4 >> 4 // sign-extend 4-bit two's complement
		hi := int8(p) >> 4
		out[2*i] = lo
		out[2*i+1] = hi
	}
	return out
}

func clampInt8(v, lo, hi int8) int8 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// QuantizeActivationBlockQ8 deterministically quantizes 32 Q16.16 activations
// into a Q8Block32 per SPEC-002 section 2.3 (zero floating-point).
func QuantizeActivationBlockQ8(x []int32) Q8Block32 {
	var amax int64
	for i := 0; i < BlockSize32; i++ {
		v := int64(x[i])
		if v < 0 {
			v = -v
		}
		if v > amax {
			amax = v
		}
	}
	var out Q8Block32
	if amax == 0 {
		return out
	}
	out.ScaleQ16 = Sat32((amax + 126) / 127)
	for i := 0; i < BlockSize32; i++ {
		q := (int64(x[i]) * 127) / amax
		if q > 127 {
			q = 127
		} else if q < -127 {
			q = -127
		}
		out.Weights[i] = int8(q)
	}
	return out
}

// BDot32Q8 computes the exact hardware-associative block-quantized dot product
// between a row of Q8Block32 weights and a Q16.16 activation vector x.
func BDot32Q8(wBlocks []Q8Block32, x []int32) (int32, error) {
	if len(wBlocks) == 0 || len(x) != len(wBlocks)*BlockSize32 {
		return 0, ErrBadBlockDim
	}
	var acc int64
	for b := 0; b < len(wBlocks); b++ {
		xb := QuantizeActivationBlockQ8(x[b*BlockSize32 : (b+1)*BlockSize32])
		if xb.ScaleQ16 == 0 || wBlocks[b].ScaleQ16 == 0 {
			continue
		}
		// Exact non-overflowing int32 inner product (max magnitude 516,128 << 2^31)
		var dot int32
		for j := 0; j < BlockSize32; j++ {
			dot += int32(wBlocks[b].Weights[j]) * int32(xb.Weights[j])
		}
		combinedScale := (int64(wBlocks[b].ScaleQ16) * int64(xb.ScaleQ16)) >> FracBits
		term := (int64(dot) * combinedScale) >> 14
		acc += term
	}
	return Sat32(acc), nil
}

// BDot32Q4 computes the exact hardware-associative block-quantized dot product
// between a row of packed Q4Block32 weights and a Q16.16 activation vector x.
func BDot32Q4(wBlocks []Q4Block32, x []int32) (int32, error) {
	if len(wBlocks) == 0 || len(x) != len(wBlocks)*BlockSize32 {
		return 0, ErrBadBlockDim
	}
	var acc int64
	for b := 0; b < len(wBlocks); b++ {
		xb := QuantizeActivationBlockQ8(x[b*BlockSize32 : (b+1)*BlockSize32])
		if xb.ScaleQ16 == 0 || wBlocks[b].ScaleQ16 == 0 {
			continue
		}
		wq := UnpackQ4Block32(wBlocks[b])
		var dot int32
		for j := 0; j < BlockSize32; j++ {
			dot += int32(wq[j]) * int32(xb.Weights[j])
		}
		combinedScale := (int64(wBlocks[b].ScaleQ16) * int64(xb.ScaleQ16)) >> FracBits
		term := (int64(dot) * combinedScale) >> 10
		acc += term
	}
	return Sat32(acc), nil
}

// ISqrt64 computes the exact bit-identical integer floor square root floor(sqrt(n))
// for any uint64 using pure integer bit-by-bit / Newton iteration (zero floats).
func ISqrt64(n uint64) uint64 {
	if n < 2 {
		return n
	}
	// Initial overestimate at 2^(ceil(bitlen/2))
	shift := uint((bits.Len64(n) + 1) / 2)
	x := uint64(1) << shift
	for {
		y := (x + n/x) >> 1
		if y >= x {
			return x
		}
		x = y
	}
}

// RMSNormQ16 applies pure-integer deterministic RMSNorm per SPEC-002 Op 0x12:
//
//	rms = sqrt(mean(x_i^2) + eps)
//	y_i = qmul(gain_i, (x_i << 16) / rms)
func RMSNormQ16(x []int32, gain []int32, epsQ16 int32) ([]int32, error) {
	if len(x) == 0 || len(x) != len(gain) {
		return nil, ErrInvalidProgram
	}
	var sumSq uint64
	for _, v := range x {
		// (v * v) >> 16 in Q16.16 non-negative uint64
		av := int64(v)
		sq := uint64((av * av) >> FracBits)
		sumSq += sq
	}
	meanSqQ16 := sumSq / uint64(len(x))
	if epsQ16 > 0 {
		meanSqQ16 += uint64(epsQ16)
	}
	if meanSqQ16 == 0 {
		meanSqQ16 = 1
	}
	// sqrt(meanSqQ16 * 2^16) = rms in Q16.16
	rmsQ16 := int64(ISqrt64(meanSqQ16 << FracBits))
	if rmsQ16 == 0 {
		rmsQ16 = 1
	}
	out := make([]int32, len(x))
	for i, v := range x {
		norm := (int64(v) << FracBits) / rmsQ16
		out[i] = QMul(gain[i], Sat32(norm))
	}
	return out, nil
}

// SSMScanStep executes one pure-integer gated state-space update per SPEC-002 Op 0x18:
//
//	h_next[i] = QAdd(QMul(decay[i], hPrev[i]), QMul(inGate[i], x[i]))
func SSMScanStep(hPrev, decay, inGate, x []int32) ([]int32, error) {
	d := len(hPrev)
	if d == 0 || len(decay) != d || len(inGate) != d || len(x) != d {
		return nil, ErrInvalidProgram
	}
	out := make([]int32, d)
	for i := 0; i < d; i++ {
		out[i] = QAdd(QMul(decay[i], hPrev[i]), QMul(inGate[i], x[i]))
	}
	return out, nil
}

// SiLUQ16 computes exact pure-integer SiLU(x) = x / (1 + exp(-x)) using SPEC-001
// ExpQ16 across the full int32 domain (zero floats, zero lookup table bloat).
func SiLUQ16(x int32) int32 {
	if x >= 0 {
		eNeg := int64(ExpQ16(-int64(x)))
		sigQ16 := (Scale64 << FracBits) / (Scale64 + eNeg)
		return QMul(x, Sat32(sigQ16))
	}
	ePos := int64(ExpQ16(int64(x)))
	sigQ16 := (ePos << FracBits) / (Scale64 + ePos)
	return QMul(x, Sat32(sigQ16))
}

// ApplyRoPEQ16 applies rotary position phase pairs (x[2k], x[2k+1]) using a
// canonical interleaved Q16.16 [cos_0, sin_0, cos_1, sin_1, ...] row at pos.
func ApplyRoPEQ16(dst, src, cosSinRow []int32) {
	for i := 0; i+1 < len(src); i += 2 {
		c := cosSinRow[i]
		s := cosSinRow[i+1]
		x0 := src[i]
		x1 := src[i+1]
		dst[i] = QSub(QMul(x0, c), QMul(x1, s))
		dst[i+1] = QAdd(QMul(x0, s), QMul(x1, c))
	}
}

// AttnScratch holds reusable per-evaluation buffers for CausalAttnMultiHeadQ16,
// avoiding per-step, per-head slice allocations. Each head operates on disjoint
// sub-slices so concurrent multi-head execution remains race-free.
type AttnScratch struct {
	scores  []int32
	weights []int64
	acc     []int64
}

func newAttnScratch(p *Program) *AttnScratch {
	var maxAct, maxD int
	for _, inst := range p.Instructions {
		if inst.Op != OpCausalAttnQ16 {
			continue
		}
		d := int(p.RegisterDims[inst.SrcA])
		if d <= 0 {
			continue
		}
		kLen := int(p.RegisterDims[inst.SrcB])
		capSlots := kLen / d
		if capSlots <= 0 {
			continue
		}
		numHeads := int(inst.Shift)
		if numHeads <= 1 || d%numHeads != 0 {
			numHeads = 1
		}
		if need := numHeads * capSlots; need > maxAct {
			maxAct = need
		}
		if d > maxD {
			maxD = d
		}
	}
	if maxAct == 0 {
		return nil
	}
	return &AttnScratch{
		scores:  make([]int32, 0, maxAct),
		weights: make([]int64, 0, maxAct),
		acc:     make([]int64, 0, maxD),
	}
}

func (s *AttnScratch) ensure(numHeads, active, d int) {
	needAct := numHeads * active
	if cap(s.scores) < needAct {
		s.scores = make([]int32, needAct)
	} else {
		s.scores = s.scores[:needAct]
	}
	if cap(s.weights) < needAct {
		s.weights = make([]int64, needAct)
	} else {
		s.weights = s.weights[:needAct]
	}
	if cap(s.acc) < d {
		s.acc = make([]int64, d)
	} else {
		s.acc = s.acc[:d]
	}
}

// CausalAttnQ16 computes deterministic pure-integer single-head scaled dot-product
// causal attention over persistent KV ring buffers (kRing, vRing) at chronological stepPos.
func CausalAttnQ16(out, q, kRing, vRing []int32, stepPos uint64, invSqrtDQ16 int32) {
	causalAttnMultiHeadQ16WithScratch(out, q, kRing, vRing, stepPos, invSqrtDQ16, 1, nil)
}

// CausalAttnMultiHeadQ16 computes deterministic pure-integer multi-head scaled
// dot-product causal attention over persistent KV ring buffers (kRing, vRing) at
// chronological stepPos. When numHeads <= 1 it executes exact single-head attention.
func CausalAttnMultiHeadQ16(out, q, kRing, vRing []int32, stepPos uint64, invSqrtHeadDQ16 int32, numHeads int) {
	causalAttnMultiHeadQ16WithScratch(out, q, kRing, vRing, stepPos, invSqrtHeadDQ16, numHeads, nil)
}

func causalAttnRunHead(out, q, kRing, vRing []int32, scratch *AttnScratch, d, headDim, act int, active, startSlot, capSlots uint64, invSqrtHeadDQ16 int32, h int) {
	hOff := h * headDim
	qHead := q[hOff : hOff+headDim]
	sOff := h * act
	scores := scratch.scores[sOff : sOff+act]
	weights := scratch.weights[sOff : sOff+act]
	var maxScore int32
	for p := uint64(0); p < active; p++ {
		slot := (startSlot + p) % capSlots
		kSlice := kRing[int(slot)*d+hOff : int(slot)*d+hOff+headDim]
		var dotAcc int64
		for j := 0; j < headDim; j++ {
			dotAcc += int64(qHead[j]) * int64(kSlice[j])
		}
		dotQ16 := Sat32(dotAcc >> FracBits)
		sc := QMul(dotQ16, invSqrtHeadDQ16)
		scores[p] = sc
		if p == 0 || sc > maxScore {
			maxScore = sc
		}
	}

	var sumW int64
	for p := uint64(0); p < active; p++ {
		w := int64(ExpQ16(int64(scores[p]) - int64(maxScore)))
		weights[p] = w
		sumW += w
	}
	if sumW == 0 {
		sumW = 1
	}

	// Cache-contiguous V accumulation (outer p, inner j): bit-identical int64 sum with zero stride misses
	acc := scratch.acc[hOff : hOff+headDim]
	clear(acc)
	for p := uint64(0); p < active; p++ {
		w := weights[p]
		if w == 0 {
			continue
		}
		slot := (startSlot + p) % capSlots
		vSlice := vRing[int(slot)*d+hOff : int(slot)*d+hOff+headDim]
		for j := 0; j < headDim; j++ {
			acc[j] += w * int64(vSlice[j])
		}
	}
	outHead := out[hOff : hOff+headDim]
	for j := 0; j < headDim; j++ {
		outHead[j] = Sat32(acc[j] / sumW)
	}
}

func causalAttnRunMultiHeadParallel(out, q, kRing, vRing []int32, scratch *AttnScratch, numHeads, d, headDim, act int, active, startSlot, capSlots uint64, invSqrtHeadDQ16 int32) {
	var wg sync.WaitGroup
	wg.Add(numHeads - 1)
	for h := 0; h < numHeads-1; h++ {
		go func(head int) {
			defer wg.Done()
			causalAttnRunHead(out, q, kRing, vRing, scratch, d, headDim, act, active, startSlot, capSlots, invSqrtHeadDQ16, head)
		}(h)
	}
	causalAttnRunHead(out, q, kRing, vRing, scratch, d, headDim, act, active, startSlot, capSlots, invSqrtHeadDQ16, numHeads-1)
	wg.Wait()
}

func causalAttnMultiHeadQ16WithScratch(out, q, kRing, vRing []int32, stepPos uint64, invSqrtHeadDQ16 int32, numHeads int, scratch *AttnScratch) {
	d := len(q)
	if d == 0 || len(out) < d || len(kRing) < d || len(vRing) < d {
		return
	}
	if numHeads <= 1 || d%numHeads != 0 {
		numHeads = 1
	}
	headDim := d / numHeads
	capSlots := uint64(len(kRing) / d)
	active := stepPos + 1
	if active > capSlots {
		active = capSlots
	}

	// Chronological start slot inside the ring buffer
	startSlot := uint64(0)
	if stepPos >= capSlots {
		startSlot = (stepPos + 1) % capSlots
	}

	act := int(active)
	if scratch == nil {
		scratch = &AttnScratch{}
	}
	scratch.ensure(numHeads, act, d)

	if numHeads > 1 && active >= 32 && runtime.GOMAXPROCS(0) > 1 {
		causalAttnRunMultiHeadParallel(out, q, kRing, vRing, scratch, numHeads, d, headDim, act, active, startSlot, capSlots, invSqrtHeadDQ16)
	} else {
		for h := 0; h < numHeads; h++ {
			causalAttnRunHead(out, q, kRing, vRing, scratch, d, headDim, act, active, startSlot, capSlots, invSqrtHeadDQ16, h)
		}
	}
}

// TopKRouteQ16 implements deterministic sparse MoE routing (SPEC-002 Op 0x19):
// selects the top-K experts (ties broken strictly by lowest index), applies
// pure-integer ExpQ16 softmax over ONLY the top-K logits, and zeroes all others.
func TopKRouteQ16(dst, logits []int32, k int) {
	e := len(logits)
	clear(dst)
	if k <= 0 || e == 0 {
		return
	}
	if k > e {
		k = e
	}

	selected := make([]int, 0, k)
	used := make([]bool, e)
	for n := 0; n < k; n++ {
		best := -1
		for i := 0; i < e; i++ {
			if used[i] {
				continue
			}
			// Strict > preserves lowest index on ties
			if best == -1 || logits[i] > logits[best] {
				best = i
			}
		}
		used[best] = true
		selected = append(selected, best)
	}

	maxL := logits[selected[0]]
	exps := make([]int64, k)
	var sumE int64
	for i, idx := range selected {
		ev := int64(ExpQ16(int64(logits[idx]) - int64(maxL)))
		exps[i] = ev
		sumE += ev
	}
	if sumE == 0 {
		sumE = 1
	}
	for i, idx := range selected {
		dst[idx] = Sat32((exps[i] << FracBits) / sumE)
	}
}
