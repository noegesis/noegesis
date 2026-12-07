package evalvm

import (
	"errors"
	"math/bits"
)

const (
	// BlockSize32 is the canonical SPEC-002 block quantization width (32 lanes).
	BlockSize32 = 32
)

var (
	ErrBadBlockDim = errors.New("evalvm: SPEC-002 inner dimension must be a positive multiple of 32")
)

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
