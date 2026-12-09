// Package evalvm implements SPEC-001: Noegesis Pure-Integer Deterministic
// Evaluation VM. No IEEE-754 floating-point types or transcendental math
// libraries are permitted anywhere in this package.
package evalvm

import (
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// FracBits is the number of fractional bits in Q16.16 fixed-point numbers.
	FracBits = 16
	// Scale is 1.0 in Q16.16 (2^16 = 65536).
	Scale int32 = 1 << FracBits
	// Scale64 is 1.0 in Q16.16 as int64.
	Scale64 int64 = 1 << FracBits

	// MinInt32 and MaxInt32 define int32 saturation bounds without importing math.
	MinInt32 int64 = -1 << 31
	MaxInt32 int64 = (1 << 31) - 1

	// LN2Q16 = floor(65536 * ln(2)) = 45426.
	LN2Q16 int64 = 45426
	// InvLN2Q16 = floor(65536 / ln(2)) = 94548.
	InvLN2Q16 int64 = 94548
	// MinExpInputQ16 = -16.0 in Q16.16; inputs <= this threshold return 0.
	MinExpInputQ16 int64 = -16 * Scale64

	// MicroNatsPerNat scales natural-log nats to integer micro-nats (1 nat = 1,000,000).
	MicroNatsPerNat int64 = 1_000_000
)

const (
	ErrEmptyLogits       = ncrypto.SentinelError("evalvm: empty logit vector")
	ErrTargetOutOfRange  = ncrypto.SentinelError("evalvm: target token out of vocabulary range")
	ErrInvalidLnArgument = ncrypto.SentinelError("evalvm: ln_q16 argument must be >= 65536")
)

// Sat32 clamps a signed 64-bit integer to the int32 range [-2^31, 2^31-1].
func Sat32(v int64) int32 {
	if v > MaxInt32 {
		return int32(MaxInt32)
	}
	if v < MinInt32 {
		return int32(MinInt32)
	}
	return int32(v)
}

// QMul computes saturating Q16.16 multiplication using arithmetic right shift
// (floor toward -infinity) on the intermediate Q32.32 product.
func QMul(a, b int32) int32 {
	return Sat32((int64(a) * int64(b)) >> FracBits)
}

// QAdd computes saturating Q16.16 addition.
func QAdd(a, b int32) int32 {
	return Sat32(int64(a) + int64(b))
}

// QSub computes saturating Q16.16 subtraction.
func QSub(a, b int32) int32 {
	return Sat32(int64(a) - int64(b))
}

// ExpQ16 computes e^(d / 65536) in Q16.16 for d <= 0 per SPEC-001 section 5.1.
// Inputs > 0 are clamped to 0 (returning Scale = 65536).
func ExpQ16(d int64) int32 {
	if d >= 0 {
		return Scale
	}
	if d <= MinExpInputQ16 {
		return 0
	}

	negD := -d // in (0, 16*65536)
	q := negD / LN2Q16
	r := negD - q*LN2Q16 // in [0, LN2Q16)

	// Degree-5 Horner polynomial for exp(-u) where u = r / 65536 in [0, ln 2):
	// p(u) = 1 - u*(1 - (u/2)*(1 - (u/3)*(1 - (u/4)*(1 - u/5))))
	acc := Scale64
	acc = Scale64 - (((r * acc) >> FracBits) / 5)
	acc = Scale64 - (((r * acc) >> FracBits) / 4)
	acc = Scale64 - (((r * acc) >> FracBits) / 3)
	acc = Scale64 - (((r * acc) >> FracBits) / 2)
	acc = Scale64 - ((r * acc) >> FracBits)

	if acc < 0 {
		return 0
	}
	if q >= 63 {
		return 0
	}
	res := acc >> uint(q)
	if res > Scale64 {
		return Scale
	}
	return int32(res)
}

// LnQ16 computes ln(s / 65536) in Q16.16 for s >= 65536 per SPEC-001 section 5.2.
func LnQ16(s int64) (int64, error) {
	if s < Scale64 {
		return 0, ErrInvalidLnArgument
	}
	// m = floor(log2(s)) - 16 >= 0
	m := bits.Len64(uint64(s)) - 17
	x := s >> uint(m) // normalized mantissa in [65536, 131071]

	// t = ((x - 65536) << 16) / (x + 65536) in [0, 21845]
	t := ((x - Scale64) << FracBits) / (x + Scale64)
	t2 := (t * t) >> FracBits
	t3 := (t2 * t) >> FracBits
	t5 := (t3 * t2) >> FracBits
	t7 := (t5 * t2) >> FracBits

	lnNorm := 2 * (t + t3/3 + t5/5 + t7/7)
	return int64(m)*LN2Q16 + lnNorm, nil
}

// CrossEntropyMicroNats computes pure-integer cross-entropy loss in micro-nats
// (1 nat = 1,000,000 micro-nats) for Q16.16 logits and ground-truth target token.
func CrossEntropyMicroNats(logits []int32, target uint32) (int64, error) {
	if len(logits) == 0 {
		return 0, ErrEmptyLogits
	}
	if int(target) >= len(logits) {
		return 0, ErrTargetOutOfRange
	}

	zMax := logits[0]
	for i := 1; i < len(logits); i++ {
		if logits[i] > zMax {
			zMax = logits[i]
		}
	}

	var sumExp int64
	for i := 0; i < len(logits); i++ {
		diff := int64(logits[i]) - int64(zMax) // <= 0, no int32 overflow
		sumExp += int64(ExpQ16(diff))
	}

	logSumExp, err := LnQ16(sumExp)
	if err != nil {
		return 0, err
	}

	targetDiff := int64(logits[target]) - int64(zMax) // <= 0
	lossQ16 := logSumExp - targetDiff                 // >= 0
	if lossQ16 < 0 {
		lossQ16 = 0
	}

	return (lossQ16 * MicroNatsPerNat) >> FracBits, nil
}
