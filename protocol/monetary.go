// Package protocol implements Noegesis's seven-stage evolutionary epoch state
// machine, post-quantum account ledger, optimistic bisection fraud challenge,
// and breakthrough-gated elastic issuance & deflation rules (SPEC-005).
package protocol

import (
	"encoding/binary"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	// DomainNichePolicy is the canonical hash domain for NichePolicy.PolicyHash().
	DomainNichePolicy = "noegesis/v1/niche-policy"
	// NoetsPerNOE is the smallest indivisible unit: 1 NOE = 10^8 noets.
	NoetsPerNOE uint64 = 100_000_000

	// MaxSupplyNOE is the hard asymptotic cap: 21,000,000 NOE.
	MaxSupplyNOE uint64 = 21_000_000

	// MaxSupplyNoets = 2.1 * 10^15 noets.
	MaxSupplyNoets uint64 = MaxSupplyNOE * NoetsPerNOE

	// DefaultAlphaDenom sets alpha = 1/256 (~0.390625%) reserve release per epoch.
	DefaultAlphaDenom uint64 = 256

	// BasisPoints is 100.00% = 10,000 bps.
	BasisPoints uint64 = 10_000

	// SlashBurnBps is 50% permanently burned on every bond slash.
	SlashBurnBps uint64 = 5_000

	// SPEC-005 §2.4 Q48 fixed-point constants (2^48 = 1.0), derived to 60+ digits:
	//   LambdaQ48[tier] = floor(-ln(1 - w_bps/(256*10000)) * 2^48)
	//   GHalfQ48        = floor((1 - e^-0.5) * 2^48)
	Q48Bits           = 48
	Q48Scale          = uint64(1) << Q48Bits
	Q48Half           = uint64(1) << (Q48Bits - 1)
	LambdaQ48Edge     = uint64(275012212117)    // w_bps = 2500 (Edge)
	LambdaQ48Desktop  = uint64(385092376488)    // w_bps = 3500 (Desktop)
	LambdaQ48Flagship = uint64(440148606827)    // w_bps = 4000 (Flagship)
	GHalfQ48          = uint64(110751773393743) // floor((1 - e^-0.5) * 2^48)
	MaxHalfSteps      = uint64(64)
)

// NichePolicy defines the economic and verification parameters for one compute niche.
type NichePolicy struct {
	Tier                      evalvm.TierLimits
	WeightBps                 uint64 // Allocation share w_c in basis points (e.g. 2500 = 25%)
	AlphaDenom                uint64 // Reserve release rate denominator (256 => alpha = 1/256)
	RMinQ16                   int64  // SPEC-005 §2.3: minimum log-relative gain r_q16 to mint
	RUnitQ16                  int64  // SPEC-005 §2.3: log-relative gain worth 1 standard release
	SignificanceBatchBytes    int    // SPEC-005 §3: batch size B in bytes (default 4096)
	SignificanceMinBatches    int    // SPEC-005 §3: minimum batch count n_b (default 32 => 128 KiB)
	SignificanceZ             int64  // SPEC-005 §3: Z multiplier for mean - Z*se >= 0 (default 3)
	CanarySpamMarginMicroNats int64  // Canary loss > baseline + margin triggers instant spam slash
	MinBondNoets              uint64 // Minimum anti-spam submission bond B_min
	ChallengeBondNoets        uint64 // Bond required to initiate a bisection fraud challenge
	NonRevealPenaltyBps       uint64 // Bond fraction slashed if committed miner fails to reveal
}

// DefaultEdgePolicy returns the canonical Edge niche policy aligned with SPEC-005
// (normative target for noegesis-mainnet-1 and Phase D Edge-only public testnet).
func DefaultEdgePolicy() NichePolicy {
	return NichePolicy{
		Tier:                      evalvm.TierEdge(),
		WeightBps:                 2_500, // 25%
		AlphaDenom:                DefaultAlphaDenom,
		RMinQ16:                   RMinQ16,
		RUnitQ16:                  RUnitQ16,
		SignificanceBatchBytes:    SignificanceBatchBytes,
		SignificanceMinBatches:    SignificanceMinBatches,
		SignificanceZ:             SignificanceZ,
		CanarySpamMarginMicroNats: 50_000, // 0.05 nats worse than baseline => spam
		MinBondNoets:              BondFloorNoets,
		ChallengeBondNoets:        50 * NoetsPerNOE,
		NonRevealPenaltyBps:       5_000, // 50% griefing penalty
	}
}

// InterimDevnetDesktopPolicy returns the v0.9 engineering transition policy used
// by local devnet (noegesis-devnet-1), the legacy v0.9 testnet (noegesis-testnet-1),
// and offline noegesis-miner simulations while exam payloads remain 1,536–2,048 B
// (prior to Phase B SPEC-004 128–512 KiB exams).
//
// WARNING: 64-byte batches are shorter than typical byte autocorrelation spans,
// so Z=3 on 64 B × 16 underestimates true standard error. This profile is for
// engineering pipeline testing only and MUST NEVER be used for mainnet issuance.
func InterimDevnetDesktopPolicy() NichePolicy {
	return NichePolicy{
		Tier:                      evalvm.TierDesktop(),
		WeightBps:                 3_500, // 35% Desktop niche share
		AlphaDenom:                DefaultAlphaDenom,
		RMinQ16:                   RMinQ16,
		RUnitQ16:                  RUnitQ16,
		SignificanceBatchBytes:    64, // Interim v0.9 1,536 B exam -> 24 batches
		SignificanceMinBatches:    16,
		SignificanceZ:             SignificanceZ,
		CanarySpamMarginMicroNats: 150_000,
		MinBondNoets:              BondFloorNoets,
		ChallengeBondNoets:        50 * NoetsPerNOE,
		NonRevealPenaltyBps:       5_000,
	}
}

// PolicyForNetwork is the single source of truth mapping a canonical NetworkID
// to its deterministic NichePolicy (committed into GenesisHash via PolicyHash).
func PolicyForNetwork(networkID string) (NichePolicy, bool) {
	switch networkID {
	case "noegesis-mainnet-1":
		return DefaultEdgePolicy(), true
	case "noegesis-testnet-1", "noegesis-devnet-1":
		return InterimDevnetDesktopPolicy(), true
	default:
		return NichePolicy{}, false
	}
}

// PolicyHash computes the canonical 32-byte domain-separated SHA-256 commitment
// over every field of NichePolicy and TierLimits. Committed into StateRoot /
// GenesisHash and verified on P2P MsgHello so parameter drift fails fast at
// handshake rather than surfacing as a late StateRoot divergence.
func (p NichePolicy) PolicyHash() ncrypto.Hash {
	buf := make([]byte, 0, 128+len(p.Tier.Name))
	buf = binary.BigEndian.AppendUint32(buf, p.Tier.TierID)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.Tier.Name)))
	buf = append(buf, []byte(p.Tier.Name)...)
	buf = binary.BigEndian.AppendUint64(buf, p.Tier.MaxMemoryBytes)
	buf = binary.BigEndian.AppendUint64(buf, p.Tier.MaxGasPerToken)
	buf = binary.BigEndian.AppendUint32(buf, p.Tier.MaxProgramOps)
	buf = binary.BigEndian.AppendUint64(buf, p.WeightBps)
	buf = binary.BigEndian.AppendUint64(buf, p.AlphaDenom)
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.RMinQ16))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.RUnitQ16))
	buf = binary.BigEndian.AppendUint32(buf, uint32(p.SignificanceBatchBytes))
	buf = binary.BigEndian.AppendUint32(buf, uint32(p.SignificanceMinBatches))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.SignificanceZ))
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.CanarySpamMarginMicroNats))
	buf = binary.BigEndian.AppendUint64(buf, p.MinBondNoets)
	buf = binary.BigEndian.AppendUint64(buf, p.ChallengeBondNoets)
	buf = binary.BigEndian.AppendUint64(buf, p.NonRevealPenaltyBps)
	return ncrypto.DomainHash(DomainNichePolicy, buf)
}

// ComputeLogRelativeGainQ16 computes r_q16 = ln_q16(floor((L_base << 16) / L_new))
// strictly in pure integer arithmetic per SPEC-005 §2.2 using evalvm.LnQ16.
// Returns 0 whenever L_new <= 0 or L_base <= L_new.
func ComputeLogRelativeGainQ16(lBase, lNew int64) (int64, error) {
	if lNew <= 0 || lBase <= lNew {
		return 0, nil
	}
	uBase := uint64(lBase)
	uNew := uint64(lNew)
	// 128-bit (uBase << 16) / uNew so large L_base never overflows uint64.
	hi := uBase >> 48
	lo := uBase << 16
	const maxInt64U = uint64(1<<63 - 1)
	var ratioQ16 uint64
	if hi >= uNew {
		ratioQ16 = maxInt64U
	} else {
		ratioQ16, _ = bits.Div64(hi, lo, uNew)
		if ratioQ16 > maxInt64U {
			ratioQ16 = maxInt64U
		}
	}
	if ratioQ16 < uint64(evalvm.Scale64) {
		return 0, nil
	}
	return evalvm.LnQ16(int64(ratioQ16))
}

func tierLambdaQ48(tierID uint32) (uint64, bool) {
	switch tierID {
	case evalvm.TierEdge().TierID:
		return LambdaQ48Edge, true
	case evalvm.TierDesktop().TierID:
		return LambdaQ48Desktop, true
	case evalvm.TierFlagship().TierID:
		return LambdaQ48Flagship, true
	default:
		return 0, false
	}
}

// mulShift48 computes floor((a * b) / 2^48) using exact 128-bit multiplication.
func mulShift48(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	return (hi << 16) | (lo >> 48)
}

// taylor1mExpQ48 computes 1 - exp(-rem / 2^48) in Q48 for rem in [0, 2^47)
// via the degree-14 alternating Taylor series per SPEC-005 §2.4, truncating
// each term with 128-bit intermediates.
func taylor1mExpQ48(rem uint64) uint64 {
	term := rem
	acc := term
	for i := uint64(2); i <= 14; i++ {
		term = mulShift48(term, rem) / i
		if i%2 == 1 {
			acc += term
		} else {
			acc -= term
		}
	}
	return acc
}

// ComputeEpochReward computes the exact path-independent exponential reserve
// drawdown reward (in noets) per SPEC-005 §2.3–§2.4:
//
//	R(t, c) = floor(U_t * (1 - beta_c^n)),  beta_c = 1 - w_c/256,  n = r / r_unit
//
// Uses Q48 fixed-point range reduction and 128-bit integer intermediates
// (math/bits.Mul64) with zero floating-point arithmetic.
func ComputeEpochReward(remainingReserve uint64, tierID uint32, rQ16 int64) uint64 {
	if remainingReserve == 0 || rQ16 < RMinQ16 || RUnitQ16 <= 0 {
		return 0
	}
	lambdaQ48, ok := tierLambdaQ48(tierID)
	if !ok {
		return 0
	}

	// n_q16 = floor((uint64(rQ16) << 16) / uint64(RUnitQ16))
	uR := uint64(rQ16)
	nHi := uR >> 48
	nLo := uR << 16
	var nQ16 uint64
	if nHi >= uint64(RUnitQ16) {
		nQ16 = ^uint64(0)
	} else {
		nQ16, _ = bits.Div64(nHi, nLo, uint64(RUnitQ16))
	}

	// x_q48 = (n_q16 * LAMBDA_q48[c]) >> 16 using 128-bit product.
	xHi, xLo := bits.Mul64(nQ16, lambdaQ48)
	var k, rem uint64
	if xHi >= (uint64(1) << 16) {
		// Overflow beyond 64-bit Q48 implies x >= 65536 >> 32; saturate at k = 64.
		k = MaxHalfSteps
		rem = 0
	} else {
		xQ48 := (xHi << 48) | (xLo >> 16)
		k = xQ48 >> 47
		if k > MaxHalfSteps {
			k = MaxHalfSteps
			rem = 0
		} else {
			rem = xQ48 - (k << 47)
		}
	}

	g := taylor1mExpQ48(rem)
	oneMinusGHalf := Q48Scale - GHalfQ48
	for step := uint64(0); step < k; step++ {
		g = GHalfQ48 + mulShift48(oneMinusGHalf, g)
	}

	// R = floor((U_t * g) / 2^48), 128-bit product.
	return mulShift48(remainingReserve, g)
}

// BatchSignificanceResult reports the pure-integer paired batch-means test
// result per SPEC-005 §3.
type BatchSignificanceResult struct {
	Passed   bool
	Batches  int
	Mean     int64  // floor(sum(d_j) / n_b) in batch micro-nats
	StdErr   uint64 // isqrt(var / n_b) in batch micro-nats
	Variance uint64 // capped to MaxUint64 if 128-bit variance overflows uint64 (diagnostic only)
}

// floorDivInt64 computes exact mathematical floor(a / b) for b > 0.
func floorDivInt64(a, b int64) int64 {
	q := a / b
	r := a % b
	if r < 0 {
		q--
	}
	return q
}

// div128By64 divides unsigned 128-bit (hi, lo) by d > 0, returning (qHi, qLo).
func div128By64(hi, lo, d uint64) (qHi, qLo uint64) {
	qHi = hi / d
	rem := hi % d
	qLo, _ = bits.Div64(rem, lo, d)
	return qHi, qLo
}

// isqrt128 computes floor(sqrt(hi*2^64 + lo)) strictly in integer arithmetic,
// delegating to evalvm.ISqrt64 whenever hi == 0.
func isqrt128(hi, lo uint64) uint64 {
	if hi == 0 {
		return evalvm.ISqrt64(lo)
	}
	// Binary search over [2^32, 2^64 - 1] using exact 128-bit squaring.
	low := uint64(1) << 32
	high := ^uint64(0)
	for low < high {
		mid := low + (high-low+1)/2
		sHi, sLo := bits.Mul64(mid, mid)
		if sHi < hi || (sHi == hi && sLo <= lo) {
			low = mid
		} else {
			high = mid - 1
		}
	}
	return low
}

// CheckBatchSignificance implements SPEC-005 §3 paired batch-means statistical
// significance testing in pure integer arithmetic with 128-bit variance
// accumulation:
//
//	d_j  = baseBatches[j] - candBatches[j]
//	mean = floor(Σ d_j / n_b)
//	var  = floor(Σ (d_j - mean)^2 / (n_b - 1))   (128-bit accumulation)
//	se   = isqrt(floor(var / n_b))               (SPEC-002 ISqrt64)
//	Pass iff n_b >= minBatches && n_b >= 2 && mean - Z*se >= 0.
func CheckBatchSignificance(baseBatches, candBatches []int64, minBatches int, z int64) BatchSignificanceResult {
	n := len(baseBatches)
	if n != len(candBatches) || n < 2 || n < minBatches || z < 0 {
		return BatchSignificanceResult{Passed: false, Batches: n}
	}

	// Accumulate Σ d_j using 128-bit signed arithmetic? Sum of up to millions of
	// int64 batch diffs (each ~1e10) fits comfortably in int64 up to ~9e18 (~900M batches).
	diffs := make([]int64, n)
	var sum int64
	for j := 0; j < n; j++ {
		d := baseBatches[j] - candBatches[j]
		diffs[j] = d
		sum += d
	}
	mean := floorDivInt64(sum, int64(n))

	// 128-bit unsigned accumulation of Σ (d_j - mean)^2.
	var sumSqHi, sumSqLo uint64
	for j := 0; j < n; j++ {
		var absDiff uint64
		if diffs[j] >= mean {
			absDiff = uint64(diffs[j] - mean)
		} else {
			absDiff = uint64(mean - diffs[j])
		}
		sqHi, sqLo := bits.Mul64(absDiff, absDiff)
		var carry uint64
		sumSqLo, carry = bits.Add64(sumSqLo, sqLo, 0)
		sumSqHi, _ = bits.Add64(sumSqHi, sqHi, carry)
	}

	// var = floor(sumSq / (n - 1)), then varOverN = floor(var / n) in exact 128-bit.
	varHi, varLo := div128By64(sumSqHi, sumSqLo, uint64(n-1))
	se2Hi, se2Lo := div128By64(varHi, varLo, uint64(n))
	se := isqrt128(se2Hi, se2Lo)

	varDiag := varLo
	if varHi > 0 {
		varDiag = ^uint64(0)
	}

	// Require mean - Z*se >= 0 (without signed overflow).
	passed := false
	if mean >= 0 {
		zHi, zLo := bits.Mul64(uint64(z), se)
		if zHi == 0 && uint64(mean) >= zLo {
			passed = true
		}
	}

	return BatchSignificanceResult{
		Passed:   passed,
		Batches:  n,
		Mean:     mean,
		StdErr:   se,
		Variance: varDiag,
	}
}
