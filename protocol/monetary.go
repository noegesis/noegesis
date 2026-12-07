// Package protocol implements Noegesis's seven-stage evolutionary epoch state
// machine, post-quantum account ledger, optimistic bisection fraud challenge,
// and breakthrough-gated elastic issuance & deflation rules.
package protocol

import (
	"math/bits"

	"github.com/noegesis/noegesis/evalvm"
)

const (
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
)

// NichePolicy defines the economic and verification parameters for one compute niche.
type NichePolicy struct {
	Tier                      evalvm.TierLimits
	WeightBps                 uint64 // Allocation share w_c in basis points (e.g. 2500 = 25%)
	AlphaDenom                uint64 // Reserve release rate denominator (e.g. 256 => alpha = 1/256)
	MinBreakthroughMicroNats  int64  // Delta L_min: strict noise-floor breakthrough threshold
	RefBreakthroughMicroNats  int64  // Delta L_ref: full-envelope reference leap (>= Min)
	CanarySpamMarginMicroNats int64  // Canary loss > baseline + margin triggers instant spam slash
	MinBondNoets              uint64 // Minimum anti-spam submission bond B_min
	ChallengeBondNoets        uint64 // Bond required to initiate a bisection fraud challenge
	NonRevealPenaltyBps       uint64 // Bond fraction slashed if committed miner fails to reveal
}

// DefaultEdgePolicy returns a Phase 0 Edge niche policy aligned with WHITEPAPER.md.
func DefaultEdgePolicy() NichePolicy {
	return NichePolicy{
		Tier:                      evalvm.TierEdge,
		WeightBps:                 2_500, // 25%
		AlphaDenom:                DefaultAlphaDenom,
		MinBreakthroughMicroNats:  20_000,  // 0.02 nats minimum breakthrough
		RefBreakthroughMicroNats:  500_000, // 0.50 nats full-envelope leap
		CanarySpamMarginMicroNats: 50_000,  // 0.05 nats worse than baseline => spam
		MinBondNoets:              100 * NoetsPerNOE,
		ChallengeBondNoets:        50 * NoetsPerNOE,
		NonRevealPenaltyBps:       5_000, // 50% griefing penalty
	}
}

// ComputeEpochReward computes the exact pure-integer NOE reward (in noets) per
// WHITEPAPER.md section 5.2:
//
//	R_max(t) = floor(U_t / AlphaDenom)
//	R(t, c)  = 0                                                    if deltaL < deltaLMin
//	         = floor(w_c * R_max(t) * min(1, deltaL / deltaLRef))   if deltaL >= deltaLMin
//
// Uses 128-bit intermediate multiplication (math/bits.Mul64/Div64) to guarantee
// zero overflow and zero floating-point arithmetic.
func ComputeEpochReward(
	remainingReserve uint64,
	alphaDenom uint64,
	weightBps uint64,
	deltaL int64,
	deltaLMin int64,
	deltaLRef int64,
) uint64 {
	if remainingReserve == 0 || alphaDenom == 0 || weightBps == 0 {
		return 0
	}
	if deltaLMin <= 0 || deltaLRef < deltaLMin {
		return 0
	}
	if deltaL < deltaLMin {
		return 0
	}

	rMax := remainingReserve / alphaDenom
	if rMax == 0 {
		return 0
	}

	// nicheEnvelope = floor(rMax * weightBps / 10000)
	hi, lo := bits.Mul64(rMax, weightBps)
	nicheEnvelope, _ := bits.Div64(hi, lo, BasisPoints)
	if nicheEnvelope == 0 {
		return 0
	}

	if deltaL >= deltaLRef {
		return nicheEnvelope
	}

	// floor(nicheEnvelope * deltaL / deltaLRef)
	hi2, lo2 := bits.Mul64(nicheEnvelope, uint64(deltaL))
	reward, _ := bits.Div64(hi2, lo2, uint64(deltaLRef))
	return reward
}
