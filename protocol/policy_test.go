package protocol

import (
	"errors"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

func TestPolicyForNetworkSingleSource(t *testing.T) {
	mainPol, ok := PolicyForNetwork("noegesis-mainnet-1")
	if !ok {
		t.Fatal("expected policy for noegesis-mainnet-1")
	}
	if mainPol.Tier != evalvm.TierEdge() || mainPol.WeightBps != 2_500 ||
		mainPol.SignificanceBatchBytes != 4096 || mainPol.SignificanceMinBatches != 32 {
		t.Fatalf("mainnet policy must match canonical SPEC-005 Edge target, got %+v", mainPol)
	}
	if err := mainPol.Validate(); err != nil {
		t.Fatalf("mainnet policy must validate: %v", err)
	}
	if mainPol.PolicyHash() != DefaultEdgePolicy().PolicyHash() {
		t.Fatalf("mainnet PolicyHash != DefaultEdgePolicy().PolicyHash()")
	}

	for _, id := range []string{"noegesis-testnet-1", "noegesis-devnet-1"} {
		pol, ok := PolicyForNetwork(id)
		if !ok {
			t.Fatalf("expected policy for %s", id)
		}
		if err := pol.Validate(); err != nil {
			t.Fatalf("%s policy must validate: %v", id, err)
		}
		if pol.PolicyHash() != InterimDevnetDesktopPolicy().PolicyHash() {
			t.Fatalf("%s PolicyHash != InterimDevnetDesktopPolicy().PolicyHash()", id)
		}
		if pol.SignificanceBatchBytes != 64 || pol.SignificanceMinBatches != 16 {
			t.Fatalf("%s expected interim 64 B x 16 batches, got %d x %d", id, pol.SignificanceBatchBytes, pol.SignificanceMinBatches)
		}
	}

	if _, ok := PolicyForNetwork("unknown-chain"); ok {
		t.Fatal("unknown network ID must not return a policy")
	}
}

func TestDeriveLambdaQ48ExactMatch(t *testing.T) {
	cases := []struct {
		name      string
		weightBps uint64
		want      uint64
	}{
		{"Edge", 2_500, LambdaQ48Edge},
		{"Desktop", 3_500, LambdaQ48Desktop},
		{"Flagship", 4_000, LambdaQ48Flagship},
	}
	for _, tc := range cases {
		got, err := DeriveLambdaQ48(tc.weightBps, DefaultAlphaDenom)
		if err != nil {
			t.Fatalf("DeriveLambdaQ48(%s): %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("DeriveLambdaQ48(%s) = %d, want exact %d", tc.name, got, tc.want)
		}
	}
}

func TestPolicyValidateEnforcesSignificanceMinBatchesAndLambda(t *testing.T) {
	base := DefaultEdgePolicy()
	if err := base.Validate(); err != nil {
		t.Fatalf("DefaultEdgePolicy should validate: %v", err)
	}

	badZeroBatches := base
	badZeroBatches.SignificanceMinBatches = 0
	if err := badZeroBatches.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy for SignificanceMinBatches=0, got %v", err)
	}

	badLambda := base
	badLambda.LambdaQ48++
	if err := badLambda.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy for mismatched LambdaQ48, got %v", err)
	}

	badVersion := base
	badVersion.PolicyVersion = 0
	if err := badVersion.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy for PolicyVersion=0, got %v", err)
	}

	badParamHash := base
	badParamHash.ExamParamSetHash = [32]byte{}
	if err := badParamHash.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy for zero ExamParamSetHash, got %v", err)
	}

	// NewEpochEngine MUST enforce policy.Validate() so SignificanceMinBatches=0 can never bypass significance.
	led := NewLedger()
	if _, err := NewEpochEngine(1, badZeroBatches, led, nil); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("NewEpochEngine must reject SignificanceMinBatches=0 with ErrInvalidPolicy, got %v", err)
	}
}

func TestComputeEpochRewardReadsPolicyNotGlobals(t *testing.T) {
	pol := DefaultEdgePolicy()
	// Raise RMinQ16 above RUnitQ16 -> reward at RUnitQ16 must become 0 (proving global RMinQ16 is not used).
	polHighMin := pol
	polHighMin.RMinQ16 = RUnitQ16 + 1
	if r := ComputeEpochReward(MaxSupplyNoets, polHighMin, RUnitQ16); r != 0 {
		t.Fatalf("expected 0 reward when rQ16 < policy.RMinQ16, got %d", r)
	}

	// Double RUnitQ16 -> reward at RUnitQ16 must roughly halve (proving global RUnitQ16 is not used).
	polDoubleUnit := pol
	polDoubleUnit.RUnitQ16 = RUnitQ16 * 2
	rBase := ComputeEpochReward(MaxSupplyNoets, pol, RUnitQ16)
	rHalf := ComputeEpochReward(MaxSupplyNoets, polDoubleUnit, RUnitQ16)
	if rHalf >= rBase || rHalf == 0 {
		t.Fatalf("expected 0 < rHalf(%d) < rBase(%d) when policy.RUnitQ16 doubles", rHalf, rBase)
	}

	// Change WeightBps to 5000 (50%) and derive matching LambdaQ48 -> reward must strictly exceed Edge (25%).
	pol50 := pol
	pol50.WeightBps = 5_000
	lam50, err := DeriveLambdaQ48(pol50.WeightBps, pol50.AlphaDenom)
	if err != nil {
		t.Fatal(err)
	}
	pol50.LambdaQ48 = lam50
	if err := pol50.Validate(); err != nil {
		t.Fatal(err)
	}
	r50 := ComputeEpochReward(MaxSupplyNoets, pol50, RUnitQ16)
	if r50 <= rBase {
		t.Fatalf("expected 50%% policy reward (%d) > 25%% Edge reward (%d)", r50, rBase)
	}
}

func TestPolicyHashDeterministicAndFieldSensitive(t *testing.T) {
	base := DefaultEdgePolicy()
	baseHash := base.PolicyHash()
	if baseHash.IsZero() {
		t.Fatal("PolicyHash must not be zero")
	}
	if baseHash != DefaultEdgePolicy().PolicyHash() {
		t.Fatal("PolicyHash must be deterministic")
	}
	const (
		wantEdgeGolden    = "b505c68cd288eb7fef6ef8f4f574c25689c490563ea08e29077a2b9ca7c4dfee"
		wantInterimGolden = "8601ad72ee818c5bd60141cef05b179d70b541ae729173feab677aa5bde9b965"
	)
	if baseHash.Hex() != wantEdgeGolden {
		t.Fatalf("DefaultEdgePolicy().PolicyHash() = %s, want golden %s", baseHash.Hex(), wantEdgeGolden)
	}
	if got := InterimDevnetDesktopPolicy().PolicyHash().Hex(); got != wantInterimGolden {
		t.Fatalf("InterimDevnetDesktopPolicy().PolicyHash() = %s, want golden %s", got, wantInterimGolden)
	}

	mutations := []struct {
		name   string
		mutate func(*NichePolicy)
	}{
		{"PolicyVersion", func(p *NichePolicy) { p.PolicyVersion++ }},
		{"TierID", func(p *NichePolicy) { p.Tier.TierID++ }},
		{"TierName", func(p *NichePolicy) { p.Tier.Name = "Edge-Alt" }},
		{"MaxMemoryBytes", func(p *NichePolicy) { p.Tier.MaxMemoryBytes += 1024 }},
		{"MaxGasPerToken", func(p *NichePolicy) { p.Tier.MaxGasPerToken++ }},
		{"MaxProgramOps", func(p *NichePolicy) { p.Tier.MaxProgramOps++ }},
		{"WeightBps", func(p *NichePolicy) { p.WeightBps += 100 }},
		{"AlphaDenom", func(p *NichePolicy) { p.AlphaDenom = 512 }},
		{"LambdaQ48", func(p *NichePolicy) { p.LambdaQ48++ }},
		{"RMinQ16", func(p *NichePolicy) { p.RMinQ16++ }},
		{"RUnitQ16", func(p *NichePolicy) { p.RUnitQ16++ }},
		{"SignificanceBatchBytes", func(p *NichePolicy) { p.SignificanceBatchBytes = 64 }},
		{"SignificanceMinBatches", func(p *NichePolicy) { p.SignificanceMinBatches = 16 }},
		{"SignificanceZ", func(p *NichePolicy) { p.SignificanceZ = 2 }},
		{"CanarySpamMarginMicroNats", func(p *NichePolicy) { p.CanarySpamMarginMicroNats++ }},
		{"MinBondNoets", func(p *NichePolicy) { p.MinBondNoets += NoetsPerNOE }},
		{"ChallengeBondNoets", func(p *NichePolicy) { p.ChallengeBondNoets += NoetsPerNOE }},
		{"NonRevealPenaltyBps", func(p *NichePolicy) { p.NonRevealPenaltyBps = 2_500 }},
		{"SlashBurnBps", func(p *NichePolicy) { p.SlashBurnBps = 6_000 }},
		{"MaxFreeEntrySlots", func(p *NichePolicy) { p.MaxFreeEntrySlots = 4 }},
		{"FreeSlotFraudCooldownEpochs", func(p *NichePolicy) { p.FreeSlotFraudCooldownEpochs = 12 }},
		{"GenesisBootstrapThresholdNoets", func(p *NichePolicy) { p.GenesisBootstrapThresholdNoets += NoetsPerNOE }},
		{"PostGenesisFreeDifficultyStep", func(p *NichePolicy) { p.PostGenesisFreeDifficultyStep++ }},
		{"BootstrapDifficultyBits", func(p *NichePolicy) { p.BootstrapDifficultyBits++ }},
		{"PhaseCommitBlocks", func(p *NichePolicy) { p.PhaseDurations.CommitBlocks++ }},
		{"PhaseFutureDelayBlocks", func(p *NichePolicy) { p.PhaseDurations.FutureDelayBlocks++ }},
		{"PhaseRevealBlocks", func(p *NichePolicy) { p.PhaseDurations.RevealBlocks++ }},
		{"PhaseChallengeBlocks", func(p *NichePolicy) { p.PhaseDurations.ChallengeBlocks++ }},
		{"PhaseMinCommitSec", func(p *NichePolicy) { p.PhaseDurations.MinCommitDurationSec++ }},
		{"PhaseMinExamSec", func(p *NichePolicy) { p.PhaseDurations.MinExamDurationSec++ }},
		{"PhaseMinRevealSec", func(p *NichePolicy) { p.PhaseDurations.MinRevealDurationSec++ }},
		{"PhaseMinChallengeSec", func(p *NichePolicy) { p.PhaseDurations.MinChallengeDurationSec++ }},
		{"ExamParamSetHash", func(p *NichePolicy) { p.ExamParamSetHash[0] ^= 0xFF }},
	}

	for _, m := range mutations {
		cp := base
		m.mutate(&cp)
		if cp.PolicyHash() == baseHash {
			t.Fatalf("mutating NichePolicy.%s did NOT change PolicyHash!", m.name)
		}
	}
}

// TestP1_7_PolicyHashIntU64BoundsBootstrapRuntimeNoLambdaFallbackAndSubWindowCheck
// verifies every Round-7 Architect P1 #7 requirement:
//  1. Adding 2^32 to int fields (SignificanceBatchBytes, SignificanceMinBatches,
//     MaxFreeEntrySlots) MUST change PolicyHash (be64 serialization, zero uint32
//     truncation collision) AND MUST fail Validate() upper bounds.
//  2. ComputeEpochReward with LambdaQ48 == 0 MUST return 0 (no silent fallback
//     derivation from WeightBps/AlphaDenom).
//  3. RequiredFreeEntryDifficulty / SubmitBootstrapCommitment read
//     GenesisBootstrapThresholdNoets, PostGenesisFreeDifficultyStep, and
//     BootstrapDifficultyBits strictly from NichePolicy (never global constants).
//  4. InterimDevnetDesktopPolicy cross-validates ExamOracleParams sub-windows
//     (DataWindowBlocks + BeaconRevealBlocks == FutureDelayBlocks); supplying
//     DefaultExamOracleParams (1200+240=1440) with FutureDelayBlocks=2 MUST fail.
func TestP1_7_PolicyHashIntU64BoundsBootstrapRuntimeNoLambdaFallbackAndSubWindowCheck(t *testing.T) {
	base := DefaultEdgePolicy()
	baseHash := base.PolicyHash()

	// 1. +2^32 on int fields MUST change PolicyHash AND fail Validate() on 64-bit platforms.
	if int(^uint(0)>>1) > (1<<32)+10000 {
		const shift32 = 1 << 32
		intShifts := []struct {
			name   string
			mutate func(*NichePolicy)
		}{
			{"SignificanceBatchBytes+2^32", func(p *NichePolicy) { p.SignificanceBatchBytes += shift32 }},
			{"SignificanceMinBatches+2^32", func(p *NichePolicy) { p.SignificanceMinBatches += shift32 }},
			{"MaxFreeEntrySlots+2^32", func(p *NichePolicy) { p.MaxFreeEntrySlots += shift32 }},
		}
		for _, tc := range intShifts {
			cp := base
			tc.mutate(&cp)
			if cp.PolicyHash() == baseHash {
				t.Fatalf("uint32 truncation collision: %s produced identical PolicyHash %s", tc.name, baseHash.Hex())
			}
			if err := cp.Validate(); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("%s MUST fail Validate() with ErrInvalidPolicy, got %v", tc.name, err)
			}
		}
	}

	// Explicit upper-bound rejections even on 32-bit platforms:
	overBatch := base
	overBatch.SignificanceBatchBytes = MaxSignificanceBatchBytes + 1
	if err := overBatch.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("SignificanceBatchBytes > MaxSignificanceBatchBytes must fail Validate, got %v", err)
	}
	overMinBatches := base
	overMinBatches.SignificanceMinBatches = MaxSignificanceMinBatches + 1
	if err := overMinBatches.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("SignificanceMinBatches > MaxSignificanceMinBatches must fail Validate, got %v", err)
	}
	overFree := base
	overFree.MaxFreeEntrySlots = MaxFreeEntrySlotsCap + 1
	if err := overFree.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("MaxFreeEntrySlots > MaxFreeEntrySlotsCap must fail Validate, got %v", err)
	}

	// 2. Deleted LambdaQ48 == 0 fallback: ComputeEpochReward MUST return 0.
	zeroLambda := base
	zeroLambda.LambdaQ48 = 0
	if r := ComputeEpochReward(MaxSupplyNoets, zeroLambda, RUnitQ16*2); r != 0 {
		t.Fatalf("ComputeEpochReward with LambdaQ48=0 must return 0 (no fallback derivation), got %d", r)
	}
	if err := zeroLambda.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("LambdaQ48=0 must fail Validate, got %v", err)
	}

	// 3. Bootstrap fields read strictly from NichePolicy at runtime (not globals).
	custom := DefaultEdgePolicy().WithGenesisBootstrapThreshold(50 * NoetsPerNOE)
	custom.BootstrapDifficultyBits = 5
	custom.PostGenesisFreeDifficultyStep = 4
	if err := custom.Validate(); err != nil {
		t.Fatalf("custom bootstrap policy should validate: %v", err)
	}
	led := NewLedger()
	eng, err := NewEpochEngine(1, custom, led, makeTestBaseline(4))
	if err != nil {
		t.Fatal(err)
	}
	reqLow, _, err := eng.RequiredFreeEntryDifficulty()
	if err != nil || reqLow != 5 {
		t.Fatalf("below custom threshold expected bits=5, got %d (err=%v)", reqLow, err)
	}
	// Credit 60 NOE (< global 1,000 NOE threshold, but >= custom 50 NOE policy threshold!).
	holder := testKey(t, 0x77)
	led.CreditGenesis(holder.Address, 60*NoetsPerNOE)
	reqHigh, _, err := eng.RequiredFreeEntryDifficulty()
	if err != nil || reqHigh != 9 { // 5 + custom step 4 = 9 (NOT global 12 + 2 = 14!)
		t.Fatalf("at 60 NOE (>= custom 50 NOE threshold) expected bits=5+4=9, got %d (err=%v)", reqHigh, err)
	}

	// Zero BootstrapDifficultyBits or overflowing sum MUST fail Validate().
	zeroBits := base
	zeroBits.BootstrapDifficultyBits = 0
	if err := zeroBits.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("BootstrapDifficultyBits=0 must fail Validate, got %v", err)
	}
	overBits := base
	overBits.BootstrapDifficultyBits = 250
	if err := overBits.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("BootstrapDifficultyBits+Step+Slots > 255 must fail Validate, got %v", err)
	}

	// 4. InterimDevnetDesktopPolicy sub-window cross-validation against FutureDelayBlocks.
	interim := InterimDevnetDesktopPolicy()
	if err := interim.Validate(); err != nil {
		t.Fatalf("InterimDevnetDesktopPolicy must validate: %v", err)
	}
	if interim.ExamOracleParams.DataWindowBlocks+interim.ExamOracleParams.BeaconRevealBlocks != interim.PhaseDurations.FutureDelayBlocks {
		t.Fatalf("InterimDevnetDesktopPolicy sub-windows (%d+%d) != FutureDelayBlocks (%d)",
			interim.ExamOracleParams.DataWindowBlocks, interim.ExamOracleParams.BeaconRevealBlocks, interim.PhaseDurations.FutureDelayBlocks)
	}

	// Adversarial: attach mainnet DefaultExamOracleParams (1200+240=1440) onto FutureDelayBlocks=2 -> MUST FAIL!
	contradictory := interim
	contradictory.ExamOracleParams = DefaultExamOracleParams()
	contradictory.ExamParamSetHash = contradictory.ExamOracleParams.ParamSetHash()
	if err := contradictory.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("contradictory 1200+240 sub-windows with FutureDelayBlocks=2 MUST fail Validate, got %v", err)
	}

	// Adversarial: mismatch ExamParamSetHash vs ExamOracleParams.ParamSetHash() -> MUST FAIL!
	tamperedHash := interim
	tamperedHash.ExamParamSetHash[0] ^= 0x01
	if err := tamperedHash.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("mismatched ExamParamSetHash MUST fail Validate, got %v", err)
	}

	// Adversarial: mismatch GenesisBootstrapThresholdNoets between NichePolicy and ExamOracleParams -> MUST FAIL!
	driftThresh := interim
	driftThresh.GenesisBootstrapThresholdNoets += NoetsPerNOE
	if err := driftThresh.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("drifted GenesisBootstrapThresholdNoets MUST fail Validate, got %v", err)
	}

	// Adversarial: legacy PolicyVersionV1 rejected!
	legacyV1 := base
	legacyV1.PolicyVersion = PolicyVersionV1
	if err := legacyV1.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("legacy PolicyVersionV1 MUST fail Validate, got %v", err)
	}
}
