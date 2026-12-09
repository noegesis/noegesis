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
		wantEdgeGolden    = "25ecdb36b2beb3c4c5950552818b21166ba1938181531f3053d342a51b5ddbf1"
		wantInterimGolden = "7eac3e072dd6ebacfeaa053e9df557d65ede29a01995ede7413b5e9353bdcd8f"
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
