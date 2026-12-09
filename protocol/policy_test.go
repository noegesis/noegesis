package protocol

import (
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
	if mainPol.PolicyHash() != DefaultEdgePolicy().PolicyHash() {
		t.Fatalf("mainnet PolicyHash != DefaultEdgePolicy().PolicyHash()")
	}

	for _, id := range []string{"noegesis-testnet-1", "noegesis-devnet-1"} {
		pol, ok := PolicyForNetwork(id)
		if !ok {
			t.Fatalf("expected policy for %s", id)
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

func TestPolicyHashDeterministicAndFieldSensitive(t *testing.T) {
	base := DefaultEdgePolicy()
	baseHash := base.PolicyHash()
	if baseHash.IsZero() {
		t.Fatal("PolicyHash must not be zero")
	}
	if baseHash != DefaultEdgePolicy().PolicyHash() {
		t.Fatal("PolicyHash must be deterministic")
	}

	mutations := []struct {
		name   string
		mutate func(*NichePolicy)
	}{
		{"TierID", func(p *NichePolicy) { p.Tier.TierID++ }},
		{"TierName", func(p *NichePolicy) { p.Tier.Name = "Edge-Alt" }},
		{"MaxMemoryBytes", func(p *NichePolicy) { p.Tier.MaxMemoryBytes += 1024 }},
		{"MaxGasPerToken", func(p *NichePolicy) { p.Tier.MaxGasPerToken++ }},
		{"MaxProgramOps", func(p *NichePolicy) { p.Tier.MaxProgramOps++ }},
		{"WeightBps", func(p *NichePolicy) { p.WeightBps += 100 }},
		{"AlphaDenom", func(p *NichePolicy) { p.AlphaDenom = 512 }},
		{"RMinQ16", func(p *NichePolicy) { p.RMinQ16++ }},
		{"RUnitQ16", func(p *NichePolicy) { p.RUnitQ16++ }},
		{"SignificanceBatchBytes", func(p *NichePolicy) { p.SignificanceBatchBytes = 64 }},
		{"SignificanceMinBatches", func(p *NichePolicy) { p.SignificanceMinBatches = 16 }},
		{"SignificanceZ", func(p *NichePolicy) { p.SignificanceZ = 2 }},
		{"CanarySpamMarginMicroNats", func(p *NichePolicy) { p.CanarySpamMarginMicroNats++ }},
		{"MinBondNoets", func(p *NichePolicy) { p.MinBondNoets += NoetsPerNOE }},
		{"ChallengeBondNoets", func(p *NichePolicy) { p.ChallengeBondNoets += NoetsPerNOE }},
		{"NonRevealPenaltyBps", func(p *NichePolicy) { p.NonRevealPenaltyBps = 2_500 }},
	}

	for _, m := range mutations {
		cp := base
		m.mutate(&cp)
		if cp.PolicyHash() == baseHash {
			t.Fatalf("mutating NichePolicy.%s did NOT change PolicyHash!", m.name)
		}
	}
}
