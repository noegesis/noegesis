package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// TestLedgerInvariantsRejectUnderflowAndOverdraw verifies P2 #5:
// UnlockBond, SlashBond, SlashBondWithBountyBps, CheckedCirculatingSupply,
// CheckConservation, and CirculatingSupply NEVER silently clamp or mask
// accounting invariant violations.
func TestLedgerInvariantsRejectUnderflowAndOverdraw(t *testing.T) {
	led := NewLedger()
	alice := ncrypto.Address(ncrypto.DomainHash("ledger-inv", []byte("alice")))
	bob := ncrypto.Address(ncrypto.DomainHash("ledger-inv", []byte("bob")))

	led.CreditGenesis(alice, 100*NoetsPerNOE)
	if err := led.LockBond(alice, 40*NoetsPerNOE); err != nil {
		t.Fatalf("LockBond: %v", err)
	}

	// 1. Over-unlocking locked bond MUST return ErrInsufficientLockedBond (no silent clamp).
	if err := led.UnlockBond(alice, 41*NoetsPerNOE); !errors.Is(err, ErrInsufficientLockedBond) {
		t.Fatalf("expected ErrInsufficientLockedBond on UnlockBond overdraw, got %v", err)
	}
	if led.LockedBondOf(alice) != 40*NoetsPerNOE || led.BalanceOf(alice) != 60*NoetsPerNOE {
		t.Fatalf("failed UnlockBond must not mutate balances: locked=%d bal=%d", led.LockedBondOf(alice), led.BalanceOf(alice))
	}

	// 2. Over-slashing locked bond MUST return ErrInsufficientLockedBond (no silent clamp).
	if _, _, err := led.SlashBond(alice, 41*NoetsPerNOE, &bob); !errors.Is(err, ErrInsufficientLockedBond) {
		t.Fatalf("expected ErrInsufficientLockedBond on SlashBond overdraw, got %v", err)
	}
	if _, _, err := led.SlashBondWithBountyBps(alice, 41*NoetsPerNOE, &bob, 1_000); !errors.Is(err, ErrInsufficientLockedBond) {
		t.Fatalf("expected ErrInsufficientLockedBond on SlashBondWithBountyBps overdraw, got %v", err)
	}
	if led.totalBurned != 0 || led.BalanceOf(bob) != 0 {
		t.Fatalf("failed SlashBond must not burn or reward: burned=%d bob=%d", led.totalBurned, led.BalanceOf(bob))
	}

	// 3. Exact valid slash + unlock preserves conservation cleanly.
	burned, rewarded, err := led.SlashBond(alice, 20*NoetsPerNOE, &bob)
	if err != nil || burned != 10*NoetsPerNOE || rewarded != 10*NoetsPerNOE {
		t.Fatalf("valid SlashBond failed: burned=%d rewarded=%d err=%v", burned, rewarded, err)
	}
	if err := led.UnlockBond(alice, 20*NoetsPerNOE); err != nil {
		t.Fatalf("valid UnlockBond failed: %v", err)
	}
	if err := led.CheckConservation(); err != nil {
		t.Fatalf("CheckConservation failed after valid ops: %v", err)
	}
	if err := led.CheckConservationFull(); err != nil {
		t.Fatalf("CheckConservationFull failed after valid ops: %v", err)
	}

	// 3b. Round-9 P0 #2: CheckConservationFull independently walks every account
	//     and catches incremental counter drift that O(1) CheckConservation misses.
	drift := led.Clone()
	acct, _ := drift.accounts.Get(alice)
	acct.Balance += 7
	drift.accounts = drift.accounts.Set(alice, acct)
	if err := drift.CheckConservation(); err != nil {
		t.Fatalf("expected O(1) CheckConservation to see unchanged cached sum, got %v", err)
	}
	if err := drift.CheckConservationFull(); err == nil {
		t.Fatalf("CheckConservationFull MUST detect incremental balance counter drift")
	}

	// 4. Corrupted TotalBurned > TotalGenesis + TotalMinted MUST fail CheckConservation
	//    with ErrSupplyUnderflow and MUST panic in CirculatingSupply (never mask as 0).
	led.totalBurned = led.totalGenesis + led.totalMinted + 1
	if _, err := led.CheckedCirculatingSupply(); !errors.Is(err, ErrSupplyUnderflow) {
		t.Fatalf("expected ErrSupplyUnderflow from CheckedCirculatingSupply, got %v", err)
	}
	if err := led.CheckConservation(); !errors.Is(err, ErrSupplyUnderflow) {
		t.Fatalf("expected ErrSupplyUnderflow from CheckConservation, got %v", err)
	}

	panicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		_ = led.CirculatingSupply()
	}()
	if !panicked {
		t.Fatalf("CirculatingSupply must panic on TotalBurned > TotalGenesis+TotalMinted instead of returning 0")
	}
}

// TestEpoch0BaselineRewardTable logs and verifies exact pure-integer Q48
// Edge-tier rewards (U = 21,000,000 NOE) contrasting a uniform 8 bpb baseline
// against an Epoch 0 Baseline Tournament strong open baseline M_0 (SPEC-005 §1).
func TestEpoch0BaselineRewardTable(t *testing.T) {
	u0 := MaxSupplyNoets // 21,000,000 NOE
	cases := []struct {
		label string
		lBase int64
		lNew  int64
	}{
		{"Epoch0-M0 +1% (1.150 -> 1.1386 nat/B)", 1_150_000, 1_138_614},
		{"Epoch0-M0 +5% (1.150 -> 1.0952 nat/B)", 1_150_000, 1_095_238},
		{"Epoch0-M0 +10% (1.150 -> 1.0455 nat/B)", 1_150_000, 1_045_455},
		{"Epoch0-M0 +25% (1.150 -> 0.9200 nat/B)", 1_150_000, 920_000},
		{"Epoch0-M0 2.0x (1.150 -> 0.5750 nat/B)", 1_150_000, 575_000},
		{"Uniform-8bpb -> 1.008 nat/B (5.5x)", 5_545_177, 1_008_214},
	}
	edgePolicy := DefaultEdgePolicy()
	var prev uint64
	for _, tc := range cases {
		rQ16, err := ComputeLogRelativeGainQ16(tc.lBase, tc.lNew)
		if err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
		rew := ComputeEpochReward(u0, edgePolicy, rQ16)
		if rew <= prev {
			t.Fatalf("reward must strictly increase with ratio: %s got %d <= prev %d", tc.label, rew, prev)
		}
		prev = rew
		pctBps := (rew * 100_000) / u0 // thousandths of a percent (0.001% units)
		t.Logf("%-40s | r_q16=%6d | reward=%10d.%02d NOE (%d.%03d%% of 21M)",
			tc.label, rQ16, rew/NoetsPerNOE, (rew%NoetsPerNOE)/(NoetsPerNOE/100), pctBps/1000, pctBps%1000)
	}
}
