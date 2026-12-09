package protocol

import (
	"errors"
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// TestR8_P2_12_SlashBondOverflowAndCreditGenesisCap verifies Round-8 P2 #12:
//  1. SlashBondWithBountyBps uses 128-bit multiplication/division so large
//     amounts (where amount * bountyBps > math.MaxUint64) never overflow uint64.
//  2. CreditGenesis caps cumulative genesis issuance at MaxSupplyNoets and
//     rejects overflow/over-cap credits without mutating ledger state.
func TestR8_P2_12_SlashBondOverflowAndCreditGenesisCap(t *testing.T) {
	alice := ncrypto.Address(ncrypto.DomainHash("r8-p2-12", []byte("alice")))
	bob := ncrypto.Address(ncrypto.DomainHash("r8-p2-12", []byte("bob")))

	// 1. CreditGenesis cap & overflow enforcement.
	led := NewLedger()
	if err := led.CreditGenesis(alice, MaxSupplyNoets+1); !errors.Is(err, ErrGenesisSupplyExceedsCap) {
		t.Fatalf("CreditGenesis(MaxSupplyNoets+1) = %v, want ErrGenesisSupplyExceedsCap", err)
	}
	if err := led.CreditGenesis(alice, math.MaxUint64); !errors.Is(err, ErrGenesisSupplyExceedsCap) {
		t.Fatalf("CreditGenesis(MaxUint64) = %v, want ErrGenesisSupplyExceedsCap", err)
	}
	if led.BalanceOf(alice) != 0 || led.TotalGenesis() != 0 {
		t.Fatalf("failed CreditGenesis mutated ledger state: bal=%d totalGenesis=%d", led.BalanceOf(alice), led.TotalGenesis())
	}

	half := MaxSupplyNoets / 2
	if err := led.CreditGenesis(alice, half); err != nil {
		t.Fatalf("CreditGenesis(half): %v", err)
	}
	// Exceeding cap on second call must fail cleanly without mutating bob or totalGenesis.
	if err := led.CreditGenesis(bob, MaxSupplyNoets-half+1); !errors.Is(err, ErrGenesisSupplyExceedsCap) {
		t.Fatalf("cumulative CreditGenesis > MaxSupplyNoets = %v, want ErrGenesisSupplyExceedsCap", err)
	}
	if led.BalanceOf(bob) != 0 || led.TotalGenesis() != half {
		t.Fatalf("failed cumulative CreditGenesis mutated ledger: bob=%d totalGenesis=%d", led.BalanceOf(bob), led.TotalGenesis())
	}
	// Exact remaining cap succeeds.
	if err := led.CreditGenesis(bob, MaxSupplyNoets-half); err != nil {
		t.Fatalf("CreditGenesis(remaining exact cap): %v", err)
	}
	if led.TotalGenesis() != MaxSupplyNoets {
		t.Fatalf("TotalGenesis = %d, want %d", led.TotalGenesis(), MaxSupplyNoets)
	}
	if err := led.CheckConservation(); err != nil {
		t.Fatalf("CheckConservation failed: %v", err)
	}

	// 2. SlashBondWithBountyBps 128-bit overflow-free arithmetic:
	// Choose amount = 1<<62 (~4.61e18). Naive uint64 (amount * 1000) overflows 2^64 by ~250x!
	const hugeAmount uint64 = 1 << 62
	slashLed := NewLedger()
	slashLed.lockedBonds[alice] = hugeAmount
	slashLed.totalGenesis = hugeAmount

	burned, rewarded, err := slashLed.SlashBondWithBountyBps(alice, hugeAmount, &bob, 1000) // 10% bounty
	if err != nil {
		t.Fatalf("SlashBondWithBountyBps(hugeAmount): %v", err)
	}
	wantRewarded := hugeAmount / 10
	wantBurned := hugeAmount - wantRewarded
	if rewarded != wantRewarded || burned != wantBurned {
		t.Fatalf("SlashBondWithBountyBps(1<<62, 1000 bps) = (burned=%d, rewarded=%d), want (%d, %d)",
			burned, rewarded, wantBurned, wantRewarded)
	}
	if burned+rewarded != hugeAmount {
		t.Fatalf("conservation violated: %d + %d != %d", burned, rewarded, hugeAmount)
	}
	if err := slashLed.CheckConservation(); err != nil {
		t.Fatalf("slashLed CheckConservation failed: %v", err)
	}
}
