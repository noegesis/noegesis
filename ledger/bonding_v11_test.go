package ledger

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func v11BondKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("noegesis/v11-09-bonding-test/" + label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func v11BondTestnetPolicies() (EpochSchedule, protocol.NichePolicy, protocol.SunsetPolicyParams) {
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	sunset := protocol.TestnetSunsetPolicyParams() // S_handover = 1,000 NOE
	return sched, pol, sunset
}

func v11BondMainnetPolicies() (EpochSchedule, protocol.NichePolicy, protocol.SunsetPolicyParams) {
	sched := DefaultMainnetSchedule() // EpochDuration = 10,080
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	sunset := protocol.MainnetSunsetPolicyParams() // S_handover = 100,000 NOE
	return sched, pol, sunset
}

func v11BondMakePrevalidatedEvidence(gen ncrypto.Hash, kp *ncrypto.KeyPair, height uint64, round uint32) *EquivocationEvidence {
	hA := sha256.Sum256([]byte(fmt.Sprintf("evA:%s:%d:%d", kp.Address.Short(), height, round)))
	hB := sha256.Sum256([]byte(fmt.Sprintf("evB:%s:%d:%d", kp.Address.Short(), height, round)))
	return &EquivocationEvidence{
		GenesisHash:    gen,
		Height:         height,
		Round:          round,
		RoundB:         round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hA,
		BlockHashB:     hB,
		OffenderPubKey: kp.PublicKeyBytes(),
		VoteA:          CommitVote{ValidatorAddr: kp.Address},
		VoteB:          CommitVote{ValidatorAddr: kp.Address},
	}
}

func TestV11_22_EmptyCommitteeRestrictedToDevnet(t *testing.T) {
	for _, network := range []string{"testnet", "mainnet"} {
		schedule, policy, sunset := v11BondTestnetPolicies()
		if network == "mainnet" {
			schedule, policy, sunset = v11BondMainnetPolicies()
		}
		if _, err := NewBondingStateV11(network, schedule, policy, sunset, nil, nil); !errors.Is(err, ErrEmptyValidatorSet) {
			t.Fatalf("%s accepted an empty committee: %v", network, err)
		}
	}

	schedule, policy, sunset := v11BondTestnetPolicies()
	key := v11BondKey(t, "devnet-underweight")
	committee := []BootstrapGenesisValidatorV11{{
		Address: key.Address, PubKey: key.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets - 1,
	}}
	if _, err := NewBondingStateV11("devnet", schedule, policy, sunset, committee, nil); !errors.Is(err, ErrBootstrapWeightBounds) {
		t.Fatalf("devnet accepted an underweight committee: %v", err)
	}
}

// TestV11_09_ZeroPremineAndBootstrapBounds covers requirement (a):
//   - testnet & mainnet TotalGenesis == 0; genesis validators have Balances == 0 and LockedBonds == 0;
//   - InitialBootstrapWeight == Min accepted, Min-1 rejected;
//   - InitialBootstrapWeight == upperBound accepted, upperBound+1 rejected under BOTH
//     testnet S_handover (< MaxBootstrapVotingPower) AND a valid custom policy with
//     S_handover > MaxBootstrapVotingPower (testing MaxBootstrapVotingPower directly);
//   - uint64 sum overflow rejected;
//   - ActivePower uint64 addition overflow rejected.
func TestV11_09_ZeroPremineAndBootstrapBounds(t *testing.T) {
	v0 := v11BondKey(t, "a-v0")
	v1 := v11BondKey(t, "a-v1")

	// 1. Testnet zero premine and exact initial fields.
	tSched, tPol, tSunset := v11BondTestnetPolicies()
	tComm := []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
	}
	stTest, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, tComm, nil)
	if err != nil {
		t.Fatalf("testnet init failed: %v", err)
	}
	if stTest.Ledger.TotalGenesis() != 0 {
		t.Fatalf("testnet TotalGenesis = %d, want 0", stTest.Ledger.TotalGenesis())
	}
	if stTest.InitialBootstrapWeight != 500*protocol.NoetsPerNOE {
		t.Fatalf("InitialBootstrapWeight = %d, want %d", stTest.InitialBootstrapWeight, 500*protocol.NoetsPerNOE)
	}
	if stTest.BootstrapDecayStep != 0 || stTest.TotalBootstrapBurned != 0 {
		t.Fatalf("expected DecayStep=0 TotalBootstrapBurned=0, got %d / %d", stTest.BootstrapDecayStep, stTest.TotalBootstrapBurned)
	}
	for _, gv := range tComm {
		if bal := stTest.Ledger.BalanceOf(gv.Address); bal != 0 {
			t.Fatalf("genesis validator %s Balance = %d, want 0", gv.Address.Short(), bal)
		}
		if locked := stTest.Ledger.LockedBondOf(gv.Address); locked != 0 {
			t.Fatalf("genesis validator %s LockedBond = %d, want 0", gv.Address.Short(), locked)
		}
		if stTest.BootstrapInitialStakes[gv.Address] != gv.VotingPower || stTest.BootstrapValidatorStakes[gv.Address] != gv.VotingPower {
			t.Fatalf("bootstrap stakes mismatch for %s", gv.Address.Short())
		}
	}
	if err := stTest.CheckDualConservation(); err != nil {
		t.Fatalf("CheckDualConservation failed: %v", err)
	}

	// Non-zero genesis balance on testnet/mainnet must be rejected.
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, tComm, map[ncrypto.Address]uint64{v0.Address: 1}); err == nil {
		t.Fatalf("expected non-zero genesis balance on testnet to be rejected")
	}
	if _, err := NewBondingStateV11("mainnet", tSched, tPol, tSunset, tComm, map[ncrypto.Address]uint64{v0.Address: 1}); err == nil {
		t.Fatalf("expected non-zero genesis balance on mainnet to be rejected")
	}

	// Mainnet init also has TotalGenesis == 0 and Balances == LockedBonds == 0.
	mSched, mPol, mSunset := v11BondMainnetPolicies()
	stMain, err := NewBondingStateV11("mainnet", mSched, mPol, mSunset, tComm, nil)
	if err != nil {
		t.Fatalf("mainnet init failed: %v", err)
	}
	if stMain.Ledger.TotalGenesis() != 0 || stMain.Ledger.BalanceOf(v0.Address) != 0 || stMain.Ledger.LockedBondOf(v0.Address) != 0 {
		t.Fatalf("mainnet zero-premine invariant violated")
	}
	if err := stMain.CheckDualConservation(); err != nil {
		t.Fatalf("mainnet CheckDualConservation: %v", err)
	}

	// 2. Min bound: exactly Min accepted, Min-1 rejected.
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
	}, nil); err != nil {
		t.Fatalf("InitialBootstrapWeight == Min should be accepted, got %v", err)
	}
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets - 1},
	}, nil); !errors.Is(err, ErrBootstrapWeightBounds) {
		t.Fatalf("InitialBootstrapWeight == Min-1: got %v, want ErrBootstrapWeightBounds", err)
	}

	// 3. Upper bound under testnet policy (S_handover = 1,000 NOE < MaxBootstrapVotingPower = 100,000 NOE).
	if tSunset.SunsetHandoverStakeNoets >= protocol.MaxBootstrapVotingPower {
		t.Fatalf("expected testnet S_handover < MaxBootstrapVotingPower")
	}
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: tSunset.SunsetHandoverStakeNoets},
	}, nil); err != nil {
		t.Fatalf("InitialBootstrapWeight == testnet S_handover should pass, got %v", err)
	}
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: tSunset.SunsetHandoverStakeNoets + 1},
	}, nil); !errors.Is(err, ErrBootstrapWeightBounds) {
		t.Fatalf("InitialBootstrapWeight == testnet S_handover+1: got %v, want ErrBootstrapWeightBounds", err)
	}

	// 4. Upper bound under valid custom policy with S_handover > MaxBootstrapVotingPower.
	customSunset := mSunset
	customSunset.SunsetHandoverStakeNoets = 2 * protocol.MaxBootstrapVotingPower // 200,000 NOE <= MaxTotalVotingPower
	if err := protocol.ValidatePolicyV3(mPol, customSunset); err != nil {
		t.Fatalf("custom policy with S_handover > MaxBootstrapVotingPower must be valid: %v", err)
	}
	if _, err := NewBondingStateV11("mainnet", mSched, mPol, customSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: protocol.MaxBootstrapVotingPower},
	}, nil); err != nil {
		t.Fatalf("InitialBootstrapWeight == MaxBootstrapVotingPower should pass, got %v", err)
	}
	if _, err := NewBondingStateV11("mainnet", mSched, mPol, customSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: protocol.MaxBootstrapVotingPower + 1},
	}, nil); !errors.Is(err, ErrBootstrapWeightBounds) {
		t.Fatalf("InitialBootstrapWeight == MaxBootstrapVotingPower+1: got %v, want ErrBootstrapWeightBounds", err)
	}

	// 5. uint64 sum overflow in genesis voting_power must be rejected.
	if _, err := NewBondingStateV11("mainnet", mSched, mPol, customSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: (1 << 63)},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: (1 << 63)},
	}, nil); !errors.Is(err, ErrBootstrapWeightOverflow) {
		t.Fatalf("voting_power sum overflow: got %v, want ErrBootstrapWeightOverflow", err)
	}

	// 6. ActivePower overflow guard.
	ov := stTest.Clone()
	ov.BootstrapValidatorStakes[v0.Address] = math.MaxUint64
	ov.ValidatorStakes[v0.Address] = 1
	if _, err := ov.ActivePower(v0.Address); !errors.Is(err, ErrBootstrapWeightOverflow) {
		t.Fatalf("ActivePower overflow: got %v, want ErrBootstrapWeightOverflow", err)
	}

	// 7. Per-validator floor: Min-1 and Min+5 have a valid combined sum
	// (2*Min+4 <= testnet S_handover), so ONLY the per-validator floor rejects it.
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets - 1},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets + 5},
	}, nil); !errors.Is(err, ErrBootstrapWeightBounds) {
		t.Fatalf("per-validator Min-1 with valid total sum: got %v, want ErrBootstrapWeightBounds", err)
	}

	// 8. Address / PubKey mismatch must be rejected with ErrAddressMismatch.
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v1.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
	}, nil); !errors.Is(err, ncrypto.ErrAddressMismatch) {
		t.Fatalf("address/pubkey mismatch: got %v, want ErrAddressMismatch", err)
	}
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: nil, VotingPower: MinValidatorStakeNoets},
	}, nil); !errors.Is(err, ncrypto.ErrAddressMismatch) {
		t.Fatalf("empty pubkey: got %v, want ErrAddressMismatch", err)
	}

	// 9. Duplicate genesis validator address must be rejected with ErrDuplicateValidator.
	if _, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
	}, nil); !errors.Is(err, ErrDuplicateValidator) {
		t.Fatalf("duplicate genesis validator address: got %v, want ErrDuplicateValidator", err)
	}
}

// TestV11_09_MixedUnstakeOrderAndRemainingFloor covers requirement (b):
//   - Bootstrap-first deduction order for X < B, X == B, B < X < B+N, X == B+N, X > B+N;
//   - Remaining stake floor checked strictly on combined ActivePower (including bootstrap-only);
//   - Staking floor checked strictly on NOE portion only (bootstrap does not count toward NOE stake floor).
func TestV11_09_MixedUnstakeOrderAndRemainingFloor(t *testing.T) {
	v0 := v11BondKey(t, "b-v0")
	proposer := v11BondKey(t, "b-prop")
	sched, pol, sunset := v11BondTestnetPolicies()

	B := 200 * protocol.NoetsPerNOE
	N := 200 * protocol.NoetsPerNOE
	makeMixed := func(t *testing.T) *BondingStateV11 {
		t.Helper()
		st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: B},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		st.Ledger.Mint(v0.Address, 500*protocol.NoetsPerNOE)
		// Architect ruling: staking < MinValidatorStakeNoets NOE fails even though B == 200 NOE.
		if err := st.ApplyValidatorStake(v0.Address, v0.PublicKeyBytes(), MinValidatorStakeNoets-1, 0, proposer.Address); !errors.Is(err, ErrInsufficientStake) {
			t.Fatalf("stake < Min NOE with bootstrap present: got %v, want ErrInsufficientStake", err)
		}
		if err := st.ApplyValidatorStake(v0.Address, v0.PublicKeyBytes(), N, 0, proposer.Address); err != nil {
			t.Fatalf("stake N failed: %v", err)
		}
		if st.BootstrapValidatorStakes[v0.Address] != B {
			t.Fatalf("bootstrap weight changed on stake: got %d want %d", st.BootstrapValidatorStakes[v0.Address], B)
		}
		return st
	}

	const h = uint64(5)
	wantUnlock := h + sched.EpochDuration()

	// Case 1: X < B (100 NOE) -> only BootstrapUnbondingQueue gets 100 NOE.
	t.Run("X_LessThan_B", func(t *testing.T) {
		st := makeMixed(t)
		X := 100 * protocol.NoetsPerNOE
		if err := st.ApplyValidatorUnstake(v0.Address, X, 0, proposer.Address, h); err != nil {
			t.Fatal(err)
		}
		if st.BootstrapValidatorStakes[v0.Address] != B-X || st.ValidatorStakes[v0.Address] != N {
			t.Fatalf("unexpected remaining stakes: boot=%d noe=%d", st.BootstrapValidatorStakes[v0.Address], st.ValidatorStakes[v0.Address])
		}
		if len(st.BootstrapUnbondingQueue) != 1 || st.BootstrapUnbondingQueue[0] != (BootstrapUnbondingEntry{v0.Address, X, wantUnlock}) {
			t.Fatalf("unexpected BootstrapUnbondingQueue: %+v", st.BootstrapUnbondingQueue)
		}
		if len(st.UnbondingQueue) != 0 {
			t.Fatalf("UnbondingQueue should be empty for X < B, got %+v", st.UnbondingQueue)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})

	// Case 2: X == B (200 NOE) -> Bootstrap fully exits to queue, NOE untouched.
	t.Run("X_Equals_B", func(t *testing.T) {
		st := makeMixed(t)
		if err := st.ApplyValidatorUnstake(v0.Address, B, 0, proposer.Address, h); err != nil {
			t.Fatal(err)
		}
		if st.BootstrapValidatorStakes[v0.Address] != 0 || st.ValidatorStakes[v0.Address] != N {
			t.Fatalf("unexpected stakes: boot=%d noe=%d", st.BootstrapValidatorStakes[v0.Address], st.ValidatorStakes[v0.Address])
		}
		if len(st.BootstrapUnbondingQueue) != 1 || st.BootstrapUnbondingQueue[0].Amount != B || st.BootstrapUnbondingQueue[0].UnlockHeight != wantUnlock {
			t.Fatalf("unexpected BootstrapUnbondingQueue: %+v", st.BootstrapUnbondingQueue)
		}
		if len(st.UnbondingQueue) != 0 {
			t.Fatalf("UnbondingQueue should be empty for X == B, got %+v", st.UnbondingQueue)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})

	// Case 3: B < X < B+N (250 NOE) -> creates TWO entries (200 NOE bootstrap + 50 NOE real NOE).
	t.Run("B_LessThan_X_LessThan_BPlusN", func(t *testing.T) {
		st := makeMixed(t)
		X := 250 * protocol.NoetsPerNOE
		if err := st.ApplyValidatorUnstake(v0.Address, X, 0, proposer.Address, h); err != nil {
			t.Fatal(err)
		}
		if st.BootstrapValidatorStakes[v0.Address] != 0 || st.ValidatorStakes[v0.Address] != N-(X-B) {
			t.Fatalf("unexpected stakes: boot=%d noe=%d", st.BootstrapValidatorStakes[v0.Address], st.ValidatorStakes[v0.Address])
		}
		if len(st.BootstrapUnbondingQueue) != 1 || st.BootstrapUnbondingQueue[0] != (BootstrapUnbondingEntry{v0.Address, B, wantUnlock}) {
			t.Fatalf("unexpected BootstrapUnbondingQueue: %+v", st.BootstrapUnbondingQueue)
		}
		if len(st.UnbondingQueue) != 1 || st.UnbondingQueue[0] != (UnbondingEntry{v0.Address, X - B, wantUnlock}) {
			t.Fatalf("unexpected UnbondingQueue: %+v", st.UnbondingQueue)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})

	// Case 4: X == B+N (400 NOE) -> full exit succeeds even for sole validator (no ErrLastValidatorCannotLeave).
	t.Run("X_Equals_BPlusN_FullExit", func(t *testing.T) {
		st := makeMixed(t)
		if err := st.ApplyValidatorUnstake(v0.Address, B+N, 0, proposer.Address, h); err != nil {
			t.Fatalf("full exit should succeed without ErrLastValidatorCannotLeave, got %v", err)
		}
		ap, _ := st.ActivePower(v0.Address)
		if ap != 0 {
			t.Fatalf("ActivePower after full exit = %d, want 0", ap)
		}
		if len(st.BootstrapUnbondingQueue) != 1 || st.BootstrapUnbondingQueue[0].Amount != B {
			t.Fatalf("unexpected BootstrapUnbondingQueue: %+v", st.BootstrapUnbondingQueue)
		}
		if len(st.UnbondingQueue) != 1 || st.UnbondingQueue[0].Amount != N {
			t.Fatalf("unexpected UnbondingQueue: %+v", st.UnbondingQueue)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})

	// Case 5: X > B+N -> rejected with ErrInsufficientStakedAmount.
	t.Run("X_GreaterThan_BPlusN_Rejected", func(t *testing.T) {
		st := makeMixed(t)
		if err := st.ApplyValidatorUnstake(v0.Address, B+N+1, 0, proposer.Address, h); !errors.Is(err, ErrInsufficientStakedAmount) {
			t.Fatalf("X > B+N: got %v, want ErrInsufficientStakedAmount", err)
		}
	})

	// Case 6: Remaining floor boundary on combined ActivePower (both mixed and bootstrap-only).
	t.Run("RemainingFloorCheckedOnActivePower", func(t *testing.T) {
		// Mixed: B=200, N=200 -> leaving Min (300 unstake) accepted, leaving Min-1 (300+1) rejected.
		stOK := makeMixed(t)
		if err := stOK.ApplyValidatorUnstake(v0.Address, B+N-MinValidatorStakeNoets, 0, proposer.Address, h); err != nil {
			t.Fatalf("leaving exact Min ActivePower should succeed: %v", err)
		}
		stBad := makeMixed(t)
		if err := stBad.ApplyValidatorUnstake(v0.Address, B+N-(MinValidatorStakeNoets-1), 0, proposer.Address, h); !errors.Is(err, ErrInsufficientStake) {
			t.Fatalf("leaving Min-1 ActivePower: got %v, want ErrInsufficientStake", err)
		}

		// Bootstrap-only (B=200 NOE, N=0): catches RV #14 (checking NOE only instead of ActivePower)!
		stBootOnly, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: B},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Leaving Min-1 bootstrap (remNOE == 0, remActive == Min-1) MUST be rejected!
		if err := stBootOnly.ApplyValidatorUnstake(v0.Address, B-(MinValidatorStakeNoets-1), 0, proposer.Address, h); !errors.Is(err, ErrInsufficientStake) {
			t.Fatalf("bootstrap-only leaving Min-1 ActivePower: got %v, want ErrInsufficientStake", err)
		}
		// Leaving exact Min bootstrap (remNOE == 0, remActive == Min) MUST be accepted!
		if err := stBootOnly.ApplyValidatorUnstake(v0.Address, B-MinValidatorStakeNoets, 0, proposer.Address, h); err != nil {
			t.Fatalf("bootstrap-only leaving exact Min ActivePower should succeed: %v", err)
		}
		// Full exit of remaining Min MUST be accepted!
		if err := stBootOnly.ApplyValidatorUnstake(v0.Address, MinValidatorStakeNoets, 0, proposer.Address, h+1); err != nil {
			t.Fatalf("bootstrap-only full exit should succeed: %v", err)
		}
		if err := stBootOnly.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestV11_09_UnbondingMaturityAndBootstrapBurn covers requirement (c):
//   - UnlockHeight - 1 keeps both entries in queues;
//   - UnlockHeight unlocks NOE into Balances and burns Bootstrap into TotalBootstrapBurned;
//   - Bootstrap-only validator has Balance == 0 from genesis through full exit.
func TestV11_09_UnbondingMaturityAndBootstrapBurn(t *testing.T) {
	vMixed := v11BondKey(t, "c-mixed")
	vBootOnly := v11BondKey(t, "c-bootonly")
	proposer := v11BondKey(t, "c-prop")
	sched, pol, sunset := v11BondTestnetPolicies() // EpochDuration = 10

	st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: vMixed.Address, PubKey: vMixed.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		{Address: vBootOnly.Address, PubKey: vBootOnly.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Ledger.Mint(vMixed.Address, 150*protocol.NoetsPerNOE)
	if err := st.ApplyValidatorStake(vMixed.Address, vMixed.PublicKeyBytes(), 150*protocol.NoetsPerNOE, 0, proposer.Address); err != nil {
		t.Fatal(err)
	}
	if st.Ledger.BalanceOf(vMixed.Address) != 0 || st.Ledger.BalanceOf(vBootOnly.Address) != 0 {
		t.Fatalf("expected 0 liquid balances before unbonding")
	}

	const unstakeH = uint64(4)
	unlockH := unstakeH + sched.EpochDuration() // 14
	// Full exit for both validators at height 4.
	if err := st.ApplyValidatorUnstake(vMixed.Address, 350*protocol.NoetsPerNOE, 0, proposer.Address, unstakeH); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyValidatorUnstake(vBootOnly.Address, 300*protocol.NoetsPerNOE, 0, proposer.Address, unstakeH); err != nil {
		t.Fatal(err)
	}

	// At UnlockHeight - 1 (13): both queues still hold all entries.
	if err := st.ReleaseMaturedUnbondings(unlockH - 1); err != nil {
		t.Fatal(err)
	}
	if len(st.UnbondingQueue) != 1 || len(st.BootstrapUnbondingQueue) != 2 {
		t.Fatalf("at UnlockHeight-1 expected 1 NOE & 2 boot entries, got %d / %d", len(st.UnbondingQueue), len(st.BootstrapUnbondingQueue))
	}
	if st.Ledger.BalanceOf(vMixed.Address) != 0 || st.Ledger.BalanceOf(vBootOnly.Address) != 0 || st.TotalBootstrapBurned != 0 {
		t.Fatalf("premature unlock/burn at UnlockHeight-1")
	}

	// At UnlockHeight (14): NOE unlocks into Balances, bootstrap burns into TotalBootstrapBurned.
	if err := st.ReleaseMaturedUnbondings(unlockH); err != nil {
		t.Fatal(err)
	}
	if len(st.UnbondingQueue) != 0 || len(st.BootstrapUnbondingQueue) != 0 {
		t.Fatalf("expected both queues empty at UnlockHeight=%d, got %d / %d", unlockH, len(st.UnbondingQueue), len(st.BootstrapUnbondingQueue))
	}
	if bal := st.Ledger.BalanceOf(vMixed.Address); bal != 150*protocol.NoetsPerNOE {
		t.Fatalf("vMixed unlocked balance = %d, want %d (must NOT include bootstrap weight)", bal, 150*protocol.NoetsPerNOE)
	}
	if bal := st.Ledger.BalanceOf(vBootOnly.Address); bal != 0 {
		t.Fatalf("bootstrap-only validator balance = %d, want 0", bal)
	}
	if st.TotalBootstrapBurned != 500*protocol.NoetsPerNOE {
		t.Fatalf("TotalBootstrapBurned = %d, want %d", st.TotalBootstrapBurned, 500*protocol.NoetsPerNOE)
	}
	if err := st.CheckDualConservation(); err != nil {
		t.Fatalf("CheckDualConservation: %v", err)
	}
}

// TestV11_09_UnbondingSlashingAndWorstCaseTimeline covers requirement (d):
//   - Both unmatured queues slashed;
//   - UnlockHeight == H slashed by block H evidence (Evidence -> Txs -> Maturity);
//   - Worst-case timeline: full unstake at block u, last signable height u+1
//     under H+2 delay, real ValidateEvidenceV11-verified evidence included at
//     block u+EpochDuration (age = EpochDuration-1) slashes 100% of both queues;
//   - Entries matured in an earlier block are NOT slashed.
func TestV11_09_UnbondingSlashingAndWorstCaseTimeline(t *testing.T) {
	v0 := v11BondKey(t, "d-v0")
	v1 := v11BondKey(t, "d-v1")
	v2 := v11BondKey(t, "d-v2")
	vOffender := v11BondKey(t, "d-offender")
	sched, pol, sunset := v11BondTestnetPolicies() // EpochDuration = 10

	// Build a real Chain with matching schedule so the worst-case evidence at
	// height u+1 is genuinely validated by ValidateEvidenceV11(EvidenceValidateBlock, u+EpochDuration)!
	vs, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: vOffender.Address, PubKey: vOffender.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	alloc := map[ncrypto.Address]uint64{
		v0.Address:        500 * protocol.NoetsPerNOE,
		v1.Address:        500 * protocol.NoetsPerNOE,
		v2.Address:        500 * protocol.NoetsPerNOE,
		vOffender.Address: 500 * protocol.NoetsPerNOE,
	}
	keyMap := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address:        v0,
		v1.Address:        v1,
		v2.Address:        v2,
		vOffender.Address: vOffender,
	}
	ch, err := NewChainWithCommittee(sched, pol, v0, alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	ts := ch.Tip().Header.TimestampUnix
	for i := 0; i < 15; i++ {
		ts += 10
		v11ProduceBFTBlock(t, ch, keyMap, ts)
	}

	const u = uint64(5)
	lastSignH := u + 1                       // 6 (last height governed by V_{u+1} under H+2 delay)
	worstBlockH := u + sched.EpochDuration() // 15 (age = 15 - 6 = 9 == EpochDuration - 1)
	evWorst := v11SignEquivocation(t, vOffender, ch.GenesisHash(), lastSignH, 0, VoteTypeCommit, "worst-case")
	if err := ch.ValidateEvidenceV11(evWorst, EvidenceValidateBlock, worstBlockH); err != nil {
		t.Fatalf("worst-case evidence at h=%d must be valid at block H=%d (age=%d): %v", lastSignH, worstBlockH, worstBlockH-lastSignH, err)
	}

	// Setup BondingStateV11: vOffender holds both 200 NOE bootstrap + 300 NOE real NOE.
	st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		{Address: vOffender.Address, PubKey: vOffender.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Ledger.Mint(vOffender.Address, 300*protocol.NoetsPerNOE)
	if err := st.ApplyValidatorStake(vOffender.Address, vOffender.PublicKeyBytes(), 300*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
		t.Fatal(err)
	}

	// Block u=5: vOffender unstakes 100% of active power (200 boot + 300 NOE).
	unstakeTx, err := NewValidatorUnstakeTx(vOffender, 500*protocol.NoetsPerNOE, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ExecuteBlock(u, v0.Address, nil, []*Tx{unstakeTx}); err != nil {
		t.Fatalf("ExecuteBlock u=%d: %v", u, err)
	}
	if len(st.UnbondingQueue) != 1 || len(st.BootstrapUnbondingQueue) != 1 {
		t.Fatalf("expected 1 NOE & 1 boot unbonding entry after block u=%d", u)
	}
	if st.UnbondingQueue[0].UnlockHeight != worstBlockH || st.BootstrapUnbondingQueue[0].UnlockHeight != worstBlockH {
		t.Fatalf("unexpected UnlockHeight: noe=%d boot=%d want=%d",
			st.UnbondingQueue[0].UnlockHeight, st.BootstrapUnbondingQueue[0].UnlockHeight, worstBlockH)
	}

	// Blocks u+1 .. worstBlockH-1 (6..14): advance empty blocks; entries must NOT mature early!
	for h := u + 1; h < worstBlockH; h++ {
		if _, err := st.ExecuteBlock(h, v0.Address, nil, nil); err != nil {
			t.Fatalf("ExecuteBlock h=%d: %v", h, err)
		}
	}
	if len(st.UnbondingQueue) != 1 || len(st.BootstrapUnbondingQueue) != 1 {
		t.Fatalf("unbonding entries matured prematurely before worstBlockH=%d", worstBlockH)
	}

	// Block H = worstBlockH (15): evidence executes BEFORE maturity -> 100% of BOTH queues slashed!
	rep, err := st.ExecuteBlock(worstBlockH, v0.Address, []*EquivocationEvidence{evWorst}, nil)
	if err != nil {
		t.Fatalf("ExecuteBlock worstBlockH=%d: %v", worstBlockH, err)
	}
	if len(rep.Slashes) != 1 {
		t.Fatalf("expected 1 slash result, got %d", len(rep.Slashes))
	}
	sr := rep.Slashes[0]
	if sr.NOESlashed != 300*protocol.NoetsPerNOE || sr.BootstrapBurned != 200*protocol.NoetsPerNOE {
		t.Fatalf("worst-case timeline slash mismatch: NOESlashed=%d (want %d) BootstrapBurned=%d (want %d)",
			sr.NOESlashed, 300*protocol.NoetsPerNOE, sr.BootstrapBurned, 200*protocol.NoetsPerNOE)
	}
	if st.Ledger.BalanceOf(vOffender.Address) != 0 || st.Ledger.LockedBondOf(vOffender.Address) != 0 {
		t.Fatalf("offender retained NOE after worst-case slash: bal=%d locked=%d",
			st.Ledger.BalanceOf(vOffender.Address), st.Ledger.LockedBondOf(vOffender.Address))
	}
	if st.TotalBootstrapBurned != 200*protocol.NoetsPerNOE {
		t.Fatalf("TotalBootstrapBurned = %d, want %d", st.TotalBootstrapBurned, 200*protocol.NoetsPerNOE)
	}
	if err := st.CheckDualConservation(); err != nil {
		t.Fatal(err)
	}

	// Earlier matured entries are NOT slashed by later evidence.
	t.Run("AlreadyMaturedEntryNotSlashed", func(t *testing.T) {
		st2, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		st2.Ledger.Mint(vOffender.Address, 250*protocol.NoetsPerNOE)
		if err := st2.ApplyValidatorStake(vOffender.Address, vOffender.PublicKeyBytes(), 250*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
			t.Fatal(err)
		}
		// Unstake 150 NOE at block 2 -> UnlockHeight = 12 (leaves 100 NOE active).
		uTx, _ := NewValidatorUnstakeTx(vOffender, 150*protocol.NoetsPerNOE, 0, 0)
		if _, err := st2.ExecuteBlock(2, v0.Address, nil, []*Tx{uTx}); err != nil {
			t.Fatal(err)
		}
		// Block 12: matures the 150 NOE into liquid Balance.
		if _, err := st2.ExecuteBlock(12, v0.Address, nil, nil); err != nil {
			t.Fatal(err)
		}
		if st2.Ledger.BalanceOf(vOffender.Address) != 150*protocol.NoetsPerNOE {
			t.Fatalf("expected 150 NOE unlocked at block 12")
		}
		// Block 13: evidence slashes only remaining 100 NOE active stake, NOT the 150 NOE matured at block 12.
		ev13 := v11BondMakePrevalidatedEvidence(ch.GenesisHash(), vOffender, 10, 0)
		rep13, err := st2.ExecuteBlock(13, v0.Address, []*EquivocationEvidence{ev13}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rep13.Slashes[0].NOESlashed != 100*protocol.NoetsPerNOE {
			t.Fatalf("slashed %d, want 100 NOE (must not slash already-matured 150 NOE)", rep13.Slashes[0].NOESlashed)
		}
		if st2.Ledger.BalanceOf(vOffender.Address) != 150*protocol.NoetsPerNOE {
			t.Fatalf("already-matured liquid balance was altered: got %d", st2.Ledger.BalanceOf(vOffender.Address))
		}
		if err := st2.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestV11_09_SlashSplitFloorSelfAndBootstrapOnly covers requirement (e):
//   - floor(noeSlashable * 1000 / 10000) for Min+0, Min+7, Min+9, reward + burned == noeSlashable;
//   - proposer == offender burns 100%;
//   - bootstrap-only offender gives 0 proposer reward and never increases total liquid Balances.
func TestV11_09_SlashSplitFloorSelfAndBootstrapOnly(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	proposer := v11BondKey(t, "e-proposer")
	offender := v11BondKey(t, "e-offender")
	gen := sha256.Sum256([]byte("e-gen"))

	// 1. Floor rounding across remainder cases Min+0, Min+7, Min+9.
	for _, extra := range []uint64{0, 7, 9} {
		t.Run(fmt.Sprintf("NOEFloor_MinPlus%d", extra), func(t *testing.T) {
			st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
				{Address: proposer.Address, PubKey: proposer.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			amt := MinValidatorStakeNoets + extra
			st.Ledger.Mint(offender.Address, amt)
			if err := st.ApplyValidatorStake(offender.Address, offender.PublicKeyBytes(), amt, 0, proposer.Address); err != nil {
				t.Fatal(err)
			}
			ev := v11BondMakePrevalidatedEvidence(gen, offender, 3, 0)
			res, err := st.ApplyEvidence(ev, proposer.Address)
			if err != nil {
				t.Fatal(err)
			}
			wantReward := (amt * EquivocationProposerBps) / protocol.BasisPoints // exact floor
			wantBurn := amt - wantReward
			if res.NOESlashed != amt || res.NOEProposerReward != wantReward || res.NOEBurned != wantBurn {
				t.Fatalf("amt=%d: got reward=%d burn=%d, want reward=%d burn=%d", amt, res.NOEProposerReward, res.NOEBurned, wantReward, wantBurn)
			}
			if res.NOEProposerReward+res.NOEBurned != amt {
				t.Fatalf("reward + burn != amt")
			}
			if st.Ledger.BalanceOf(proposer.Address) != wantReward {
				t.Fatalf("proposer balance = %d, want %d", st.Ledger.BalanceOf(proposer.Address), wantReward)
			}
			if err := st.CheckDualConservation(); err != nil {
				t.Fatal(err)
			}
		})
	}

	// 2. Self-slashing (proposer == offender): 100% burned, 0 reward.
	t.Run("ProposerIsOffender_100PercentBurned", func(t *testing.T) {
		st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: proposer.Address, PubKey: proposer.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		amt := MinValidatorStakeNoets + 7
		st.Ledger.Mint(offender.Address, amt)
		if err := st.ApplyValidatorStake(offender.Address, offender.PublicKeyBytes(), amt, 0, proposer.Address); err != nil {
			t.Fatal(err)
		}
		ev := v11BondMakePrevalidatedEvidence(gen, offender, 4, 0)
		res, err := st.ApplyEvidence(ev, offender.Address)
		if err != nil {
			t.Fatal(err)
		}
		if res.NOEProposerReward != 0 || res.NOEBurned != amt || st.Ledger.BalanceOf(offender.Address) != 0 {
			t.Fatalf("self-slash must burn 100%%: got reward=%d burn=%d bal=%d",
				res.NOEProposerReward, res.NOEBurned, st.Ledger.BalanceOf(offender.Address))
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})

	// 3. Bootstrap-only offender: 0 NOE reward, total liquid Balances unchanged.
	t.Run("BootstrapOnlyOffender_ZeroRewardNoNOEMinted", func(t *testing.T) {
		st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: proposer.Address, PubKey: proposer.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			{Address: offender.Address, PubKey: offender.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sumBalBefore := uint64(0)
		for _, bal := range st.Ledger.BalancesSnapshot() {
			sumBalBefore += bal
		}
		ev := v11BondMakePrevalidatedEvidence(gen, offender, 5, 0)
		res, err := st.ApplyEvidence(ev, proposer.Address)
		if err != nil {
			t.Fatal(err)
		}
		if res.NOESlashed != 0 || res.NOEProposerReward != 0 || res.NOEBurned != 0 || res.BootstrapBurned != 300*protocol.NoetsPerNOE {
			t.Fatalf("unexpected bootstrap-only slash result: %+v", res)
		}
		sumBalAfter := uint64(0)
		for _, bal := range st.Ledger.BalancesSnapshot() {
			sumBalAfter += bal
		}
		if sumBalAfter != sumBalBefore || st.Ledger.BalanceOf(proposer.Address) != 0 || st.Ledger.TotalBurned() != 0 {
			t.Fatalf("bootstrap slash leaked into NOE ledger: balBefore=%d balAfter=%d propBal=%d noeBurned=%d",
				sumBalBefore, sumBalAfter, st.Ledger.BalanceOf(proposer.Address), st.Ledger.TotalBurned())
		}
		if st.TotalBootstrapBurned != 300*protocol.NoetsPerNOE {
			t.Fatalf("TotalBootstrapBurned = %d, want %d", st.TotalBootstrapBurned, 300*protocol.NoetsPerNOE)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
	})
}

// TestV11_09_PermanentTombstoneAndZeroSlashable covers requirement (f):
//   - Slashed offender enters TombstonedValidators even when slashable amount == 0;
//   - Tombstoned validator staking returns ErrValidatorTombstoned even when Balance == 0;
//   - ActivePower == 0 after tombstoning;
//   - Subsequent evidence at a different height executes cleanly with 0 slashed;
//   - Duplicate (Offender, Height) rejected with ErrDuplicateEvidence.
func TestV11_09_PermanentTombstoneAndZeroSlashable(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	v0 := v11BondKey(t, "f-v0")
	offZero := v11BondKey(t, "f-zero-stake-offender")
	gen := sha256.Sum256([]byte("f-gen"))

	st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Offender has 0 active stake and 0 unbonding stake (e.g., already exited earlier).
	evH3 := v11BondMakePrevalidatedEvidence(gen, offZero, 3, 0)
	res, err := st.ApplyEvidence(evH3, v0.Address)
	if err != nil {
		t.Fatalf("zero-slashable evidence must execute cleanly: %v", err)
	}
	if res.NOESlashed != 0 || res.BootstrapBurned != 0 {
		t.Fatalf("expected 0 slashed, got %+v", res)
	}
	if !st.TombstonedValidators[offZero.Address] {
		t.Fatalf("offender with 0 slashable stake MUST enter TombstonedValidators")
	}
	if ap, err := st.ActivePower(offZero.Address); err != nil || ap != 0 {
		t.Fatalf("tombstoned ActivePower = %d (err=%v), want 0", ap, err)
	}

	// Tombstoned validator with 0 balance (insufficient funds!) MUST still get ErrValidatorTombstoned.
	if st.Ledger.BalanceOf(offZero.Address) != 0 {
		t.Fatalf("expected 0 balance for offZero")
	}
	if err := st.ApplyValidatorStake(offZero.Address, offZero.PublicKeyBytes(), MinValidatorStakeNoets, 1_000, v0.Address); !errors.Is(err, ErrValidatorTombstoned) {
		t.Fatalf("tombstoned stake with 0 balance: got %v, want ErrValidatorTombstoned (must run before balance check)", err)
	}

	// Tombstoned validator with plenty of balance ALSO gets ErrValidatorTombstoned.
	st.Ledger.Mint(offZero.Address, 500*protocol.NoetsPerNOE)
	if err := st.ApplyValidatorStake(offZero.Address, offZero.PublicKeyBytes(), MinValidatorStakeNoets, 1_000, v0.Address); !errors.Is(err, ErrValidatorTombstoned) {
		t.Fatalf("tombstoned stake with sufficient balance: got %v, want ErrValidatorTombstoned", err)
	}

	// Another valid evidence for offZero at a DIFFERENT height h=4 executes cleanly with 0 slashed.
	evH4 := v11BondMakePrevalidatedEvidence(gen, offZero, 4, 0)
	res2, err := st.ApplyEvidence(evH4, v0.Address)
	if err != nil {
		t.Fatalf("second height evidence for tombstoned offender failed: %v", err)
	}
	if res2.NOESlashed != 0 || res2.BootstrapBurned != 0 {
		t.Fatalf("expected 0 slashed on second evidence, got %+v", res2)
	}

	// Duplicate (offZero, h=3) MUST be rejected with ErrDuplicateEvidence.
	if _, err := st.ApplyEvidence(evH3, v0.Address); !errors.Is(err, ErrDuplicateEvidence) {
		t.Fatalf("duplicate (Offender, Height): got %v, want ErrDuplicateEvidence", err)
	}
	if err := st.CheckDualConservation(); err != nil {
		t.Fatal(err)
	}
}

// TestV11_09_NonConvertibilityRandomized3x10000 covers requirement (g):
// 3 fixed seeds x 10,000 randomized operations (stake, unstake, maturity,
// slashing, transfer, mint) verifying after EVERY SINGLE step:
//   - dual conservation holds (NOE + Bootstrap);
//   - LiveBootstrapWeight is monotonically non-increasing;
//   - TotalBootstrapBurned is monotonically non-decreasing;
//   - InitialBootstrapWeight & BootstrapInitialStakes are immutable;
//   - TotalGenesis == 0;
//   - a dedicated bootstrap-only validator never gains liquid Balance or LockedBond.
func TestV11_09_NonConvertibilityRandomized3x10000(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	// Pre-generate 8 actors once so all 3 seeds run fast (< 0.5s total).
	actors := make([]*ncrypto.KeyPair, 8)
	for i := range actors {
		actors[i] = v11BondKey(t, fmt.Sprintf("g-actor-%d", i))
	}
	gen := sha256.Sum256([]byte("g-gen"))
	seeds := []uint64{2026121701, 2026121702, 2026121703}

	for _, seed := range seeds {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

			// Actors 0..3 are genesis bootstrap validators (total 1,000 NOE == S_handover).
			// Actor 0 is kept bootstrap-only (never receives transfers or mints).
			comm := []BootstrapGenesisValidatorV11{
				{Address: actors[0].Address, PubKey: actors[0].PublicKeyBytes(), VotingPower: 250 * protocol.NoetsPerNOE},
				{Address: actors[1].Address, PubKey: actors[1].PublicKeyBytes(), VotingPower: 250 * protocol.NoetsPerNOE},
				{Address: actors[2].Address, PubKey: actors[2].PublicKeyBytes(), VotingPower: 250 * protocol.NoetsPerNOE},
				{Address: actors[3].Address, PubKey: actors[3].PublicKeyBytes(), VotingPower: 250 * protocol.NoetsPerNOE},
			}
			st, err := NewBondingStateV11("testnet", sched, pol, sunset, comm, nil)
			if err != nil {
				t.Fatal(err)
			}
			initBootSnapshot := make(map[ncrypto.Address]uint64, len(comm))
			for _, gv := range comm {
				initBootSnapshot[gv.Address] = gv.VotingPower
			}
			initBootTotal := st.InitialBootstrapWeight

			prevBootLive, err := st.LiveBootstrapWeight()
			if err != nil {
				t.Fatal(err)
			}
			prevBootBurned := st.TotalBootstrapBurned
			prevMinted := st.Ledger.TotalMinted()

			blockH := uint64(1)
			evHeightCounter := uint64(1)

			for step := 0; step < 10_000; step++ {
				op := rng.IntN(6)
				proposer := actors[1+rng.IntN(len(actors)-1)] // exclude actor[0] so actor[0] stays strictly bootstrap-only
				mintedThisStep := false

				switch op {
				case 0: // Mint NOE to non-actor[0]
					dst := actors[1+rng.IntN(len(actors)-1)]
					amt := uint64(1+rng.IntN(300)) * protocol.NoetsPerNOE
					st.Ledger.Mint(dst.Address, amt)
					mintedThisStep = true

				case 1: // Transfer between non-actor[0] accounts
					src := actors[1+rng.IntN(len(actors)-1)]
					dst := actors[1+rng.IntN(len(actors)-1)]
					bal := st.Ledger.BalanceOf(src.Address)
					if bal > 0 {
						amt := uint64(rng.IntN(int(min(bal, 50*protocol.NoetsPerNOE)) + 1))
						fee := uint64(rng.IntN(1000))
						_ = st.ApplyTransfer(src.Address, dst.Address, amt, fee, proposer.Address)
					}

				case 2: // Stake NOE
					a := actors[1+rng.IntN(len(actors)-1)]
					amt := MinValidatorStakeNoets + uint64(rng.IntN(200))*protocol.NoetsPerNOE + uint64(rng.IntN(17))
					fee := uint64(rng.IntN(500))
					_ = st.ApplyValidatorStake(a.Address, a.PublicKeyBytes(), amt, fee, proposer.Address)

				case 3: // Unstake (includes actor[0]!)
					a := actors[rng.IntN(len(actors))]
					ap, _ := st.ActivePower(a.Address)
					if ap > 0 {
						var amt uint64
						switch rng.IntN(3) {
						case 0:
							amt = ap // full exit
						case 1:
							if ap > MinValidatorStakeNoets {
								amt = 1 + uint64(rng.IntN(int(min(ap-MinValidatorStakeNoets, 150*protocol.NoetsPerNOE))))
							} else {
								amt = ap
							}
						case 2:
							amt = ap + 1 // invalid over-unstake (must fail without corrupting state)
						}
						fee := uint64(0)
						if a != actors[0] {
							fee = uint64(rng.IntN(500))
						}
						_ = st.ApplyValidatorUnstake(a.Address, amt, fee, proposer.Address, blockH)
					}

				case 4: // Advance block height and release matured unbondings
					blockH++
					if err := st.ReleaseMaturedUnbondings(blockH); err != nil {
						t.Fatalf("seed %d step %d ReleaseMaturedUnbondings(%d): %v", seed, step, blockH, err)
					}

				case 5: // Slash (occasionally, so validators survive long enough to exercise many ops)
					if rng.IntN(50) == 0 {
						off := actors[rng.IntN(len(actors))]
						evHeightCounter++
						ev := v11BondMakePrevalidatedEvidence(gen, off, evHeightCounter, 0)
						// Occasionally test self-slash too (when off != actors[0]).
						propAddr := proposer.Address
						if off != actors[0] && rng.IntN(3) == 0 {
							propAddr = off.Address
						}
						if _, err := st.ApplyEvidence(ev, propAddr); err != nil {
							t.Fatalf("seed %d step %d ApplyEvidence: %v", seed, step, err)
						}
					}
				}

				// Check invariants after EVERY SINGLE step.
				if err := st.CheckDualConservation(); err != nil {
					t.Fatalf("seed %d step %d (op=%d) CheckDualConservation failed: %v", seed, step, op, err)
				}
				curBootLive, err := st.LiveBootstrapWeight()
				if err != nil {
					t.Fatalf("seed %d step %d LiveBootstrapWeight: %v", seed, step, err)
				}
				if curBootLive > prevBootLive {
					t.Fatalf("seed %d step %d: LiveBootstrapWeight increased %d -> %d", seed, step, prevBootLive, curBootLive)
				}
				if st.TotalBootstrapBurned < prevBootBurned {
					t.Fatalf("seed %d step %d: TotalBootstrapBurned decreased %d -> %d", seed, step, prevBootBurned, st.TotalBootstrapBurned)
				}
				if st.InitialBootstrapWeight != initBootTotal {
					t.Fatalf("seed %d step %d: InitialBootstrapWeight mutated %d -> %d", seed, step, initBootTotal, st.InitialBootstrapWeight)
				}
				for addr, want := range initBootSnapshot {
					if st.BootstrapInitialStakes[addr] != want {
						t.Fatalf("seed %d step %d: BootstrapInitialStakes[%s] mutated", seed, step, addr.Short())
					}
				}
				if st.Ledger.BalanceOf(actors[0].Address) != 0 || st.Ledger.LockedBondOf(actors[0].Address) != 0 {
					t.Fatalf("seed %d step %d: bootstrap-only actor[0] gained NOE bal=%d locked=%d",
						seed, step, st.Ledger.BalanceOf(actors[0].Address), st.Ledger.LockedBondOf(actors[0].Address))
				}
				if !mintedThisStep && st.Ledger.TotalMinted() != prevMinted {
					t.Fatalf("seed %d step %d (op=%d): TotalMinted changed without Mint (%d -> %d)",
						seed, step, op, prevMinted, st.Ledger.TotalMinted())
				}

				prevBootLive = curBootLive
				prevBootBurned = st.TotalBootstrapBurned
				prevMinted = st.Ledger.TotalMinted()
			}
		})
	}
}

// TestV11_09_CloneDeepCopyIsolation covers requirement (h):
// mutating every map, both unbonding queues, and Ledger on the clone never
// affects the original, and mutating the original never affects the clone.
func TestV11_09_CloneDeepCopyIsolation(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	v0 := v11BondKey(t, "h-v0")
	v1 := v11BondKey(t, "h-v1")
	v2 := v11BondKey(t, "h-v2")
	gen := sha256.Sum256([]byte("h-gen"))

	orig, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 250 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 250 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	orig.Ledger.Mint(v0.Address, 400*protocol.NoetsPerNOE)
	orig.Ledger.Mint(v1.Address, 400*protocol.NoetsPerNOE)
	if err := orig.ApplyValidatorStake(v0.Address, v0.PublicKeyBytes(), 200*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
		t.Fatal(err)
	}
	// Create entries in both unbonding queues via mixed unstake of 300 NOE (250 boot + 50 NOE).
	if err := orig.ApplyValidatorUnstake(v0.Address, 300*protocol.NoetsPerNOE, 0, v0.Address, 2); err != nil {
		t.Fatal(err)
	}
	// Populate TombstonedValidators & SlashedEquivocations via v2.
	if _, err := orig.ApplyEvidence(v11BondMakePrevalidatedEvidence(gen, v2, 2, 0), v0.Address); err != nil {
		t.Fatal(err)
	}

	cp := orig.Clone()

	// Snapshot expected values on orig.
	origV0Stake := orig.ValidatorStakes[v0.Address]
	origV1Boot := orig.BootstrapValidatorStakes[v1.Address]
	origV0InitBoot := orig.BootstrapInitialStakes[v0.Address]
	origV0Pub0 := orig.ValidatorPubKeys[v0.Address][0]
	origNOEQueue0 := orig.UnbondingQueue[0]
	origBootQueue0 := orig.BootstrapUnbondingQueue[0]
	origV0Bal := orig.Ledger.BalanceOf(v0.Address)
	origV0Locked := orig.Ledger.LockedBondOf(v0.Address)

	// Mutate EVERY map, BOTH queue slices (in-place element + append), and Ledger on cp.
	cp.ValidatorStakes[v0.Address] = 999
	cp.BootstrapValidatorStakes[v1.Address] = 888
	cp.BootstrapInitialStakes[v0.Address] = 777
	cp.ValidatorPubKeys[v0.Address][0] ^= 0xff
	cp.UnbondingQueue[0].Amount = 12345
	cp.UnbondingQueue = append(cp.UnbondingQueue, UnbondingEntry{Validator: v1.Address, Amount: 1, UnlockHeight: 99})
	cp.BootstrapUnbondingQueue[0].Amount = 54321
	cp.BootstrapUnbondingQueue = append(cp.BootstrapUnbondingQueue, BootstrapUnbondingEntry{Validator: v1.Address, Amount: 2, UnlockHeight: 99})
	cp.TombstonedValidators[v0.Address] = true
	cp.SlashedEquivocations["extra-key"] = true
	cp.Ledger.Mint(v0.Address, 999)
	_ = cp.Ledger.LockBond(v0.Address, 10)

	// Assert orig is 100% untouched.
	if orig.ValidatorStakes[v0.Address] != origV0Stake {
		t.Fatalf("orig.ValidatorStakes mutated by clone")
	}
	if orig.BootstrapValidatorStakes[v1.Address] != origV1Boot {
		t.Fatalf("orig.BootstrapValidatorStakes mutated by clone")
	}
	if orig.BootstrapInitialStakes[v0.Address] != origV0InitBoot {
		t.Fatalf("orig.BootstrapInitialStakes mutated by clone")
	}
	if orig.ValidatorPubKeys[v0.Address][0] != origV0Pub0 {
		t.Fatalf("orig.ValidatorPubKeys byte slice aliased by clone")
	}
	if len(orig.UnbondingQueue) != 1 || orig.UnbondingQueue[0] != origNOEQueue0 {
		t.Fatalf("orig.UnbondingQueue aliased/mutated by clone: %+v", orig.UnbondingQueue)
	}
	if len(orig.BootstrapUnbondingQueue) != 1 || orig.BootstrapUnbondingQueue[0] != origBootQueue0 {
		t.Fatalf("orig.BootstrapUnbondingQueue aliased/mutated by clone: %+v", orig.BootstrapUnbondingQueue)
	}
	if orig.TombstonedValidators[v0.Address] {
		t.Fatalf("orig.TombstonedValidators mutated by clone")
	}
	if orig.SlashedEquivocations["extra-key"] {
		t.Fatalf("orig.SlashedEquivocations mutated by clone")
	}
	if orig.Ledger.BalanceOf(v0.Address) != origV0Bal || orig.Ledger.LockedBondOf(v0.Address) != origV0Locked {
		t.Fatalf("orig.Ledger mutated by clone")
	}

	// Reverse direction: mutate orig and assert cp2 (fresh clone) is unaffected.
	cp2 := orig.Clone()
	orig.ValidatorStakes[v0.Address] = 111
	orig.BootstrapValidatorStakes[v1.Address] = 222
	orig.BootstrapInitialStakes[v0.Address] = 333
	orig.ValidatorPubKeys[v0.Address][0] ^= 0xaa
	orig.UnbondingQueue[0].Amount = 444
	orig.BootstrapUnbondingQueue[0].Amount = 555
	orig.TombstonedValidators[v1.Address] = true
	orig.SlashedEquivocations["orig-extra"] = true
	orig.Ledger.Mint(v1.Address, 777)

	if cp2.ValidatorStakes[v0.Address] != origV0Stake ||
		cp2.BootstrapValidatorStakes[v1.Address] != origV1Boot ||
		cp2.BootstrapInitialStakes[v0.Address] != origV0InitBoot ||
		cp2.ValidatorPubKeys[v0.Address][0] != origV0Pub0 ||
		cp2.UnbondingQueue[0] != origNOEQueue0 ||
		cp2.BootstrapUnbondingQueue[0] != origBootQueue0 ||
		cp2.TombstonedValidators[v1.Address] ||
		cp2.SlashedEquivocations["orig-extra"] ||
		cp2.Ledger.BalanceOf(v1.Address) != 400*protocol.NoetsPerNOE {
		t.Fatalf("clone cp2 was mutated by changes to original")
	}
	if bytes.Equal(orig.ValidatorPubKeys[v0.Address], cp2.ValidatorPubKeys[v0.Address]) {
		t.Fatalf("expected pubkey byte slices to diverge after mutating original")
	}
}

// assertBondingStateV11Equal compares every observable field of got against want,
// including Ledger balances, locked bonds, TotalGenesis, TotalMinted, TotalBurned,
// both unbonding queues, both active stake maps, BootstrapInitialStakes,
// ValidatorPubKeys, TombstonedValidators, SlashedEquivocations, and bootstrap counters.
func assertBondingStateV11Equal(t *testing.T, got, want *BondingStateV11) {
	t.Helper()
	if got.Network != want.Network {
		t.Fatalf("Network mismatch: got %q, want %q", got.Network, want.Network)
	}
	if got.Ledger.TotalGenesis() != want.Ledger.TotalGenesis() {
		t.Fatalf("Ledger.TotalGenesis mismatch: got %d, want %d", got.Ledger.TotalGenesis(), want.Ledger.TotalGenesis())
	}
	if got.Ledger.TotalMinted() != want.Ledger.TotalMinted() {
		t.Fatalf("Ledger.TotalMinted mismatch: got %d, want %d", got.Ledger.TotalMinted(), want.Ledger.TotalMinted())
	}
	if got.Ledger.TotalBurned() != want.Ledger.TotalBurned() {
		t.Fatalf("Ledger.TotalBurned mismatch: got %d, want %d", got.Ledger.TotalBurned(), want.Ledger.TotalBurned())
	}
	assertAddrUint64MapEqual(t, "Ledger.Balances", got.Ledger.BalancesSnapshot(), want.Ledger.BalancesSnapshot())
	assertAddrUint64MapEqual(t, "Ledger.LockedBonds", got.Ledger.LockedBondsSnapshot(), want.Ledger.LockedBondsSnapshot())
	assertAddrUint64MapEqual(t, "ValidatorStakes", got.ValidatorStakes, want.ValidatorStakes)
	assertAddrUint64MapEqual(t, "BootstrapValidatorStakes", got.BootstrapValidatorStakes, want.BootstrapValidatorStakes)
	assertAddrUint64MapEqual(t, "BootstrapInitialStakes", got.BootstrapInitialStakes, want.BootstrapInitialStakes)

	if len(got.UnbondingQueue) != len(want.UnbondingQueue) {
		t.Fatalf("UnbondingQueue len mismatch: got %d (%+v), want %d (%+v)",
			len(got.UnbondingQueue), got.UnbondingQueue, len(want.UnbondingQueue), want.UnbondingQueue)
	}
	for i := range want.UnbondingQueue {
		if got.UnbondingQueue[i] != want.UnbondingQueue[i] {
			t.Fatalf("UnbondingQueue[%d] mismatch: got %+v, want %+v", i, got.UnbondingQueue[i], want.UnbondingQueue[i])
		}
	}

	if len(got.BootstrapUnbondingQueue) != len(want.BootstrapUnbondingQueue) {
		t.Fatalf("BootstrapUnbondingQueue len mismatch: got %d (%+v), want %d (%+v)",
			len(got.BootstrapUnbondingQueue), got.BootstrapUnbondingQueue, len(want.BootstrapUnbondingQueue), want.BootstrapUnbondingQueue)
	}
	for i := range want.BootstrapUnbondingQueue {
		if got.BootstrapUnbondingQueue[i] != want.BootstrapUnbondingQueue[i] {
			t.Fatalf("BootstrapUnbondingQueue[%d] mismatch: got %+v, want %+v", i, got.BootstrapUnbondingQueue[i], want.BootstrapUnbondingQueue[i])
		}
	}

	if len(got.ValidatorPubKeys) != len(want.ValidatorPubKeys) {
		t.Fatalf("ValidatorPubKeys len mismatch: got %d, want %d", len(got.ValidatorPubKeys), len(want.ValidatorPubKeys))
	}
	for _, addr := range ncrypto.SortedAddressKeys(want.ValidatorPubKeys) {
		if !bytes.Equal(got.ValidatorPubKeys[addr], want.ValidatorPubKeys[addr]) {
			t.Fatalf("ValidatorPubKeys[%s] mismatch", addr.Short())
		}
	}

	if len(got.TombstonedValidators) != len(want.TombstonedValidators) {
		t.Fatalf("TombstonedValidators len mismatch: got %d, want %d", len(got.TombstonedValidators), len(want.TombstonedValidators))
	}
	for _, addr := range ncrypto.SortedAddressKeys(want.TombstonedValidators) {
		if got.TombstonedValidators[addr] != want.TombstonedValidators[addr] {
			t.Fatalf("TombstonedValidators[%s] mismatch: got %v, want %v", addr.Short(), got.TombstonedValidators[addr], want.TombstonedValidators[addr])
		}
	}

	if len(got.SlashedEquivocations) != len(want.SlashedEquivocations) {
		t.Fatalf("SlashedEquivocations len mismatch: got %d, want %d", len(got.SlashedEquivocations), len(want.SlashedEquivocations))
	}
	for _, k := range ncrypto.SortedKeys(want.SlashedEquivocations) {
		if got.SlashedEquivocations[k] != want.SlashedEquivocations[k] {
			t.Fatalf("SlashedEquivocations[%q] mismatch: got %v, want %v", k, got.SlashedEquivocations[k], want.SlashedEquivocations[k])
		}
	}

	if got.InitialBootstrapWeight != want.InitialBootstrapWeight {
		t.Fatalf("InitialBootstrapWeight mismatch: got %d, want %d", got.InitialBootstrapWeight, want.InitialBootstrapWeight)
	}
	if got.TotalBootstrapBurned != want.TotalBootstrapBurned {
		t.Fatalf("TotalBootstrapBurned mismatch: got %d, want %d", got.TotalBootstrapBurned, want.TotalBootstrapBurned)
	}
	if got.BootstrapDecayStep != want.BootstrapDecayStep {
		t.Fatalf("BootstrapDecayStep mismatch: got %d, want %d", got.BootstrapDecayStep, want.BootstrapDecayStep)
	}
}

func assertAddrUint64MapEqual(t *testing.T, name string, got, want map[ncrypto.Address]uint64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s len mismatch: got %d (%v), want %d (%v)", name, len(got), got, len(want), want)
	}
	for _, addr := range ncrypto.SortedAddressKeys(want) {
		gv, ok := got[addr]
		if !ok || gv != want[addr] {
			t.Fatalf("%s[%s] mismatch: got %d (present=%v), want %d", name, addr.Short(), gv, ok, want[addr])
		}
	}
}

// TestV11_09_DualConservationDetectsEachViolation verifies that each of the 6
// independent sub-checks in CheckDualConservation rejects a targeted single-fault
// state with ErrBondingConservation and a diagnostic message identifying the exact
// violated invariant.
func TestV11_09_DualConservationDetectsEachViolation(t *testing.T) {
	v0 := v11BondKey(t, "cons-v0")
	v1 := v11BondKey(t, "cons-v1")
	v2 := v11BondKey(t, "cons-v2")
	tSched, tPol, tSunset := v11BondTestnetPolicies()
	mSched, mPol, mSunset := v11BondMainnetPolicies()

	// Build a clean baseline testnet state where:
	//   - v0 & v1 hold bootstrap stakes (200 NOE each, total 400 NOE <= 1,000 NOE S_handover);
	//   - v0 & v1 each hold 200 NOE active real NOE stake;
	//   - v2 holds 200 NOE active real NOE stake (0 bootstrap) and 50 NOE in UnbondingQueue.
	makeBaseline := func(t *testing.T, network string, sched EpochSchedule, pol protocol.NichePolicy, sunset protocol.SunsetPolicyParams) *BondingStateV11 {
		t.Helper()
		st, err := NewBondingStateV11(network, sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatalf("NewBondingStateV11(%s): %v", network, err)
		}
		st.Ledger.Mint(v0.Address, 200*protocol.NoetsPerNOE)
		st.Ledger.Mint(v1.Address, 200*protocol.NoetsPerNOE)
		st.Ledger.Mint(v2.Address, 250*protocol.NoetsPerNOE)
		if err := st.ApplyValidatorStake(v0.Address, v0.PublicKeyBytes(), 200*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
			t.Fatal(err)
		}
		if err := st.ApplyValidatorStake(v1.Address, v1.PublicKeyBytes(), 200*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
			t.Fatal(err)
		}
		if err := st.ApplyValidatorStake(v2.Address, v2.PublicKeyBytes(), 250*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
			t.Fatal(err)
		}
		// Unstake 50 NOE from v2 so UnbondingQueue has a valid entry (leaving 200 NOE active).
		if err := st.ApplyValidatorUnstake(v2.Address, 50*protocol.NoetsPerNOE, 0, v0.Address, 2); err != nil {
			t.Fatal(err)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatalf("baseline state must pass CheckDualConservation: %v", err)
		}
		return st
	}

	// (a) Tombstoned validator retains active ValidatorStakes OR BootstrapValidatorStakes.
	t.Run("a_TombstonedRetainsValidatorStakes", func(t *testing.T) {
		st := makeBaseline(t, "testnet", tSched, tPol, tSunset)
		// v2 has active NOE ValidatorStakes (200 NOE) and 0 bootstrap weight; all other checks remain valid.
		st.TombstonedValidators[v2.Address] = true
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "tombstoned validator") || !strings.Contains(err.Error(), "retains active stake") {
			t.Fatalf("error %q does not identify tombstoned active stake violation", err.Error())
		}
	})

	t.Run("a_TombstonedRetainsBootstrapValidatorStakes", func(t *testing.T) {
		st, err := NewBondingStateV11("testnet", tSched, tPol, tSunset, []BootstrapGenesisValidatorV11{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// v0 has active BootstrapValidatorStakes (200 NOE) and 0 NOE stake; all other checks remain valid.
		st.TombstonedValidators[v0.Address] = true
		err = st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "tombstoned validator") || !strings.Contains(err.Error(), "retains active stake") {
			t.Fatalf("error %q does not identify tombstoned active stake violation", err.Error())
		}
	})

	// (b) TotalBootstrapBurned incremented by 1 breaks the bootstrap weight conservation equation.
	t.Run("b_BootstrapEquationBrokenByBurnedPlusOne", func(t *testing.T) {
		st := makeBaseline(t, "testnet", tSched, tPol, tSunset)
		st.TotalBootstrapBurned++
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "!= InitialBootstrapWeight(") {
			t.Fatalf("error %q does not identify bootstrap conservation equation violation", err.Error())
		}
	})

	// (c) Moving 1 noet of LockedBond from v0 to v1 preserves sum(LockedBonds) and
	// Ledger.CheckConservationFull(), so ONLY the per-account check catches it.
	t.Run("c_PerAccountLockedBondMovedPreservingTotal", func(t *testing.T) {
		st := makeBaseline(t, "testnet", tSched, tPol, tSunset)
		if err := st.Ledger.UnlockBond(v0.Address, 1); err != nil {
			t.Fatal(err)
		}
		if err := st.Ledger.Transfer(v0.Address, v1.Address, 1); err != nil {
			t.Fatal(err)
		}
		if err := st.Ledger.LockBond(v1.Address, 1); err != nil {
			t.Fatal(err)
		}
		if err := st.Ledger.CheckConservationFull(); err != nil {
			t.Fatalf("prerequisite failed: Ledger.CheckConservationFull should still hold, got %v", err)
		}
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "expected NOE bond=") {
			t.Fatalf("error %q does not identify per-account LockedBond mismatch", err.Error())
		}
	})

	// (d) Incrementing an UnbondingQueue entry's Amount by 1 breaks the sum(LockedBonds)
	// == sum(ValidatorStakes)+sum(UnbondingQueue) total equation.
	t.Run("d_UnbondingQueueAmountPlusOneBreaksTotalLocked", func(t *testing.T) {
		st := makeBaseline(t, "testnet", tSched, tPol, tSunset)
		st.UnbondingQueue[0].Amount++
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "sum(LockedBonds)=") {
			t.Fatalf("error %q does not identify total LockedBonds equation violation", err.Error())
		}
	})

	// (e) Non-zero TotalGenesis on testnet and mainnet (while Ledger.CheckConservationFull
	// still passes because CreditGenesis credits both Balance and TotalGenesis).
	t.Run("e_TestnetNonZeroTotalGenesis", func(t *testing.T) {
		st := makeBaseline(t, "testnet", tSched, tPol, tSunset)
		st.Ledger.CreditGenesis(v0.Address, 1)
		if err := st.Ledger.CheckConservationFull(); err != nil {
			t.Fatalf("prerequisite failed: Ledger.CheckConservationFull should still hold, got %v", err)
		}
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "testnet TotalGenesis=") {
			t.Fatalf("error %q does not identify testnet TotalGenesis violation", err.Error())
		}
	})

	t.Run("e_MainnetNonZeroTotalGenesis", func(t *testing.T) {
		st := makeBaseline(t, "mainnet", mSched, mPol, mSunset)
		st.Ledger.CreditGenesis(v0.Address, 1)
		if err := st.Ledger.CheckConservationFull(); err != nil {
			t.Fatalf("prerequisite failed: Ledger.CheckConservationFull should still hold, got %v", err)
		}
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "mainnet TotalGenesis=") {
			t.Fatalf("error %q does not identify mainnet TotalGenesis violation", err.Error())
		}
	})

	// (f) InitialBootstrapWeight exceeds min(MaxBootstrapVotingPower, S_handover) while
	// keeping active + unbonding + burned == InitialBootstrapWeight intact, so ONLY the
	// upper-bound check rejects it (tested for both S_handover cap and MaxBootstrapVotingPower cap).
	t.Run("f_InitialBootstrapWeightExceedsSHandoverCap", func(t *testing.T) {
		st := makeBaseline(t, "testnet", tSched, tPol, tSunset)
		target := tSunset.SunsetHandoverStakeNoets + 1
		delta := target - st.InitialBootstrapWeight
		st.InitialBootstrapWeight += delta
		st.BootstrapValidatorStakes[v0.Address] += delta
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "> min(MaxBootstrapVotingPower=") {
			t.Fatalf("error %q does not identify InitialBootstrapWeight upper-bound violation", err.Error())
		}
	})

	t.Run("f_InitialBootstrapWeightExceedsMaxBootstrapVotingPowerCap", func(t *testing.T) {
		customSunset := mSunset
		customSunset.SunsetHandoverStakeNoets = 2 * protocol.MaxBootstrapVotingPower
		st := makeBaseline(t, "mainnet", mSched, mPol, customSunset)
		target := protocol.MaxBootstrapVotingPower + 1
		delta := target - st.InitialBootstrapWeight
		st.InitialBootstrapWeight += delta
		st.BootstrapValidatorStakes[v0.Address] += delta
		err := st.CheckDualConservation()
		if !errors.Is(err, ErrBondingConservation) {
			t.Fatalf("got %v, want ErrBondingConservation", err)
		}
		if !strings.Contains(err.Error(), "> min(MaxBootstrapVotingPower=") {
			t.Fatalf("error %q does not identify InitialBootstrapWeight upper-bound violation", err.Error())
		}
	})
}

// TestV11_09_ExecuteBlockAtomicOnFailure verifies that ExecuteBlock leaves s
// completely unmodified (field-for-field equal to a pre-execution Clone) when any
// step inside the block fails:
//   - (a) 1st evidence succeeds, 2nd evidence duplicates (Offender, Height);
//   - (b) evidence succeeds, 1st tx succeeds, 2nd tx fails (over-unstake);
//   - (c) evidence and txs succeed, maturity fails (synthetically constructed because
//     normal conserved states cannot trigger UnlockBond underflow or uint64 overflow).
func TestV11_09_ExecuteBlockAtomicOnFailure(t *testing.T) {
	v0 := v11BondKey(t, "atom-v0")
	v1 := v11BondKey(t, "atom-v1")
	v2 := v11BondKey(t, "atom-v2")
	sched, pol, sunset := v11BondTestnetPolicies()
	gen := sha256.Sum256([]byte("atom-gen"))

	// Build a rich valid state with balances, locked bonds, active NOE & bootstrap
	// stakes, and pending entries in BOTH unbonding queues.
	makeRichState := func(t *testing.T) *BondingStateV11 {
		t.Helper()
		st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
			{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		st.Ledger.Mint(v1.Address, 250*protocol.NoetsPerNOE)
		st.Ledger.Mint(v2.Address, 300*protocol.NoetsPerNOE)
		if err := st.ApplyValidatorStake(v1.Address, v1.PublicKeyBytes(), 200*protocol.NoetsPerNOE, 0, v0.Address); err != nil {
			t.Fatal(err)
		}
		// Mixed unstake on v1 at height 2 -> populates BOTH BootstrapUnbondingQueue (300 NOE)
		// and UnbondingQueue (50 NOE), leaving 150 NOE active NOE stake on v1.
		if err := st.ApplyValidatorUnstake(v1.Address, 350*protocol.NoetsPerNOE, 0, v0.Address, 2); err != nil {
			t.Fatal(err)
		}
		if err := st.CheckDualConservation(); err != nil {
			t.Fatal(err)
		}
		return st
	}

	// (a) Evidence 1 succeeds (mutating balances, locked bonds, burned, both queues,
	// stakes, tombstones, slashed map, TotalBootstrapBurned); Evidence 2 duplicates (v1, h=3).
	t.Run("a_DuplicateSecondEvidenceRollsBackFirst", func(t *testing.T) {
		st := makeRichState(t)
		before := st.Clone()

		ev1 := v11BondMakePrevalidatedEvidence(gen, v1, 3, 0)
		ev2 := v11BondMakePrevalidatedEvidence(gen, v1, 3, 1) // same (Offender, Height)

		_, err := st.ExecuteBlock(5, v0.Address, []*EquivocationEvidence{ev1, ev2}, nil)
		if !errors.Is(err, ErrDuplicateEvidence) {
			t.Fatalf("got %v, want ErrDuplicateEvidence", err)
		}
		assertBondingStateV11Equal(t, st, before)
	})

	// (b) Valid evidence + valid stake tx (with fee) + failing over-unstake tx.
	t.Run("b_ValidEvidenceAndTx1RolledBackWhenTx2Fails", func(t *testing.T) {
		st := makeRichState(t)
		before := st.Clone()

		ev1 := v11BondMakePrevalidatedEvidence(gen, v1, 3, 0)
		stakeTx, err := NewValidatorStakeTx(v2, 150*protocol.NoetsPerNOE, 1_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		// v2 has 150 NOE active after stakeTx; unstaking 150 NOE + 1 fails with ErrInsufficientStakedAmount.
		badUnstakeTx, err := NewValidatorUnstakeTx(v2, 150*protocol.NoetsPerNOE+1, 0, 1)
		if err != nil {
			t.Fatal(err)
		}

		_, err = st.ExecuteBlock(5, v0.Address, []*EquivocationEvidence{ev1}, []*Tx{stakeTx, badUnstakeTx})
		if !errors.Is(err, ErrInsufficientStakedAmount) {
			t.Fatalf("got %v, want ErrInsufficientStakedAmount", err)
		}
		assertBondingStateV11Equal(t, st, before)
	})

	// (c) Valid tx succeeds, then ReleaseMaturedUnbondings fails.
	// Note: From any conserved normal path, ReleaseMaturedUnbondings cannot fail because:
	//   1. CheckDualConservation maintains LockedBondOf(v) == ValidatorStakes[v] + sum(UnbondingQueue[v]),
	//      so Ledger.UnlockBond cannot underflow; and
	//   2. TotalBootstrapBurned + sum(BootstrapUnbondingQueue) <= InitialBootstrapWeight
	//      <= min(MaxBootstrapVotingPower, S_handover) <= 10^13 << math.MaxUint64, so uint64
	//      addition in TotalBootstrapBurned cannot overflow.
	// To still exercise ExecuteBlock rollback when Step 3 fails after Step 2 succeeds, we
	// construct a synthetic pre-state with TotalBootstrapBurned = math.MaxUint64 and a
	// maturing bootstrap unbonding entry at UnlockHeight == blockH.
	t.Run("c_ValidTxRolledBackWhenMaturityFails_SyntheticPreState", func(t *testing.T) {
		st := makeRichState(t)
		// Force TotalBootstrapBurned overflow on the maturing entry at UnlockHeight = 2 + EpochDuration = 12.
		st.TotalBootstrapBurned = math.MaxUint64
		before := st.Clone()

		stakeTx, err := NewValidatorStakeTx(v2, 150*protocol.NoetsPerNOE, 1_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		transferTx, err := NewTransferTx(v2, v0.Address, 10*protocol.NoetsPerNOE, 500, 1)
		if err != nil {
			t.Fatal(err)
		}

		matureH := uint64(2) + sched.EpochDuration() // 12
		_, err = st.ExecuteBlock(matureH, v0.Address, nil, []*Tx{stakeTx, transferTx})
		if !errors.Is(err, ErrBootstrapWeightOverflow) {
			t.Fatalf("got %v, want ErrBootstrapWeightOverflow", err)
		}
		assertBondingStateV11Equal(t, st, before)
	})
}

// TestV11_09_ProductionCodeDoesNotReferenceV11BondingSymbols covers
// requirement (i): verifies via go/ast that ZERO non-test Go files outside
// ledger/bonding_v11.go and protocol/policy_v3.go reference MaxBootstrapVotingPower
// or any exported symbol declared in ledger/bonding_v11.go.
func TestV11_09_ProductionCodeDoesNotReferenceV11BondingSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	bondingRel := filepath.Join("ledger", "bonding_v11.go")
	committeeRel := filepath.Join("ledger", "committee_v11.go")
	signingRel := filepath.Join("ledger", "signing_window_v11.go")
	policyV3Rel := filepath.Join("protocol", "policy_v3.go")
	genesisV11Rel := filepath.Join("node", "genesis_v11.go")
	allowedFiles := map[string]bool{
		bondingRel:    true,
		committeeRel:  true, // Wire v11 Plan item 10 (test-only until item 22) pairs CommitteeStateV11 with BondingStateV11
		signingRel:    true, // Wire v11 Plan item 12 (test-only until item 22) extends BondingStateV11 with Step 1 signing window
		policyV3Rel:   true,
		genesisV11Rel: true, // Wire v11 Plan item 08 (test-only until item 22) shares ValidateBootstrapGenesisWeightsV11
	}
	allowedFiles[filepath.Join("ledger", "state_root_v11.go")] = true  // Item 15b, test-only until item 22.
	allowedFiles[filepath.Join("p2p", "packing_v11.go")] = true        // Item 16, test-only until item 22.
	allowedFiles[filepath.Join("node", "genesis_block_v11.go")] = true // Item 15c, test-only until item 22.

	fset := token.NewFileSet()
	declaredSymbols := map[string]string{
		"MaxBootstrapVotingPower": policyV3Rel,
	}
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, bondingRel), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", bondingRel, err)
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil && d.Name.IsExported() {
				declaredSymbols[d.Name.Name] = bondingRel
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && s.Name.IsExported() {
						declaredSymbols[s.Name.Name] = bondingRel
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name != nil && name.IsExported() {
							declaredSymbols[name.Name] = bondingRel
						}
					}
				}
			}
		}
	}
	if len(declaredSymbols) < 8 {
		t.Fatalf("expected >= 8 exported Wire v11 item 09 symbols, got %d: %v", len(declaredSymbols), declaredSymbols)
	}

	var violations []string
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, path)
		if rerr != nil {
			return rerr
		}
		if allowedFiles[rel] {
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		pf, perr := parser.ParseFile(fset, path, src, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", rel, perr)
		}
		ast.Inspect(pf, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if declFile, hit := declaredSymbols[id.Name]; hit {
				pos := fset.Position(id.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d references %s (declared in %s)", rel, pos.Line, id.Name, declFile))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) > 0 {
		t.Fatalf("production code references Wire v11 item 09 symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}
