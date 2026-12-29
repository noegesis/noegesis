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
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

var (
	v11CommPoolKeysOnce sync.Once
	v11CommPoolKeys     []*ncrypto.KeyPair
)

// v11CommGetKeys returns a slice of n deterministic ML-DSA-65 keypairs cached
// once per test binary (sorted by raw 32-byte address when requested) so
// 300-validator tests stay fast even under -race -count=20.
func v11CommGetKeys(t *testing.T, n int) []*ncrypto.KeyPair {
	t.Helper()
	const cacheSize = 310
	if n > cacheSize {
		t.Fatalf("v11CommGetKeys: requested %d > cacheSize %d", n, cacheSize)
	}
	v11CommPoolKeysOnce.Do(func() {
		v11CommPoolKeys = make([]*ncrypto.KeyPair, cacheSize)
		var wg sync.WaitGroup
		for i := 0; i < cacheSize; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				seed := sha256.Sum256([]byte(fmt.Sprintf("noegesis/v11-10-committee-test/key-%04d", idx)))
				kp, err := ncrypto.KeyPairFromSeed(seed)
				if err != nil {
					panic(fmt.Sprintf("KeyPairFromSeed(%d): %v", idx, err))
				}
				v11CommPoolKeys[idx] = kp
			}(i)
		}
		wg.Wait()
	})
	out := make([]*ncrypto.KeyPair, n)
	copy(out, v11CommPoolKeys[:n])
	return out
}

func v11CommSortKeysByAddr(keys []*ncrypto.KeyPair) []*ncrypto.KeyPair {
	out := append([]*ncrypto.KeyPair(nil), keys...)
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].Address[:], out[j].Address[:]) < 0
	})
	return out
}

func assertValidatorSetEqual(t *testing.T, label string, got, want *ValidatorSet) {
	t.Helper()
	if (got == nil) != (want == nil) {
		t.Fatalf("%s: nil mismatch got=%v want=%v", label, got == nil, want == nil)
	}
	if got == nil {
		return
	}
	if got.TotalPower != want.TotalPower {
		t.Fatalf("%s: TotalPower got=%d want=%d", label, got.TotalPower, want.TotalPower)
	}
	if len(got.Validators) != len(want.Validators) {
		t.Fatalf("%s: len(Validators) got=%d want=%d", label, len(got.Validators), len(want.Validators))
	}
	for i := range want.Validators {
		gv := got.Validators[i]
		wv := want.Validators[i]
		if gv.Address != wv.Address || gv.VotingPower != wv.VotingPower || gv.ProposerPriority != wv.ProposerPriority || !bytes.Equal(gv.PubKey, wv.PubKey) {
			t.Fatalf("%s: Validators[%d] mismatch:\n  got  addr=%s power=%d prio=%d pubLen=%d\n  want addr=%s power=%d prio=%d pubLen=%d",
				label, i, gv.Address.Short(), gv.VotingPower, gv.ProposerPriority, len(gv.PubKey),
				wv.Address.Short(), wv.VotingPower, wv.ProposerPriority, len(wv.PubKey))
		}
	}
}

func assertCommitteeStateV11Equal(t *testing.T, got, want *CommitteeStateV11) {
	t.Helper()
	if got.Tip != want.Tip {
		t.Fatalf("CommitteeStateV11.Tip got=%d want=%d", got.Tip, want.Tip)
	}
	if got.EpochDuration != want.EpochDuration {
		t.Fatalf("CommitteeStateV11.EpochDuration got=%d want=%d", got.EpochDuration, want.EpochDuration)
	}
	assertValidatorSetEqual(t, "Validators", got.Validators, want.Validators)
	assertValidatorSetEqual(t, "NextValidators", got.NextValidators, want.NextValidators)
	if len(got.History) != len(want.History) {
		t.Fatalf("CommitteeStateV11.History len got=%d want=%d", len(got.History), len(want.History))
	}
	for _, h := range ncrypto.SortedKeys(want.History) {
		gvs, ok := got.History[h]
		if !ok {
			t.Fatalf("CommitteeStateV11.History missing height %d", h)
		}
		assertValidatorSetEqual(t, fmt.Sprintf("History[%d]", h), gvs, want.History[h])
	}
}

// v11CommBuildState constructs a valid BondingStateV11 directly with arbitrary
// bootstrap and NOE stakes for testing selection/truncation/cap behavior.
func v11CommBuildState(t *testing.T, keys []*ncrypto.KeyPair, bootPowers, noePowers []uint64) *BondingStateV11 {
	t.Helper()
	sched, pol, sunset := v11BondTestnetPolicies()
	// Start with a valid 1-validator genesis and then populate the exact maps under test.
	st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: keys[0].Address, PubKey: keys[0].PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.BootstrapInitialStakes = make(map[ncrypto.Address]uint64)
	st.BootstrapValidatorStakes = make(map[ncrypto.Address]uint64)
	st.ValidatorStakes = make(map[ncrypto.Address]uint64)
	st.ValidatorPubKeys = make(map[ncrypto.Address][]byte)
	st.InitialBootstrapWeight = 0
	for i, kp := range keys {
		if bootPowers != nil && bootPowers[i] > 0 {
			st.BootstrapInitialStakes[kp.Address] = bootPowers[i]
			st.BootstrapValidatorStakes[kp.Address] = bootPowers[i]
			st.InitialBootstrapWeight += bootPowers[i]
		}
		if noePowers != nil && noePowers[i] > 0 {
			st.ValidatorStakes[kp.Address] = noePowers[i]
		}
		st.ValidatorPubKeys[kp.Address] = kp.PublicKeyBytes()
	}
	return st
}

// TestV11_10_SortingTruncationAndFiltering covers requirement (a):
//   - ActivePower = Bootstrap + NOE used for ranking; equal ActivePower breaks ties by smaller address;
//   - Candidate counts 1, 255, 256, 257, 300 truncated to top 256; >256 stakes preserved untouched;
//   - Exact tie between rank 256 and rank 257 selects smaller raw 32-byte address;
//   - Output ordered ascending by raw 32-byte address with ProposerPriority == 0;
//   - Tombstoned addresses (even with ActivePower > 0) and zero-ActivePower addresses excluded.
func TestV11_10_SortingTruncationAndFiltering(t *testing.T) {
	allKeys := v11CommSortKeysByAddr(v11CommGetKeys(t, 300))

	// 1. Combined Bootstrap + NOE sorting and tie-breaking by ascending address.
	t.Run("CombinedPowerAndAddressTieBreak", func(t *testing.T) {
		k := allKeys[:4] // k[0] < k[1] < k[2] < k[3]
		// k[0]: boot=100 + noe=150 = 250
		// k[1]: boot=250 + noe=0   = 250 (ties k[0], larger addr)
		// k[2]: boot=0   + noe=300 = 300 (highest)
		// k[3]: boot=0   + noe=0   = 0   (zero active power -> excluded)
		st := v11CommBuildState(t, k,
			[]uint64{100 * protocol.NoetsPerNOE, 250 * protocol.NoetsPerNOE, 0, 0},
			[]uint64{150 * protocol.NoetsPerNOE, 0, 300 * protocol.NoetsPerNOE, 0},
		)
		vs, err := SelectActiveValidatorsV11(st)
		if err != nil {
			t.Fatalf("SelectActiveValidatorsV11: %v", err)
		}
		if len(vs.Validators) != 3 {
			t.Fatalf("got %d validators, want 3", len(vs.Validators))
		}
		if vs.HasValidator(k[3].Address) {
			t.Fatalf("zero-ActivePower address k[3] must not be selected")
		}
		wantPowers := map[ncrypto.Address]uint64{
			k[0].Address: 250 * protocol.NoetsPerNOE,
			k[1].Address: 250 * protocol.NoetsPerNOE,
			k[2].Address: 300 * protocol.NoetsPerNOE,
		}
		for i, v := range vs.Validators {
			if i > 0 && bytes.Compare(vs.Validators[i-1].Address[:], v.Address[:]) >= 0 {
				t.Fatalf("output ValidatorSet not strictly sorted ascending by address at index %d", i)
			}
			if v.VotingPower != wantPowers[v.Address] {
				t.Fatalf("validator %s power=%d want=%d", v.Address.Short(), v.VotingPower, wantPowers[v.Address])
			}
			if v.ProposerPriority != 0 {
				t.Fatalf("validator %s ProposerPriority=%d want 0", v.Address.Short(), v.ProposerPriority)
			}
		}
	})

	// 2. Candidate counts 1, 255, 256, 257, 300 -> top min(N, 256) selected; >256 stakes preserved.
	for _, count := range []int{1, 255, 256, 257, 300} {
		t.Run(fmt.Sprintf("CandidateCount_%d", count), func(t *testing.T) {
			ks := allKeys[:count]
			noe := make([]uint64, count)
			// Assign distinct powers increasing with index so highest indices win.
			for i := 0; i < count; i++ {
				noe[i] = MinValidatorStakeNoets + uint64(i)*protocol.NoetsPerNOE
			}
			st := v11CommBuildState(t, ks, nil, noe)
			vs, err := SelectActiveValidatorsV11(st)
			if err != nil {
				t.Fatalf("SelectActiveValidatorsV11(count=%d): %v", count, err)
			}
			wantLen := count
			if wantLen > protocol.MaxActiveValidators {
				wantLen = protocol.MaxActiveValidators
			}
			if len(vs.Validators) != wantLen {
				t.Fatalf("count=%d: got %d active validators, want %d", count, len(vs.Validators), wantLen)
			}
			cutoffIdx := count - wantLen
			for i := 0; i < count; i++ {
				inSet := vs.HasValidator(ks[i].Address)
				wantIn := i >= cutoffIdx
				if inSet != wantIn {
					t.Fatalf("count=%d idx=%d: HasValidator=%v want=%v", count, i, inSet, wantIn)
				}
				// Verify stakes of unselected (>256) validators remain untouched in BondingStateV11.
				if st.ValidatorStakes[ks[i].Address] != noe[i] {
					t.Fatalf("count=%d idx=%d: stake mutated from %d to %d", count, i, noe[i], st.ValidatorStakes[ks[i].Address])
				}
			}
			// Verify canonical address order and zero ProposerPriority.
			for i, v := range vs.Validators {
				if i > 0 && bytes.Compare(vs.Validators[i-1].Address[:], v.Address[:]) >= 0 {
					t.Fatalf("count=%d: output not sorted ascending by address", count)
				}
				if v.ProposerPriority != 0 {
					t.Fatalf("count=%d: ProposerPriority[%d]=%d want 0", count, i, v.ProposerPriority)
				}
			}
		})
	}

	// 3. Exact tie at boundary between rank 256 and rank 257 -> smaller 32-byte address wins.
	t.Run("TieAtRank256Vs257SelectsSmallerAddress", func(t *testing.T) {
		ks := allKeys[:257] // ks[0] < ks[1] < ... < ks[256]
		noe := make([]uint64, 257)
		// Top 255 validators (ks[2..256]) have power 500 NOE.
		// ks[0] and ks[1] BOTH have power 100 NOE (tying for slot #256!).
		// Smaller address ks[0] MUST be selected; ks[1] MUST be omitted.
		noe[0] = 100 * protocol.NoetsPerNOE
		noe[1] = 100 * protocol.NoetsPerNOE
		for i := 2; i < 257; i++ {
			noe[i] = 500 * protocol.NoetsPerNOE
		}
		st := v11CommBuildState(t, ks, nil, noe)
		vs, err := SelectActiveValidatorsV11(st)
		if err != nil {
			t.Fatalf("SelectActiveValidatorsV11: %v", err)
		}
		if len(vs.Validators) != protocol.MaxActiveValidators {
			t.Fatalf("got %d validators, want %d", len(vs.Validators), protocol.MaxActiveValidators)
		}
		if !vs.HasValidator(ks[0].Address) {
			t.Fatalf("smaller tied address ks[0] MUST win rank 256 slot")
		}
		if vs.HasValidator(ks[1].Address) {
			t.Fatalf("larger tied address ks[1] MUST lose rank 256/257 tie")
		}
	})

	// 4. Tombstoned address with ActivePower > 0 is excluded; empty candidate set returns ErrEmptyValidatorSet.
	t.Run("TombstonedExcludedAndEmptyRejected", func(t *testing.T) {
		ks := allKeys[:2]
		st := v11CommBuildState(t, ks,
			[]uint64{200 * protocol.NoetsPerNOE, 0},
			[]uint64{0, 300 * protocol.NoetsPerNOE},
		)
		// Directly mark ks[1] tombstoned while leaving ValidatorStakes[ks[1]] > 0.
		st.TombstonedValidators[ks[1].Address] = true
		vs, err := SelectActiveValidatorsV11(st)
		if err != nil {
			t.Fatalf("SelectActiveValidatorsV11: %v", err)
		}
		if len(vs.Validators) != 1 || !vs.HasValidator(ks[0].Address) || vs.HasValidator(ks[1].Address) {
			t.Fatalf("tombstoned validator ks[1] leaked into selected committee")
		}

		// Tombstone ks[0] too -> zero candidates -> ErrEmptyValidatorSet.
		st.TombstonedValidators[ks[0].Address] = true
		if _, err := SelectActiveValidatorsV11(st); !errors.Is(err, ErrEmptyValidatorSet) {
			t.Fatalf("empty candidate set: got %v, want ErrEmptyValidatorSet", err)
		}
	})
}

// TestV11_10_DeterminismAcross100MapInsertionOrders covers requirement (b):
// constructing the same candidate set in 100 different map insertion orders
// produces byte-identical ValidatorSets (addresses, powers, pubkeys, Hash).
func TestV11_10_DeterminismAcross100MapInsertionOrders(t *testing.T) {
	ks := v11CommGetKeys(t, 280)
	bootPowers := make([]uint64, len(ks))
	noePowers := make([]uint64, len(ks))
	for i := range ks {
		// Create ties across groups of 4 candidates plus mixed boot+NOE stakes.
		tier := uint64(i / 4)
		if i%2 == 0 {
			bootPowers[i] = MinValidatorStakeNoets + tier*protocol.NoetsPerNOE
		}
		noePowers[i] = MinValidatorStakeNoets + (tier%13)*protocol.NoetsPerNOE
	}

	var ref *ValidatorSet
	for iter := 0; iter < 100; iter++ {
		rng := rand.New(rand.NewPCG(2026121710+uint64(iter), 0x517cc1b727220a95))
		perm := rng.Perm(len(ks))
		pKeys := make([]*ncrypto.KeyPair, len(ks))
		pBoot := make([]uint64, len(ks))
		pNOE := make([]uint64, len(ks))
		for dst, src := range perm {
			pKeys[dst] = ks[src]
			pBoot[dst] = bootPowers[src]
			pNOE[dst] = noePowers[src]
		}
		st := v11CommBuildState(t, pKeys, pBoot, pNOE)
		vs, err := SelectActiveValidatorsV11(st)
		if err != nil {
			t.Fatalf("iter %d: SelectActiveValidatorsV11 failed: %v", iter, err)
		}
		if iter == 0 {
			ref = vs
			continue
		}
		assertValidatorSetEqual(t, fmt.Sprintf("iter_%d", iter), vs, ref)
		if vs.Hash() != ref.Hash() {
			t.Fatalf("iter %d: ValidatorSet.Hash mismatch", iter)
		}
	}
}

// TestV11_10_TotalVotingPowerCapAndStakeGuard covers requirement (c):
//   - sum == MaxTotalVotingPower accepted; sum == MaxTotalVotingPower + 1 returns ErrTotalVotingPowerExceeded;
//   - excess coming from rank > 256 candidate STILL returns ErrTotalVotingPowerExceeded;
//   - ApplyValidatorStake rejects stake pushing total > MaxTotalVotingPower without mutating state,
//     and accepts stake bringing total to exact MaxTotalVotingPower.
func TestV11_10_TotalVotingPowerCapAndStakeGuard(t *testing.T) {
	allKeys := v11CommSortKeysByAddr(v11CommGetKeys(t, 260))

	// 1. Exact MaxTotalVotingPower accepted; +1 rejected.
	t.Run("ExactCapAcceptedAndPlusOneRejected", func(t *testing.T) {
		k := allKeys[:2]
		half := protocol.MaxTotalVotingPower / 2
		other := protocol.MaxTotalVotingPower - half
		stOK := v11CommBuildState(t, k, nil, []uint64{half, other})
		vs, err := SelectActiveValidatorsV11(stOK)
		if err != nil {
			t.Fatalf("exact MaxTotalVotingPower must be accepted, got %v", err)
		}
		if vs.TotalPower != protocol.MaxTotalVotingPower {
			t.Fatalf("TotalPower=%d want %d", vs.TotalPower, protocol.MaxTotalVotingPower)
		}

		stOver := v11CommBuildState(t, k, nil, []uint64{half, other + 1})
		if _, err := SelectActiveValidatorsV11(stOver); !errors.Is(err, ErrTotalVotingPowerExceeded) {
			t.Fatalf("MaxTotalVotingPower+1: got %v, want ErrTotalVotingPowerExceeded", err)
		}
	})

	// 2. Excess strictly from candidate ranked 257 (top-256 sum < MaxTotalVotingPower).
	t.Run("ExcessFromRank257Rejected", func(t *testing.T) {
		ks := allKeys[:257]
		noe := make([]uint64, 257)
		// Rank 257 (ks[0]) has MinValidatorStakeNoets.
		// Top 256 (ks[1..256]) sum to MaxTotalVotingPower - MinValidatorStakeNoets + 1:
		//   - Top-256 sum alone is < MaxTotalVotingPower!
		//   - Full 257-candidate sum is MaxTotalVotingPower + 1 -> MUST be rejected!
		noe[0] = MinValidatorStakeNoets
		perTop := (protocol.MaxTotalVotingPower - MinValidatorStakeNoets) / 256
		rem := (protocol.MaxTotalVotingPower - MinValidatorStakeNoets) % 256
		for i := 1; i <= 256; i++ {
			noe[i] = perTop
		}
		noe[256] += rem + 1 // total across 257 = MaxTotalVotingPower + 1; top 256 sum = MaxTotalVotingPower - Min + 1 < Max

		st := v11CommBuildState(t, ks, nil, noe)
		if _, err := SelectActiveValidatorsV11(st); !errors.Is(err, ErrTotalVotingPowerExceeded) {
			t.Fatalf("rank-257 excess: got %v, want ErrTotalVotingPowerExceeded", err)
		}

		// Reduce ks[256] by 1 -> total across all 257 == exact MaxTotalVotingPower -> accepted!
		st.ValidatorStakes[ks[256].Address]--
		vs, err := SelectActiveValidatorsV11(st)
		if err != nil {
			t.Fatalf("257 candidates summing to exact MaxTotalVotingPower must pass, got %v", err)
		}
		if len(vs.Validators) != protocol.MaxActiveValidators || vs.HasValidator(ks[0].Address) {
			t.Fatalf("expected 256 validators excluding ks[0]")
		}
	})

	// 3. ApplyValidatorStake enforces MaxTotalVotingPower on post-stake state.
	t.Run("ApplyValidatorStakeEnforcesTotalCap", func(t *testing.T) {
		sched, pol, sunset := v11BondTestnetPolicies()
		k := allKeys[:2]
		st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: k[0].Address, PubKey: k[0].PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Directly set k[0]'s NOE stake so remaining headroom to MaxTotalVotingPower is exactly MinValidatorStakeNoets.
		// k[0] currently has boot = MinValidatorStakeNoets; add NOE stake = MaxTotalVotingPower - 2*MinValidatorStakeNoets.
		headroom := MinValidatorStakeNoets
		st.ValidatorStakes[k[0].Address] = protocol.MaxTotalVotingPower - MinValidatorStakeNoets - headroom
		st.Ledger.Mint(k[1].Address, headroom+1000)

		before := st.Clone()
		// Staking headroom + 1 pushes combined total to MaxTotalVotingPower + 1 -> MUST fail without mutating state.
		if err := st.ApplyValidatorStake(k[1].Address, k[1].PublicKeyBytes(), headroom+1, 100, k[0].Address); !errors.Is(err, ErrTotalVotingPowerExceeded) {
			t.Fatalf("stake exceeding MaxTotalVotingPower: got %v, want ErrTotalVotingPowerExceeded", err)
		}
		assertBondingStateV11Equal(t, st, before)

		// Staking exact headroom brings combined total to exact MaxTotalVotingPower -> MUST succeed!
		if err := st.ApplyValidatorStake(k[1].Address, k[1].PublicKeyBytes(), headroom, 100, k[0].Address); err != nil {
			t.Fatalf("stake reaching exact MaxTotalVotingPower must succeed, got %v", err)
		}
		vs, err := SelectActiveValidatorsV11(st)
		if err != nil {
			t.Fatalf("SelectActiveValidatorsV11 at exact cap failed: %v", err)
		}
		if vs.TotalPower != protocol.MaxTotalVotingPower {
			t.Fatalf("TotalPower=%d want %d", vs.TotalPower, protocol.MaxTotalVotingPower)
		}
	})
}

// TestV11_10_PubKeyValidationOnStakeAndSelection covers requirement (d):
//   - ApplyValidatorStake with nil/empty or mismatched pubKey returns ErrInvalidTxPayload without mutating state;
//   - SelectActiveValidatorsV11 with missing or mismatched ValidatorPubKeys entry returns error (never skips).
func TestV11_10_PubKeyValidationOnStakeAndSelection(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	k := v11CommSortKeysByAddr(v11CommGetKeys(t, 3))

	st, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: k[0].Address, PubKey: k[0].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Ledger.Mint(k[1].Address, 300*protocol.NoetsPerNOE)

	// 1. Empty pubKey rejected with ErrInvalidTxPayload; state unchanged.
	before := st.Clone()
	if err := st.ApplyValidatorStake(k[1].Address, nil, MinValidatorStakeNoets, 100, k[0].Address); !errors.Is(err, ErrInvalidTxPayload) {
		t.Fatalf("empty pubKey stake: got %v, want ErrInvalidTxPayload", err)
	}
	assertBondingStateV11Equal(t, st, before)

	// 2. Mismatched pubKey (k[2]'s pubkey for k[1]) rejected with ErrInvalidTxPayload; state unchanged.
	if err := st.ApplyValidatorStake(k[1].Address, k[2].PublicKeyBytes(), MinValidatorStakeNoets, 100, k[0].Address); !errors.Is(err, ErrInvalidTxPayload) {
		t.Fatalf("mismatched pubKey stake: got %v, want ErrInvalidTxPayload", err)
	}
	assertBondingStateV11Equal(t, st, before)

	// 3. Direct corrupt state: candidate missing pubKey in ValidatorPubKeys -> SelectActiveValidatorsV11 returns error (does NOT skip).
	stMissing := st.Clone()
	stMissing.ValidatorStakes[k[1].Address] = MinValidatorStakeNoets
	// Intentionally omit ValidatorPubKeys[k[1].Address].
	if _, err := SelectActiveValidatorsV11(stMissing); err == nil {
		t.Fatalf("SelectActiveValidatorsV11 with missing candidate pubkey must fail, got <nil>")
	}

	// 4. Direct corrupt state: mismatched pubKey in ValidatorPubKeys -> error.
	stBadPK := st.Clone()
	stBadPK.ValidatorStakes[k[1].Address] = MinValidatorStakeNoets
	stBadPK.ValidatorPubKeys[k[1].Address] = k[2].PublicKeyBytes()
	if _, err := SelectActiveValidatorsV11(stBadPK); !errors.Is(err, ncrypto.ErrAddressMismatch) {
		t.Fatalf("SelectActiveValidatorsV11 with mismatched candidate pubkey: got %v, want ErrAddressMismatch", err)
	}
}

// TestV11_10_HPlus2ActivationDelay covers requirement (e):
// every validator-set mutation executed in block h takes effect at height h+2,
// never h+1 (checked via ValidatorSetAtHeight(h+1) and ValidatorSetAtHeight(h+2)):
//   - new stake;
//   - full unstake;
//   - equivocation evidence slashing;
//   - rank promotion into top 256 displacing #256.
func TestV11_10_HPlus2ActivationDelay(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	allKeys := v11CommSortKeysByAddr(v11CommGetKeys(t, 257))
	gen := sha256.Sum256([]byte("v11-10-hplus2-gen"))

	newGenesis := func(t *testing.T, k []*ncrypto.KeyPair) (*BondingStateV11, *CommitteeStateV11) {
		t.Helper()
		comm := make([]BootstrapGenesisValidatorV11, len(k))
		for i, kp := range k {
			comm[i] = BootstrapGenesisValidatorV11{
				Address:     kp.Address,
				PubKey:      kp.PublicKeyBytes(),
				VotingPower: 200 * protocol.NoetsPerNOE,
			}
		}
		bond, err := NewBondingStateV11("testnet", sched, pol, sunset, comm, nil)
		if err != nil {
			t.Fatal(err)
		}
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		return bond, com
	}

	// 1. New stake in block h=1: absent from V_2, present in V_3.
	t.Run("NewStakeTakesEffectAtHPlus2", func(t *testing.T) {
		k := allKeys[:3]
		bond, com := newGenesis(t, k[:2])
		bond.Ledger.Mint(k[2].Address, 200*protocol.NoetsPerNOE)
		stakeTx, err := NewValidatorStakeTx(k[2], 150*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}

		// Execute block h=1 with stakeTx.
		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, nil, []*Tx{stakeTx}); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}
		v2, ok := com.ValidatorSetAtHeight(2)
		if !ok {
			t.Fatalf("ValidatorSetAtHeight(2) returned false")
		}
		if v2.HasValidator(k[2].Address) {
			t.Fatalf("newly staked k[2] must NOT be in V_{h+1}=V_2")
		}
		// Advance block h=2 (empty) so V_3 becomes ValidatorSetAtHeight(3).
		if _, err := ExecuteBlockV11(bond, com, 2, k[0].Address, v11EmptyLastCommitForHeight(2), nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		v3, ok := com.ValidatorSetAtHeight(3)
		if !ok {
			t.Fatalf("ValidatorSetAtHeight(3) returned false")
		}
		if !v3.HasValidator(k[2].Address) {
			t.Fatalf("newly staked k[2] MUST be in V_{h+2}=V_3")
		}
	})

	// 2. Full unstake in block h=1: still in V_2, absent from V_3.
	t.Run("FullUnstakeTakesEffectAtHPlus2", func(t *testing.T) {
		k := allKeys[:2]
		bond, com := newGenesis(t, k)
		unstakeTx, err := NewValidatorUnstakeTx(k[1], 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, nil, []*Tx{unstakeTx}); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}
		v2, ok := com.ValidatorSetAtHeight(2)
		if !ok || !v2.HasValidator(k[1].Address) {
			t.Fatalf("fully unstaked k[1] MUST still be in V_{h+1}=V_2")
		}
		if _, err := ExecuteBlockV11(bond, com, 2, k[0].Address, v11EmptyLastCommitForHeight(2), nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		v3, ok := com.ValidatorSetAtHeight(3)
		if !ok || v3.HasValidator(k[1].Address) {
			t.Fatalf("fully unstaked k[1] must NOT be in V_{h+2}=V_3")
		}
	})

	// 3. Evidence slashing in block h=1: still in V_2, absent from V_3.
	t.Run("EvidenceSlashTakesEffectAtHPlus2", func(t *testing.T) {
		k := allKeys[:2]
		bond, com := newGenesis(t, k)
		ev := v11BondMakePrevalidatedEvidence(gen, k[1], 1, 0)
		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, []*EquivocationEvidence{ev}, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}
		v2, ok := com.ValidatorSetAtHeight(2)
		if !ok || !v2.HasValidator(k[1].Address) {
			t.Fatalf("slashed k[1] MUST still be in V_{h+1}=V_2")
		}
		if _, err := ExecuteBlockV11(bond, com, 2, k[0].Address, v11EmptyLastCommitForHeight(2), nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		v3, ok := com.ValidatorSetAtHeight(3)
		if !ok || v3.HasValidator(k[1].Address) {
			t.Fatalf("slashed k[1] must NOT be in V_{h+2}=V_3")
		}
	})

	// 4. Rank promotion into top 256 displacing #256 in block h=1: both switch at h+2=3.
	t.Run("Top256PromotionAndDisplacementAtHPlus2", func(t *testing.T) {
		ks := allKeys[:257]
		// ks[0] starts at rank 257 (100 NOE); ks[1] is rank 256 (150 NOE); ks[2..256] have 200 NOE.
		noe := make([]uint64, 257)
		noe[0] = 100 * protocol.NoetsPerNOE
		noe[1] = 150 * protocol.NoetsPerNOE
		for i := 2; i < 257; i++ {
			noe[i] = 200 * protocol.NoetsPerNOE
		}
		bond := v11CommBuildState(t, ks, nil, noe)
		// Ensure Ledger has balances/locked bonds for ks[0] to stake more.
		bond.Ledger.Mint(ks[0].Address, 300*protocol.NoetsPerNOE)
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		if com.Validators.HasValidator(ks[0].Address) || !com.Validators.HasValidator(ks[1].Address) {
			t.Fatalf("initial committee setup mismatch: ks[0] should be rank 257, ks[1] rank 256")
		}

		// Block h=1: ks[0] stakes +200 NOE -> total 300 NOE (rank 1), displacing ks[1] (150 NOE) to rank 257.
		stakeTx, err := NewValidatorStakeTx(ks[0], 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 1, ks[2].Address, nil, nil, []*Tx{stakeTx}); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}
		// At h+1 = 2: old membership still governs!
		v2, ok := com.ValidatorSetAtHeight(2)
		if !ok {
			t.Fatal("ValidatorSetAtHeight(2) false")
		}
		if v2.HasValidator(ks[0].Address) || !v2.HasValidator(ks[1].Address) {
			t.Fatalf("V_2 must keep old membership (ks[0] out, ks[1] in)")
		}
		// Advance block h=2 -> V_3 activates!
		if _, err := ExecuteBlockV11(bond, com, 2, ks[2].Address, v11EmptyLastCommitForHeight(2), nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		v3, ok := com.ValidatorSetAtHeight(3)
		if !ok {
			t.Fatal("ValidatorSetAtHeight(3) false")
		}
		if !v3.HasValidator(ks[0].Address) || v3.HasValidator(ks[1].Address) {
			t.Fatalf("V_3 must reflect promotion of ks[0] and displacement of ks[1]")
		}
	})
}

// TestV11_10_ProposerPriorityInheritanceHandWorkedAndReEntry covers requirement (f):
//   - Continuing validators retain ProposerPriority from old NextValidators (NOT old Validators);
//   - Newly joining validators initialize to -floor(9 * totalPowerBeforeRemovals / 8),
//     followed by rescaling, Euclidean centering, and CopyIncrementProposerPriority(1);
//   - Hand-worked 4-validator numerical verification of final priorities AND height h+2 round-0 proposer;
//   - Validator dropping out of top 256 and later re-entering is treated as newly joining.
func TestV11_10_ProposerPriorityInheritanceHandWorkedAndReEntry(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	allKeys := v11CommSortKeysByAddr(v11CommGetKeys(t, 258))

	t.Run("HandWorkedFourValidatorPriorityAndProposer", func(t *testing.T) {
		// Pick 4 validators strictly ordered by raw 32-byte address: A < B < C < D.
		// Units: 1 NOE = 100_000_000 noets.
		//
		// Genesis (Block #0): committee = {A: 100 NOE, B: 200 NOE, C: 300 NOE}, Total = 600 NOE.
		//   V_0 priorities = [0, 0, 0]
		//   NewCommitteeStateV11: Tip=0, Validators(V_1)=V_0 [0,0,0], NextValidators(V_2)=V_0 [0,0,0].
		//
		// Block #1 (empty block, no membership/stake changes):
		//   oldNext = V_2 = [0, 0, 0]
		//   Validators(V_2) = oldNext = [0, 0, 0]
		//   NextValidators(V_3) = selected.WithPrioritiesFrom(V_2).CopyIncrementProposerPriority(1):
		//     - WithPrioritiesFrom: same set {A,B,C} -> [0, 0, 0]
		//     - CopyIncrementProposerPriority(1):
		//         rescaleAndCenter: [0, 0, 0]
		//         add powers [10e9, 20e9, 30e9] -> [10e9, 20e9, 30e9]
		//         winner = C (30e9); subtract TotalPower (60e9) from C:
		//         V_3 priorities = {A: +10_000_000_000, B: +20_000_000_000, C: -30_000_000_000}.
		//
		// Block #2 (h = 2): D stakes 200 NOE (joins) AND B unstakes 200 NOE (full exit).
		//   Post-block selected = {A: 100 NOE, C: 300 NOE, D: 200 NOE}, out.TotalPower = 600 NOE (60e9).
		//   oldNext = V_3 = {A: +10e9, B: +20e9, C: -30e9}  (NOTE: old Validators V_2 is [0,0,0]!)
		//   Step 1 — selected.WithPrioritiesFrom(oldNext):
		//     - Departing from oldNext: B (200 NOE = 20e9).
		//     - totalPowerBeforeRemovals = out.TotalPower + B.VotingPower = 60e9 + 20e9 = 80e9.
		//     - newValPrio(D) = -floor(9 * 80e9 / 8) = -90_000_000_000.
		//     - Raw priorities before rescale/center on {A, C, D}:
		//         A = +10_000_000_000 (inherited from V_3)
		//         C = -30_000_000_000 (inherited from V_3)
		//         D = -90_000_000_000 (newly joining)
		//     - Rescale check: max - min = 10e9 - (-90e9) = 100e9 <= 2 * 60e9 = 120e9 -> NO rescale.
		//     - Euclidean centering (big.Int.Div toward -inf):
		//         sum = 10e9 - 30e9 - 90e9 = -110_000_000_000
		//         avg = floor(-110_000_000_000 / 3) = -36_666_666_667  (since -36_666_666_667*3 = -110_000_000_001)
		//         centered:
		//           A =  10_000_000_000 - (-36_666_666_667) = +46_666_666_667
		//           C = -30_000_000_000 - (-36_666_666_667) =  +6_666_666_667
		//           D = -90_000_000_000 - (-36_666_666_667) = -53_333_333_333
		//   Step 2 — CopyIncrementProposerPriority(1):
		//     - rescaleAndCenter: diff = 100e9 <= 120e9, sum = +1, avg = floor(1/3) = 0 -> unchanged.
		//     - Add voting powers [10e9, 30e9, 20e9]:
		//         A = +56_666_666_667  <- WINNER (highest)
		//         C = +36_666_666_667
		//         D = -33_333_333_333
		//     - Subtract TotalPower (60_000_000_000) from A:
		//         V_4 committed priorities:
		//           A =  -3_333_333_333
		//           C = +36_666_666_667
		//           D = -33_333_333_333
		//
		// Height h+2 = 4, Round 0 proposer (V_4.ProposerForRound(4, 0, Hash{})):
		//   - CopyIncrementProposerPriority(1) on V_4:
		//       rescaleAndCenter: diff = 70e9 <= 120e9, sum = +1, avg = 0 -> unchanged.
		//       add powers [10e9, 30e9, 20e9]:
		//         A =  +6_666_666_667
		//         C = +66_666_666_667  <- WINNER = C
		//         D = -13_333_333_333
		//   - Round 0 proposer at height 4 MUST be C.
		A, B, C, D := allKeys[0], allKeys[1], allKeys[2], allKeys[3]
		bond, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: A.Address, PubKey: A.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
			{Address: B.Address, PubKey: B.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			{Address: C.Address, PubKey: C.PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		bond.Ledger.Mint(D.Address, 200*protocol.NoetsPerNOE)
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}

		// Block #1 (empty) -> V_3 has non-zero priorities [+10e9, +20e9, -30e9].
		if _, err := ExecuteBlockV11(bond, com, 1, C.Address, nil, nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}
		wantV3 := map[ncrypto.Address]int64{
			A.Address: +10_000_000_000,
			B.Address: +20_000_000_000,
			C.Address: -30_000_000_000,
		}
		for _, v := range com.NextValidators.Validators {
			if v.ProposerPriority != wantV3[v.Address] {
				t.Fatalf("V_3 prio[%s] = %d, want %d", v.Address.Short(), v.ProposerPriority, wantV3[v.Address])
			}
		}

		// Block #2: D stakes 200 NOE and B unstakes 200 NOE.
		txStakeD, err := NewValidatorStakeTx(D, 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		txUnstakeB, err := NewValidatorUnstakeTx(B, 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 2, C.Address, v11EmptyLastCommitForHeight(2), nil, []*Tx{txStakeD, txUnstakeB}); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		// Advance Block #3 (empty) so V_4 becomes ValidatorSetAtHeight(4).
		// Check V_4 right after Block #2 (com.NextValidators) AND as V_4 at height 4 after Block #3.
		wantV4 := map[ncrypto.Address]int64{
			A.Address: -3_333_333_333,
			C.Address: +36_666_666_667,
			D.Address: -33_333_333_333,
		}
		if len(com.NextValidators.Validators) != 3 {
			t.Fatalf("V_4 len=%d want 3", len(com.NextValidators.Validators))
		}
		for _, v := range com.NextValidators.Validators {
			want, ok := wantV4[v.Address]
			if !ok {
				t.Fatalf("unexpected validator %s in V_4", v.Address.Short())
			}
			if v.ProposerPriority != want {
				t.Fatalf("V_4 prio[%s] = %d, want %d", v.Address.Short(), v.ProposerPriority, want)
			}
		}

		if _, err := ExecuteBlockV11(bond, com, 3, B.Address, v11EmptyLastCommitForHeight(3), nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(3): %v", err)
		}
		v4, ok := com.ValidatorSetAtHeight(4)
		if !ok {
			t.Fatalf("ValidatorSetAtHeight(4) returned false")
		}
		for _, v := range v4.Validators {
			if v.ProposerPriority != wantV4[v.Address] {
				t.Fatalf("ValidatorSetAtHeight(4) prio[%s] = %d, want %d", v.Address.Short(), v.ProposerPriority, wantV4[v.Address])
			}
		}
		prop4, err := v4.ProposerForRound(4, 0, ncrypto.Hash{})
		if err != nil {
			t.Fatalf("ProposerForRound(4, 0): %v", err)
		}
		if prop4.Address != C.Address {
			t.Fatalf("height 4 round 0 proposer = %s, want C (%s)", prop4.Address.Short(), C.Address.Short())
		}
	})

	// Re-entry after dropping out of top 256 is treated strictly as newly joining.
	t.Run("DropOutOfTop256ThenReEnterTreatedAsNewValidator", func(t *testing.T) {
		ks := allKeys[:257]
		// Initially ks[0] is rank 256 (150 NOE), ks[256] is rank 257 (100 NOE), ks[1..255] have 200 NOE.
		noe := make([]uint64, 257)
		noe[0] = 150 * protocol.NoetsPerNOE
		for i := 1; i <= 255; i++ {
			noe[i] = 200 * protocol.NoetsPerNOE
		}
		noe[256] = 100 * protocol.NoetsPerNOE
		bond := v11CommBuildState(t, ks, nil, noe)
		bond.Ledger.Mint(ks[256].Address, 200*protocol.NoetsPerNOE)
		bond.Ledger.Mint(ks[0].Address, 300*protocol.NoetsPerNOE)
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		if !com.Validators.HasValidator(ks[0].Address) || com.Validators.HasValidator(ks[256].Address) {
			t.Fatalf("setup mismatch: ks[0] should start in top 256, ks[256] at rank 257")
		}

		// Block 1: ks[256] stakes +150 NOE (total 250 NOE), pushing ks[0] (150 NOE) out to rank 257 in V_3!
		txPushOut, err := NewValidatorStakeTx(ks[256], 150*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 1, ks[1].Address, nil, nil, []*Tx{txPushOut}); err != nil {
			t.Fatalf("ExecuteBlockV11(1): %v", err)
		}
		if com.NextValidators.HasValidator(ks[0].Address) {
			t.Fatalf("ks[0] should have been displaced from V_3")
		}

		// Record V_3 (= com.NextValidators) before Block 2 where ks[0] re-enters!
		v3BeforeReEntry := com.NextValidators.Clone()

		// Block 2: ks[0] stakes +200 NOE (total 350 NOE), re-entering top 256 in V_4 (displacing ks[255] @ 200 NOE)!
		txReEnter, err := NewValidatorStakeTx(ks[0], 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ExecuteBlockV11(bond, com, 2, ks[1].Address, v11EmptyLastCommitForHeight(2), nil, []*Tx{txReEnter}); err != nil {
			t.Fatalf("ExecuteBlockV11(2): %v", err)
		}
		if !com.NextValidators.HasValidator(ks[0].Address) {
			t.Fatalf("ks[0] should have re-entered V_4")
		}
		// Independently compute expected V_4 from fresh SelectActiveValidatorsV11 + WithPrioritiesFrom(v3BeforeReEntry) + CopyIncrementProposerPriority(1).
		selected, err := SelectActiveValidatorsV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		wantV4 := selected.WithPrioritiesFrom(v3BeforeReEntry).CopyIncrementProposerPriority(1)
		assertValidatorSetEqual(t, "re-entry V_4", com.NextValidators, wantV4)

		// Verify ks[0] received the new-validator negative priority penalty (strictly less than every continuing validator in V_4).
		var ks0Prio int64
		for _, v := range com.NextValidators.Validators {
			if v.Address == ks[0].Address {
				ks0Prio = v.ProposerPriority
				break
			}
		}
		if ks0Prio >= 0 {
			t.Fatalf("re-entering validator ks[0] expected negative new-validator priority, got %d", ks0Prio)
		}
		for _, v := range com.NextValidators.Validators {
			if v.Address != ks[0].Address && ks0Prio >= v.ProposerPriority {
				t.Fatalf("re-entering ks[0] prio (%d) should be strictly below continuing validator %s prio (%d)",
					ks0Prio, v.Address.Short(), v.ProposerPriority)
			}
		}
	})
}

// TestV11_10_WholeBlockNonEmptyCheckAssembleAndAtomicity covers requirement (g):
//   - Evidence slashing last validator -> ErrEmptyValidatorSet, deep-equal rollback; succeeds without evidence;
//   - Last validator full unstake -> ErrEmptyValidatorSet, deep-equal rollback; succeeds without tx;
//   - Combined evidence + unstake (neither empties alone) -> ErrEmptyValidatorSet;
//   - Maturity does not alter ActivePower -> selected committee identical before & after maturity;
//   - AssembleBlockV11 places emptying evidence in deferredEvidence, keeps other valid evidence/txs,
//     leaves input state untouched, and produces a block that ExecuteBlockV11 executes cleanly;
//   - Atomic rollback on every failure mode (height discontinuity, invalid evidence, invalid tx,
//     empty committee, total voting power exceeded).
func TestV11_10_WholeBlockNonEmptyCheckAssembleAndAtomicity(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	k := v11CommSortKeysByAddr(v11CommGetKeys(t, 4))
	gen := sha256.Sum256([]byte("v11-10-g-gen"))

	makeSingleVal := func(t *testing.T) (*BondingStateV11, *CommitteeStateV11) {
		t.Helper()
		bond, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: k[0].Address, PubKey: k[0].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		return bond, com
	}

	makeTwoVal := func(t *testing.T) (*BondingStateV11, *CommitteeStateV11) {
		t.Helper()
		bond, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: k[0].Address, PubKey: k[0].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			{Address: k[1].Address, PubKey: k[1].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		return bond, com
	}

	// 1. Evidence slashing last validator -> ErrEmptyValidatorSet + full rollback; without evidence succeeds.
	t.Run("EvidenceSlashesLastValidatorRejected", func(t *testing.T) {
		bond, com := makeSingleVal(t)
		beforeBond, beforeCom := bond.Clone(), com.Clone()

		evLast := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)
		_, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, []*EquivocationEvidence{evLast}, nil)
		if !errors.Is(err, ErrEmptyValidatorSet) {
			t.Fatalf("slashing last validator: got %v, want ErrEmptyValidatorSet", err)
		}
		assertBondingStateV11Equal(t, bond, beforeBond)
		assertCommitteeStateV11Equal(t, com, beforeCom)

		// Without that evidence, the same block executes cleanly.
		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, nil, nil); err != nil {
			t.Fatalf("same block without emptying evidence should succeed, got %v", err)
		}
	})

	// 2. Last validator full unstake -> ErrEmptyValidatorSet + full rollback; without tx succeeds.
	t.Run("LastValidatorFullUnstakeRejected", func(t *testing.T) {
		bond, com := makeSingleVal(t)
		beforeBond, beforeCom := bond.Clone(), com.Clone()

		txExit, err := NewValidatorUnstakeTx(k[0], 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ExecuteBlockV11(bond, com, 1, k[0].Address, nil, nil, []*Tx{txExit})
		if !errors.Is(err, ErrEmptyValidatorSet) {
			t.Fatalf("last validator full unstake: got %v, want ErrEmptyValidatorSet", err)
		}
		assertBondingStateV11Equal(t, bond, beforeBond)
		assertCommitteeStateV11Equal(t, com, beforeCom)

		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, nil, nil); err != nil {
			t.Fatalf("same block without emptying unstake should succeed, got %v", err)
		}
	})

	// 3. Evidence + unstake together empty the committee (neither empties alone).
	t.Run("CombinedEvidenceAndUnstakeEmptyCommitteeRejected", func(t *testing.T) {
		bond, com := makeTwoVal(t)
		beforeBond, beforeCom := bond.Clone(), com.Clone()

		evK0 := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)
		txExitK1, err := NewValidatorUnstakeTx(k[1], 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}

		// Verify each alone succeeds on clones.
		if _, err := ExecuteBlockV11(bond.Clone(), com.Clone(), 1, k[0].Address, nil, []*EquivocationEvidence{evK0}, nil); err != nil {
			t.Fatalf("evK0 alone should succeed: %v", err)
		}
		if _, err := ExecuteBlockV11(bond.Clone(), com.Clone(), 1, k[0].Address, nil, nil, []*Tx{txExitK1}); err != nil {
			t.Fatalf("txExitK1 alone should succeed: %v", err)
		}

		// Together they empty the committee -> whole block rejected!
		_, err = ExecuteBlockV11(bond, com, 1, k[0].Address, nil, []*EquivocationEvidence{evK0}, []*Tx{txExitK1})
		if !errors.Is(err, ErrEmptyValidatorSet) {
			t.Fatalf("combined evidence+unstake emptying committee: got %v, want ErrEmptyValidatorSet", err)
		}
		assertBondingStateV11Equal(t, bond, beforeBond)
		assertCommitteeStateV11Equal(t, com, beforeCom)
	})

	// 4. Maturity does not change ActivePower -> selected committee identical before & after maturity.
	t.Run("MaturityDoesNotChangeSelectedCommittee", func(t *testing.T) {
		bond, com := makeTwoVal(t)
		bond.Ledger.Mint(k[1].Address, 150*protocol.NoetsPerNOE)
		txStake, _ := NewValidatorStakeTx(k[1], 150*protocol.NoetsPerNOE, 0, 0)
		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, nil, []*Tx{txStake}); err != nil {
			t.Fatal(err)
		}
		// Block 2: k[1] unstakes 250 NOE (200 boot + 50 NOE) -> matures at 2 + EpochDuration = 12, leaving 100 NOE active.
		txUnstake, _ := NewValidatorUnstakeTx(k[1], 250*protocol.NoetsPerNOE, 0, 1)
		if _, err := ExecuteBlockV11(bond, com, 2, k[0].Address, v11EmptyLastCommitForHeight(2), nil, []*Tx{txUnstake}); err != nil {
			t.Fatal(err)
		}
		for h := uint64(3); h < 12; h++ {
			if _, err := ExecuteBlockV11(bond, com, h, k[0].Address, v11EmptyLastCommitForHeight(h), nil, nil); err != nil {
				t.Fatalf("ExecuteBlockV11(%d): %v", h, err)
			}
		}
		if len(bond.UnbondingQueue) != 1 || len(bond.BootstrapUnbondingQueue) != 1 {
			t.Fatalf("expected both unbonding queues non-empty before maturity")
		}
		beforeMat, err := SelectActiveValidatorsV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		// Block 12 matures BOTH queues.
		if _, err := ExecuteBlockV11(bond, com, 12, k[0].Address, v11EmptyLastCommitForHeight(12), nil, nil); err != nil {
			t.Fatalf("ExecuteBlockV11(12 maturity): %v", err)
		}
		if len(bond.UnbondingQueue) != 0 || len(bond.BootstrapUnbondingQueue) != 0 {
			t.Fatalf("expected both unbonding queues drained at height 12")
		}
		afterMat, err := SelectActiveValidatorsV11(bond)
		if err != nil {
			t.Fatal(err)
		}
		assertValidatorSetEqual(t, "selected committee across maturity", afterMat, beforeMat)
	})

	// 5. AssembleBlockV11 defers committee-emptying evidence, drops other invalid items, and builds an executable block.
	t.Run("AssembleBlockV11DefersEmptyingEvidenceAndBuildsValidBlock", func(t *testing.T) {
		bond, com := makeTwoVal(t)
		bond.Ledger.Mint(k[2].Address, 300*protocol.NoetsPerNOE)
		beforeBond, beforeCom := bond.Clone(), com.Clone()

		evK0 := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)     // valid & accepted (leaves k[1])
		evK0Dup := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 1)  // duplicate (k[0], 1) -> dropped, NOT deferred
		evK1Last := v11BondMakePrevalidatedEvidence(gen, k[1], 1, 0) // would empty committee -> MUST go to deferredEvidence!
		txStakeK2, _ := NewValidatorStakeTx(k[2], 150*protocol.NoetsPerNOE, 100, 0)
		txBadUnstake, _ := NewValidatorUnstakeTx(k[1], 999*protocol.NoetsPerNOE, 0, 0) // over-unstake -> dropped
		txTransfer, _ := NewTransferTx(k[2], k[3].Address, 10*protocol.NoetsPerNOE, 100, 1)

		evs, txs, deferred := AssembleBlockV11(
			bond, com, 1, k[0].Address, nil,
			[]*EquivocationEvidence{evK0, evK0Dup, evK1Last},
			[]*Tx{txStakeK2, txBadUnstake, txTransfer},
		)
		// AssembleBlockV11 must never mutate input state.
		assertBondingStateV11Equal(t, bond, beforeBond)
		assertCommitteeStateV11Equal(t, com, beforeCom)

		if len(evs) != 1 || evs[0] != evK0 {
			t.Fatalf("assembled evidence = %d, want [evK0]", len(evs))
		}
		if len(deferred) != 1 || deferred[0] != evK1Last {
			t.Fatalf("deferredEvidence = %d, want [evK1Last]", len(deferred))
		}
		if len(txs) != 2 || txs[0] != txStakeK2 || txs[1] != txTransfer {
			t.Fatalf("assembled txs = %d, want [txStakeK2, txTransfer]", len(txs))
		}
		// Assembled block MUST succeed under ExecuteBlockV11.
		if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, evs, txs); err != nil {
			t.Fatalf("ExecuteBlockV11 on assembled block failed: %v", err)
		}
	})

	t.Run("AssembleUnstakeAfterSlashing", func(t *testing.T) {
		bond, com := makeTwoVal(t)
		proposer := k[0].Address
		ev := v11BondMakePrevalidatedEvidence(gen, k[1], 1, 0)
		exit, err := NewValidatorUnstakeTx(k[1], 200*protocol.NoetsPerNOE, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		evidence := []*EquivocationEvidence{ev}
		candidates := []*Tx{exit}

		// The same full unstake is valid only before the evidence is applied.
		if _, err := ExecuteBlockV11(bond.Clone(), com.Clone(), 1, proposer, nil, nil, candidates); err != nil {
			t.Fatalf("unstake before slash: %v", err)
		}
		if _, err := ExecuteBlockV11(bond.Clone(), com.Clone(), 1, proposer, nil, evidence, candidates); !errors.Is(err, ErrInsufficientStakedAmount) {
			t.Fatalf("unstake after slash: got %v, want ErrInsufficientStakedAmount", err)
		}
		evs, txs, deferred := AssembleBlockV11(bond, com, 1, proposer, nil, evidence, candidates)
		if len(evs) != 1 || evs[0] != ev || len(deferred) != 0 || len(txs) != 0 {
			t.Fatalf("want only the slash, got evidence=%d deferred=%d txs=%d", len(evs), len(deferred), len(txs))
		}
		if _, err := ExecuteBlockV11(bond, com, 1, proposer, nil, evs, txs); err != nil {
			t.Fatalf("execute assembled block: %v", err)
		}
	})

	// 6. Atomic rollback across all 5 failure modes.
	t.Run("ExecuteBlockV11AtomicRollbackAllFailureModes", func(t *testing.T) {
		// (a) Non-contiguous height.
		{
			bond, com := makeTwoVal(t)
			beforeBond, beforeCom := bond.Clone(), com.Clone()
			if _, err := ExecuteBlockV11(bond, com, 2, k[0].Address, v11EmptyLastCommitForHeight(2), nil, nil); !errors.Is(err, ErrChainLinkBroken) {
				t.Fatalf("height jump: got %v, want ErrChainLinkBroken", err)
			}
			assertBondingStateV11Equal(t, bond, beforeBond)
			assertCommitteeStateV11Equal(t, com, beforeCom)
		}
		// (b) Invalid evidence (duplicate in same block after first succeeds).
		{
			bond, com := makeTwoVal(t)
			beforeBond, beforeCom := bond.Clone(), com.Clone()
			ev1 := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)
			ev2 := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 1)
			if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, []*EquivocationEvidence{ev1, ev2}, nil); !errors.Is(err, ErrDuplicateEvidence) {
				t.Fatalf("duplicate evidence: got %v, want ErrDuplicateEvidence", err)
			}
			assertBondingStateV11Equal(t, bond, beforeBond)
			assertCommitteeStateV11Equal(t, com, beforeCom)
		}
		// (c) Invalid tx (second tx fails after valid evidence and valid first tx).
		{
			bond, com := makeTwoVal(t)
			bond.Ledger.Mint(k[2].Address, 300*protocol.NoetsPerNOE)
			beforeBond, beforeCom := bond.Clone(), com.Clone()
			ev1 := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)
			txOK, _ := NewValidatorStakeTx(k[2], 150*protocol.NoetsPerNOE, 100, 0)
			txBad, _ := NewValidatorUnstakeTx(k[2], 999*protocol.NoetsPerNOE, 0, 1)
			if _, err := ExecuteBlockV11(bond, com, 1, k[1].Address, nil, []*EquivocationEvidence{ev1}, []*Tx{txOK, txBad}); !errors.Is(err, ErrInsufficientStakedAmount) {
				t.Fatalf("invalid tx2: got %v, want ErrInsufficientStakedAmount", err)
			}
			assertBondingStateV11Equal(t, bond, beforeBond)
			assertCommitteeStateV11Equal(t, com, beforeCom)
		}
		// (d) Empty committee (evidence succeeds in bond, SelectActiveValidatorsV11 rejects).
		{
			bond, com := makeSingleVal(t)
			beforeBond, beforeCom := bond.Clone(), com.Clone()
			ev := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)
			if _, err := ExecuteBlockV11(bond, com, 1, k[0].Address, nil, []*EquivocationEvidence{ev}, nil); !errors.Is(err, ErrEmptyValidatorSet) {
				t.Fatalf("empty committee: got %v, want ErrEmptyValidatorSet", err)
			}
			assertBondingStateV11Equal(t, bond, beforeBond)
			assertCommitteeStateV11Equal(t, com, beforeCom)
		}
		// (e) Total voting power exceeded during tx execution (after valid evidence mutated dryBond).
		{
			bond, com := makeTwoVal(t)
			// k[0] boot=200 NOE (will be slashed by ev), k[1] boot=200 NOE + NOE set close to MaxTotalVotingPower.
			bond.ValidatorStakes[k[1].Address] = protocol.MaxTotalVotingPower - 200*protocol.NoetsPerNOE - MinValidatorStakeNoets
			bond.Ledger.Mint(k[2].Address, MinValidatorStakeNoets+1000)
			beforeBond, beforeCom := bond.Clone(), com.Clone()

			evK0 := v11BondMakePrevalidatedEvidence(gen, k[0], 1, 0)
			txOver, _ := NewValidatorStakeTx(k[2], MinValidatorStakeNoets+1, 0, 0)
			if _, err := ExecuteBlockV11(bond, com, 1, k[1].Address, nil, []*EquivocationEvidence{evK0}, []*Tx{txOver}); !errors.Is(err, ErrTotalVotingPowerExceeded) {
				t.Fatalf("total power exceeded: got %v, want ErrTotalVotingPowerExceeded", err)
			}
			assertBondingStateV11Equal(t, bond, beforeBond)
			assertCommitteeStateV11Equal(t, com, beforeCom)
		}
	})
}

// TestV11_10_HistoryRetentionWindowAndReplayDeterminism covers requirement (h):
//   - Execute >= 3*EpochDuration consecutive blocks with >= 3 committee changes;
//   - After every height Tip: every h in (Tip-EpochDuration, Tip] returns the exact
//     governing ValidatorSet recorded when h executed; Tip+1 returns Validators;
//     0, Tip+2, Tip-EpochDuration, and earlier pruned heights return (nil, false);
//   - Replaying the exact same block sequence yields identical CommitteeStateV11
//     (including every ProposerPriority) and BondingStateV11.
func TestV11_10_HistoryRetentionWindowAndReplayDeterminism(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies() // EpochDuration = 10
	epDur := sched.EpochDuration()
	totalBlocks := 3*epDur + 3 // 33 blocks
	k := v11CommSortKeysByAddr(v11CommGetKeys(t, 6))
	gen := sha256.Sum256([]byte("v11-10-h-gen"))

	type blockInput struct {
		height   uint64
		proposer ncrypto.Address
		evidence []*EquivocationEvidence
		txs      []*Tx
	}

	buildScript := func(t *testing.T) []blockInput {
		t.Helper()
		txStakeK3, _ := NewValidatorStakeTx(k[3], 150*protocol.NoetsPerNOE, 100, 0)
		txStakeK4, _ := NewValidatorStakeTx(k[4], 250*protocol.NoetsPerNOE, 100, 0)
		txUnstakeK1, _ := NewValidatorUnstakeTx(k[1], 200*protocol.NoetsPerNOE, 0, 0)
		evSlashK2 := v11BondMakePrevalidatedEvidence(gen, k[2], 5, 0)
		txStakeK5, _ := NewValidatorStakeTx(k[5], 180*protocol.NoetsPerNOE, 100, 0)

		script := make([]blockInput, 0, totalBlocks)
		for h := uint64(1); h <= totalBlocks; h++ {
			bi := blockInput{height: h, proposer: k[0].Address}
			switch h {
			case 3: // Change #1: k[3] stakes
				bi.txs = []*Tx{txStakeK3}
			case 11: // Change #2: k[4] stakes and k[1] exits
				bi.txs = []*Tx{txStakeK4, txUnstakeK1}
			case 14: // Change #3: k[2] slashed by evidence
				bi.evidence = []*EquivocationEvidence{evSlashK2}
			case 23: // Change #4: k[5] stakes
				bi.txs = []*Tx{txStakeK5}
			}
			script = append(script, bi)
		}
		return script
	}

	runReplay := func(t *testing.T, script []blockInput) (*BondingStateV11, *CommitteeStateV11) {
		t.Helper()
		bond, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
			{Address: k[0].Address, PubKey: k[0].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			{Address: k[1].Address, PubKey: k[1].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
			{Address: k[2].Address, PubKey: k[2].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		bond.Ledger.Mint(k[3].Address, 300*protocol.NoetsPerNOE)
		bond.Ledger.Mint(k[4].Address, 300*protocol.NoetsPerNOE)
		bond.Ledger.Mint(k[5].Address, 300*protocol.NoetsPerNOE)
		com, err := NewCommitteeStateV11(bond)
		if err != nil {
			t.Fatal(err)
		}

		// Record the exact governing committee at each executed height.
		governedBy := make(map[uint64]*ValidatorSet, totalBlocks)
		distinctCommitteeHashes := make(map[ncrypto.Hash]bool)

		for _, bi := range script {
			gov := com.Validators.Clone()
			governedBy[bi.height] = gov
			distinctCommitteeHashes[gov.Hash()] = true

			if _, err := ExecuteBlockV11(bond, com, bi.height, bi.proposer, v11EmptyLastCommitForHeight(bi.height), bi.evidence, bi.txs); err != nil {
				t.Fatalf("ExecuteBlockV11(h=%d): %v", bi.height, err)
			}
			tip := com.Tip
			if tip != bi.height {
				t.Fatalf("Tip=%d want %d", tip, bi.height)
			}

			// Height 0 and Tip+2 MUST always return false.
			if _, ok := com.ValidatorSetAtHeight(0); ok {
				t.Fatalf("tip=%d: ValidatorSetAtHeight(0) must return false", tip)
			}
			if _, ok := com.ValidatorSetAtHeight(tip + 2); ok {
				t.Fatalf("tip=%d: ValidatorSetAtHeight(tip+2=%d) must return false", tip, tip+2)
			}
			// Height Tip+1 MUST return current Validators.
			vNext, ok := com.ValidatorSetAtHeight(tip + 1)
			if !ok {
				t.Fatalf("tip=%d: ValidatorSetAtHeight(tip+1=%d) returned false", tip, tip+1)
			}
			assertValidatorSetEqual(t, fmt.Sprintf("tip=%d h=tip+1", tip), vNext, com.Validators)

			// Check every height 1..tip against the retention boundary (tip-epDur, tip].
			var minRetained uint64 = 1
			if tip >= epDur {
				minRetained = tip - epDur + 1
			}
			for h := uint64(1); h <= tip; h++ {
				gotVS, ok := com.ValidatorSetAtHeight(h)
				if h >= minRetained {
					if !ok {
						t.Fatalf("tip=%d: ValidatorSetAtHeight(%d) missing inside window (%d, %d]", tip, h, tip-epDur, tip)
					}
					assertValidatorSetEqual(t, fmt.Sprintf("tip=%d history[%d]", tip, h), gotVS, governedBy[h])
				} else {
					if ok {
						t.Fatalf("tip=%d: pruned height %d <= cutoff %d must return false", tip, h, tip-epDur)
					}
					if _, leaked := com.History[h]; leaked {
						t.Fatalf("tip=%d: pruned height %d leaked in com.History map", tip, h)
					}
				}
			}
		}

		if len(distinctCommitteeHashes) < 4 {
			t.Fatalf("expected >= 4 distinct committee compositions (initial + 3 changes), got %d", len(distinctCommitteeHashes))
		}
		return bond, com
	}

	script := buildScript(t)
	bond1, com1 := runReplay(t, script)
	bond2, com2 := runReplay(t, script)
	assertBondingStateV11Equal(t, bond1, bond2)
	assertCommitteeStateV11Equal(t, com1, com2)
}

// TestV11_10_CloneDeepCopyIsolation covers requirement (i):
// mutating Validators, NextValidators, or History on a clone never affects the
// original, and mutating the original never affects a clone.
func TestV11_10_CloneDeepCopyIsolation(t *testing.T) {
	sched, pol, sunset := v11BondTestnetPolicies()
	k := v11CommSortKeysByAddr(v11CommGetKeys(t, 2))
	bond, err := NewBondingStateV11("testnet", sched, pol, sunset, []BootstrapGenesisValidatorV11{
		{Address: k[0].Address, PubKey: k[0].PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		{Address: k[1].Address, PubKey: k[1].PublicKeyBytes(), VotingPower: 300 * protocol.NoetsPerNOE},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	orig, err := NewCommitteeStateV11(bond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteBlockV11(bond, orig, 1, k[0].Address, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteBlockV11(bond, orig, 2, k[0].Address, v11EmptyLastCommitForHeight(2), nil, nil); err != nil {
		t.Fatal(err)
	}

	// Capture independent scalar snapshots (NOT via orig.Clone()) so a buggy
	// Clone() that aliases History/Validators/NextValidators cannot mask itself.
	origTip := orig.Tip
	origVal0Power := orig.Validators.Validators[0].VotingPower
	origVal0Prio := orig.Validators.Validators[0].ProposerPriority
	origVal0Pub0 := orig.Validators.Validators[0].PubKey[0]
	origNext0Power := orig.NextValidators.Validators[0].VotingPower
	origNext0Prio := orig.NextValidators.Validators[0].ProposerPriority
	origNext0Pub0 := orig.NextValidators.Validators[0].PubKey[0]
	origHistLen := len(orig.History)
	origH1Power := orig.History[1].Validators[0].VotingPower
	origH1Prio := orig.History[1].Validators[0].ProposerPriority
	origH1Pub0 := orig.History[1].Validators[0].PubKey[0]

	cp := orig.Clone()

	// Mutate clone across Validators, NextValidators, and History (map + slice + pubkey bytes).
	cp.Tip = 999
	cp.Validators.Validators[0].VotingPower = 12345
	cp.Validators.Validators[0].ProposerPriority = 777
	cp.Validators.Validators[0].PubKey[0] ^= 0xff
	cp.NextValidators.Validators[0].VotingPower = 23456
	cp.NextValidators.Validators[0].ProposerPriority = 888
	cp.NextValidators.Validators[0].PubKey[0] ^= 0xaa
	cp.History[1].Validators[0].VotingPower = 54321
	cp.History[1].Validators[0].ProposerPriority = 666
	cp.History[1].Validators[0].PubKey[0] ^= 0x55
	cp.History[99] = cp.Validators.Clone()
	delete(cp.History, 2)

	if orig.Tip != origTip ||
		orig.Validators.Validators[0].VotingPower != origVal0Power ||
		orig.Validators.Validators[0].ProposerPriority != origVal0Prio ||
		orig.Validators.Validators[0].PubKey[0] != origVal0Pub0 ||
		orig.NextValidators.Validators[0].VotingPower != origNext0Power ||
		orig.NextValidators.Validators[0].ProposerPriority != origNext0Prio ||
		orig.NextValidators.Validators[0].PubKey[0] != origNext0Pub0 {
		t.Fatalf("mutating clone altered orig Validators/NextValidators/Tip")
	}
	if len(orig.History) != origHistLen || orig.History[2] == nil || orig.History[99] != nil {
		t.Fatalf("mutating clone History map altered orig.History (len=%d has2=%v has99=%v)",
			len(orig.History), orig.History[2] != nil, orig.History[99] != nil)
	}
	if orig.History[1].Validators[0].VotingPower != origH1Power ||
		orig.History[1].Validators[0].ProposerPriority != origH1Prio ||
		orig.History[1].Validators[0].PubKey[0] != origH1Pub0 {
		t.Fatalf("mutating clone History[1] altered orig.History[1]")
	}

	// Reverse direction: mutate orig and verify cp2 (fresh clone) is completely untouched.
	cp2 := orig.Clone()
	orig.Tip = 555
	orig.Validators.Validators[0].ProposerPriority = -999
	orig.NextValidators.Validators[0].VotingPower = 11111
	orig.History[1].Validators[0].ProposerPriority = -888
	orig.History[77] = orig.Validators.Clone()
	delete(orig.History, 2)

	if cp2.Tip != origTip ||
		cp2.Validators.Validators[0].ProposerPriority != origVal0Prio ||
		cp2.NextValidators.Validators[0].VotingPower != origNext0Power ||
		len(cp2.History) != origHistLen || cp2.History[2] == nil || cp2.History[77] != nil ||
		cp2.History[1].Validators[0].ProposerPriority != origH1Prio {
		t.Fatalf("mutating orig altered cp2 (tip=%d histLen=%d has2=%v has77=%v)",
			cp2.Tip, len(cp2.History), cp2.History[2] != nil, cp2.History[77] != nil)
	}
}

// TestV11_10_ProductionCodeDoesNotReferenceV11CommitteeSymbols covers
// requirement (j): verifies via go/ast that ZERO non-test Go files outside
// ledger/committee_v11.go and ledger/bonding_v11.go reference any exported
// symbol declared in ledger/committee_v11.go before Wire v11 cutover (item 22).
func TestV11_10_ProductionCodeDoesNotReferenceV11CommitteeSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	committeeRel := filepath.Join("ledger", "committee_v11.go")
	bondingRel := filepath.Join("ledger", "bonding_v11.go")
	allowedFiles := map[string]bool{
		filepath.Join("ledger", "execution_v11.go"): true, // Item 22: verified replay.
		committeeRel: true,
		bondingRel:   true, // Wire v11 Plan item 09 (test-only until item 22) shares ErrTotalVotingPowerExceeded/check helper
	}
	allowedFiles[filepath.Join("ledger", "availability_v12.go")] = true             // D6: isolated committee snapshot.
	allowedFiles[filepath.Join("ledger", "header_v11.go")] = true                   // Item 15a, test-only until item 22.
	allowedFiles[filepath.Join("internal", "brainfetch", "recovery_v12.go")] = true // D7: isolated replay.
	allowedFiles[filepath.Join("ledger", "recovery_v12.go")] = true                 // D7: isolated checkpoint validation.
	allowedFiles[filepath.Join("ledger", "state_root_v11.go")] = true
	allowedFiles[filepath.Join("p2p", "commit_v11.go")] = true         // Item 17, test-only until item 22.
	allowedFiles[filepath.Join("p2p", "packing_v11.go")] = true        // Item 16, test-only until item 22.
	allowedFiles[filepath.Join("node", "genesis_block_v11.go")] = true // Item 15c, test-only until item 22.

	fset := token.NewFileSet()
	declaredSymbols := make(map[string]string)
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, committeeRel), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", committeeRel, err)
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil && d.Name.IsExported() {
				declaredSymbols[d.Name.Name] = committeeRel
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && s.Name.IsExported() {
						declaredSymbols[s.Name.Name] = committeeRel
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name != nil && name.IsExported() {
							declaredSymbols[name.Name] = committeeRel
						}
					}
				}
			}
		}
	}
	if len(declaredSymbols) < 6 {
		t.Fatalf("expected >= 6 exported Wire v11 item 10 symbols, got %d: %v", len(declaredSymbols), declaredSymbols)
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
		t.Fatalf("production code references Wire v11 item 10 symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}
