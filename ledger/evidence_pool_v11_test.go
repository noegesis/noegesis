package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func v11PoolKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("noegesis/v11-05b-pool-test/" + label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func v11PoolHash(tag string) ncrypto.Hash {
	return sha256.Sum256([]byte("noegesis/v11-05b-hash/" + tag))
}

func v11PoolMakeEvidence(
	t *testing.T,
	gen ncrypto.Hash,
	offender *ncrypto.KeyPair,
	height uint64,
	round uint32,
	voteType VoteType,
	tagA, tagB string,
) *EquivocationEvidence {
	t.Helper()
	hashA := v11PoolHash(fmt.Sprintf("%s-%d-%d-%s", offender.Address.Short(), height, round, tagA))
	hashB := v11PoolHash(fmt.Sprintf("%s-%d-%d-%s", offender.Address.Short(), height, round, tagB))
	if hashA == hashB {
		hashB[0] ^= 0x01
	}
	voteA, err := SignBFTVote(offender, gen, height, round, voteType, hashA)
	if err != nil {
		t.Fatalf("SignBFTVote A: %v", err)
	}
	voteB, err := SignBFTVote(offender, gen, height, round, voteType, hashB)
	if err != nil {
		t.Fatalf("SignBFTVote B: %v", err)
	}
	return &EquivocationEvidence{
		GenesisHash:    gen,
		Height:         height,
		Round:          round,
		RoundB:         round,
		VoteType:       voteType,
		BlockHashA:     hashA,
		BlockHashB:     hashB,
		OffenderPubKey: offender.PublicKeyBytes(),
		VoteA:          voteA,
		VoteB:          voteB,
	}
}

func v11PoolNewSchedule(epochDur uint64) EpochSchedule {
	if epochDur < 10 {
		epochDur = 10
	}
	// Distribute epochDur cleanly across the four positive phases.
	c := epochDur / 4
	f := epochDur / 4
	r := epochDur / 4
	ch := epochDur - c - f - r
	return EpochSchedule{
		CommitBlocks:            c,
		FutureDelayBlocks:       f,
		RevealBlocks:            r,
		ChallengeBlocks:         ch,
		MinCommitDurationSec:    0,
		MinExamDurationSec:      0,
		MinRevealDurationSec:    0,
		MinChallengeDurationSec: 0,
	}
}

func v11PoolProduceQuorumBlock(t *testing.T, ch *Chain, keyMap map[ncrypto.Address]*ncrypto.KeyPair, ts int64) *Block {
	t.Helper()
	nextH := ch.Height() + 1
	vs := ch.Validators()
	prop, err := vs.ProposerForRound(nextH, 0, ch.TipHash())
	if err != nil {
		t.Fatalf("ProposerForRound(%d): %v", nextH, err)
	}
	blk, err := ch.BuildCandidateBlockForRound(keyMap[prop.Address], 0, ts)
	if err != nil {
		t.Fatalf("BuildCandidateBlockForRound(%d): %v", nextH, err)
	}
	bh := blk.Hash()
	gen := ch.GenesisHash()
	quorum := vs.QuorumPower()
	var voted uint64
	// Sign descending by voting power so high-power test committees reach
	// valid >2/3 quorum with minimal ML-DSA-65 work while keeping all
	// validators genuinely active in the committee.
	sortedVals := append([]Validator(nil), vs.Validators...)
	sort.Slice(sortedVals, func(i, j int) bool {
		if sortedVals[i].VotingPower != sortedVals[j].VotingPower {
			return sortedVals[i].VotingPower > sortedVals[j].VotingPower
		}
		return bytes.Compare(sortedVals[i].Address[:], sortedVals[j].Address[:]) < 0
	})
	var votes []CommitVote
	for _, v := range sortedVals {
		vote, err := SignBFTVote(keyMap[v.Address], gen, nextH, 0, VoteTypeCommit, bh)
		if err != nil {
			t.Fatalf("SignBFTVote(%d): %v", nextH, err)
		}
		votes = append(votes, vote)
		voted += v.VotingPower
		if voted >= quorum {
			break
		}
	}
	blk.QC = &QuorumCertificate{
		Height:    nextH,
		Round:     0,
		BlockHash: bh,
		Votes:     votes,
	}
	if err := ch.ApplyBlock(blk); err != nil {
		t.Fatalf("ApplyBlock(%d): %v", nextH, err)
	}
	return blk
}

func v11PoolAdvanceBlocks(t *testing.T, ch *Chain, keyMap map[ncrypto.Address]*ncrypto.KeyPair, count int, ts int64) int64 {
	t.Helper()
	for i := 0; i < count; i++ {
		ts += 10
		v11PoolProduceQuorumBlock(t, ch, keyMap, ts)
	}
	return ts
}

// TestV11_05b_AntiFloodSingleOffender256Heights covers requirement (a):
// a single minimum-stake validator double-signs at 256 distinct unexpired
// heights while another offender has 1 evidence; both MUST remain in the pool
// with exactly 1 entry each (pool indexed by Offender, not (Offender, Height)).
func TestV11_05b_AntiFloodSingleOffender256Heights(t *testing.T) {
	v0 := v11PoolKey(t, "a-v0")
	v1 := v11PoolKey(t, "a-v1")
	v2 := v11PoolKey(t, "a-v2")
	attacker := v11PoolKey(t, "a-attacker-minstake")
	otherOffender := v11PoolKey(t, "a-other-offender")

	kps := []*ncrypto.KeyPair{v0, v1, v2, attacker, otherOffender}
	vals := []Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100_000 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
		{Address: attacker.Address, PubKey: attacker.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
		{Address: otherOffender.Address, PubKey: otherOffender.PublicKeyBytes(), VotingPower: MinValidatorStakeNoets},
	}
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for _, kp := range kps {
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	// EpochDuration = 270 so heights 1..256 are all simultaneously unexpired.
	sched := v11PoolNewSchedule(270)
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := NewChainWithCommittee(sched, policy, v0, alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11PoolAdvanceBlocks(t, ch, keyMap, 256, ch.Tip().Header.TimestampUnix)

	gen := ch.GenesisHash()
	pool := NewEvidencePoolV11()

	// Submit otherOffender's single evidence first (at height 1, oldest height).
	otherEv := v11PoolMakeEvidence(t, gen, otherOffender, 1, 0, VoteTypeCommit, "otherA", "otherB")
	admitted, err := pool.Submit(ch, otherEv, EvidenceSourceRemote)
	if err != nil || !admitted {
		t.Fatalf("submit otherOffender failed: admitted=%v err=%v", admitted, err)
	}

	// Attacker floods 256 distinct unexpired heights (1..256) as remote evidence.
	// Pre-sign the 256 independent ML-DSA-65 proofs in parallel, then submit sequentially.
	attackerEvs := make([]*EquivocationEvidence, 256)
	var wg sync.WaitGroup
	for idx := 0; idx < 256; idx++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			attackerEvs[i] = v11PoolMakeEvidence(t, gen, attacker, uint64(i+1), 0, VoteTypeCommit, "attA", "attB")
		}(idx)
	}
	wg.Wait()
	for idx, ev := range attackerEvs {
		h := uint64(idx + 1)
		admitted, err := pool.Submit(ch, ev, EvidenceSourceRemote)
		if err != nil {
			t.Fatalf("submit attacker height %d failed: %v", h, err)
		}
		if !admitted {
			t.Fatalf("expected attacker height %d to replace lower height", h)
		}
	}

	if got := pool.Len(); got != 2 {
		t.Fatalf("anti-flood pool len = %d, want 2 (1 per offender)", got)
	}
	gotOther, ok := pool.Get(otherOffender.Address)
	if !ok {
		t.Fatalf("otherOffender was crowded out of evidence pool")
	}
	if gotOther.Evidence.Height != 1 {
		t.Fatalf("otherOffender height = %d, want 1", gotOther.Evidence.Height)
	}
	gotAtt, ok := pool.Get(attacker.Address)
	if !ok {
		t.Fatalf("attacker missing from evidence pool")
	}
	if gotAtt.Evidence.Height != 256 {
		t.Fatalf("attacker retained height = %d, want 256 (latest height)", gotAtt.Evidence.Height)
	}
}

// TestV11_05b_SameOffenderReplacementRules covers requirement (b):
// positive and negative cases for Rules 2a, 2b, and 2c.
func TestV11_05b_SameOffenderReplacementRules(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11PoolKey(t, "b-v0"),
		v11PoolKey(t, "b-v1"),
		v11PoolKey(t, "b-v2"),
		v11PoolKey(t, "b-v3"),
	}
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11PoolAdvanceBlocks(t, ch, keyMap, 6, ch.Tip().Header.TimestampUnix)
	gen := ch.GenesisHash()
	offender := kps[3]

	// Rule 2a positive: local replaces remote (even when local height < remote height).
	t.Run("2a_LocalReplacesRemote", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		evRemoteH5 := v11PoolMakeEvidence(t, gen, offender, 5, 0, VoteTypeCommit, "r5a", "r5b")
		evLocalH3 := v11PoolMakeEvidence(t, gen, offender, 3, 0, VoteTypeCommit, "l3a", "l3b")

		if admitted, err := pool.Submit(ch, evRemoteH5, EvidenceSourceRemote); err != nil || !admitted {
			t.Fatalf("seed remote failed: admitted=%v err=%v", admitted, err)
		}
		if admitted, err := pool.Submit(ch, evLocalH3, EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("local should replace remote: admitted=%v err=%v", admitted, err)
		}
		got, ok := pool.Get(offender.Address)
		if !ok || got.Source != EvidenceSourceLocal || got.Evidence.Height != 3 || got.Evidence.HashV11() != evLocalH3.HashV11() {
			t.Fatalf("expected local h=3 to replace remote h=5; got ok=%v src=%s h=%d", ok, got.Source, got.Evidence.Height)
		}
	})

	// Rule 2a negative: remote NEVER replaces local (even when remote height > local height).
	t.Run("2a_RemoteDoesNotReplaceLocal", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		evLocalH3 := v11PoolMakeEvidence(t, gen, offender, 3, 0, VoteTypeCommit, "l3a", "l3b")
		evRemoteH6 := v11PoolMakeEvidence(t, gen, offender, 6, 0, VoteTypeCommit, "r6a", "r6b")

		if admitted, err := pool.Submit(ch, evLocalH3, EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("seed local failed: admitted=%v err=%v", admitted, err)
		}
		admitted, err := pool.Submit(ch, evRemoteH6, EvidenceSourceRemote)
		if err != nil {
			t.Fatalf("unexpected error submitting remote against local: %v", err)
		}
		if admitted {
			t.Fatalf("remote MUST NOT replace local for the same offender")
		}
		got, ok := pool.Get(offender.Address)
		if !ok || got.Source != EvidenceSourceLocal || got.Evidence.Height != 3 || got.Evidence.HashV11() != evLocalH3.HashV11() {
			t.Fatalf("expected local h=3 retained; got ok=%v src=%s h=%d", ok, got.Source, got.Evidence.Height)
		}
	})

	// Rule 2b positive & negative for both remote and local sources.
	for _, src := range []EvidenceSourceV11{EvidenceSourceRemote, EvidenceSourceLocal} {
		t.Run("2b_SameSource_"+src.String(), func(t *testing.T) {
			pool := NewEvidencePoolV11()
			evH4 := v11PoolMakeEvidence(t, gen, offender, 4, 0, VoteTypeCommit, "h4a", "h4b")
			evH6 := v11PoolMakeEvidence(t, gen, offender, 6, 0, VoteTypeCommit, "h6a", "h6b")
			evH2 := v11PoolMakeEvidence(t, gen, offender, 2, 0, VoteTypeCommit, "h2a", "h2b")

			if admitted, err := pool.Submit(ch, evH4, src); err != nil || !admitted {
				t.Fatalf("seed h4 failed: admitted=%v err=%v", admitted, err)
			}
			// Positive: strictly larger height replaces.
			if admitted, err := pool.Submit(ch, evH6, src); err != nil || !admitted {
				t.Fatalf("higher height h6 should replace h4: admitted=%v err=%v", admitted, err)
			}
			got, _ := pool.Get(offender.Address)
			if got.Evidence.Height != 6 || got.Evidence.HashV11() != evH6.HashV11() {
				t.Fatalf("expected h6 after replacement, got h=%d", got.Evidence.Height)
			}
			// Negative: lower height does NOT replace.
			if admitted, err := pool.Submit(ch, evH2, src); err != nil || admitted {
				t.Fatalf("lower height h2 must not replace h6: admitted=%v err=%v", admitted, err)
			}
			got, _ = pool.Get(offender.Address)
			if got.Evidence.Height != 6 || got.Evidence.HashV11() != evH6.HashV11() {
				t.Fatalf("expected h6 retained against h2, got h=%d", got.Evidence.Height)
			}
		})
	}

	// Rule 2c positive (keep existing on equal source + equal height) and negative (reject incoming replacement).
	for _, src := range []EvidenceSourceV11{EvidenceSourceRemote, EvidenceSourceLocal} {
		t.Run("2c_SameSourceSameHeightKeepsExisting_"+src.String(), func(t *testing.T) {
			pool := NewEvidencePoolV11()
			evFirst := v11PoolMakeEvidence(t, gen, offender, 5, 0, VoteTypeCommit, "firstA", "firstB")
			evSecond := v11PoolMakeEvidence(t, gen, offender, 5, 1, VoteTypePrevote, "secondA", "secondB")

			if admitted, err := pool.Submit(ch, evFirst, src); err != nil || !admitted {
				t.Fatalf("seed first failed: admitted=%v err=%v", admitted, err)
			}
			admitted, err := pool.Submit(ch, evSecond, src)
			if err != nil {
				t.Fatalf("unexpected error on equal source+height: %v", err)
			}
			if admitted {
				t.Fatalf("equal source+height must keep existing entry, not replace")
			}
			got, ok := pool.Get(offender.Address)
			if !ok || got.Evidence.HashV11() != evFirst.HashV11() {
				t.Fatalf("expected first entry retained, got hash %s want %s", got.Evidence.HashV11().Short(), evFirst.HashV11().Short())
			}
		})
	}
}

// TestV11_05b_ClearRemainingAfterOffenderExecuted covers requirement (c):
// executing offender X at height h1 in a committed block immediately clears
// X's pending evidence at height h2 from the pool while leaving other
// offenders unaffected.
func TestV11_05b_ClearRemainingAfterOffenderExecuted(t *testing.T) {
	v0 := v11PoolKey(t, "c-v0")
	v1 := v11PoolKey(t, "c-v1")
	offenderX := v11PoolKey(t, "c-offenderX")
	offenderY := v11PoolKey(t, "c-offenderY")

	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	alloc := map[ncrypto.Address]uint64{
		v0.Address:        500 * protocol.NoetsPerNOE,
		v1.Address:        500 * protocol.NoetsPerNOE,
		offenderX.Address: 500 * protocol.NoetsPerNOE,
		offenderY.Address: 500 * protocol.NoetsPerNOE,
	}
	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewChainWithCommittee(sched, policy, v0, alloc, testfixtures.NewBigramBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	keyMap := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address:        v0,
		v1.Address:        v1,
		offenderX.Address: offenderX,
		offenderY.Address: offenderY,
	}

	// Block 1: stake v0, v1, offenderX, offenderY (activates at height 3 under H+2).
	for _, kp := range []*ncrypto.KeyPair{v0, v1, offenderX, offenderY} {
		tx, err := NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, 1_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}
	ts := v11PoolAdvanceBlocks(t, ch, keyMap, 4, ch.Tip().Header.TimestampUnix) // tip = 4

	gen := ch.GenesisHash()
	pool := NewEvidencePoolV11()

	// Pool holds offenderX at h2=4 and offenderY at h2=4.
	evXh2 := v11PoolMakeEvidence(t, gen, offenderX, 4, 0, VoteTypeCommit, "xh2A", "xh2B")
	evYh2 := v11PoolMakeEvidence(t, gen, offenderY, 4, 0, VoteTypeCommit, "yh2A", "yh2B")
	if admitted, err := pool.Submit(ch, evXh2, EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("submit X@h2: admitted=%v err=%v", admitted, err)
	}
	if admitted, err := pool.Submit(ch, evYh2, EvidenceSourceRemote); err != nil || !admitted {
		t.Fatalf("submit Y@h2: admitted=%v err=%v", admitted, err)
	}

	// Execute offenderX at a DIFFERENT height h1=3 in a real committed block (height 5).
	evXh1 := v11PoolMakeEvidence(t, gen, offenderX, 3, 0, VoteTypeCommit, "xh1A", "xh1B")
	if err := ch.SubmitEvidence(evXh1); err != nil {
		t.Fatalf("v10 SubmitEvidence X@h1 for block execution: %v", err)
	}
	ts += 10
	blk5 := v11ProduceBFTBlock(t, ch, keyMap, ts)
	if len(blk5.Evidence) != 1 || blk5.Evidence[0].VoteA.ValidatorAddr != offenderX.Address || blk5.Evidence[0].Height != 3 {
		t.Fatalf("expected block 5 to execute X@3, got %d evidence entries", len(blk5.Evidence))
	}

	// Prune v11 pool after block 5 commits: X@4 MUST be cleared, Y@4 MUST stay.
	rep := pool.PruneAfterBlock(ch)
	if rep.RemovedExecuted != 1 || rep.RemovedExpired != 0 {
		t.Fatalf("PruneAfterBlock report = %+v, want RemovedExecuted=1 RemovedExpired=0", rep)
	}
	if _, ok := pool.Get(offenderX.Address); ok {
		t.Fatalf("offenderX pending evidence at h2=4 was NOT cleared after X@3 executed")
	}
	if _, ok := pool.Get(offenderY.Address); !ok {
		t.Fatalf("offenderY pending evidence was wrongly removed when X executed")
	}
	if pool.Len() != 1 {
		t.Fatalf("pool len = %d, want 1", pool.Len())
	}

	// Attempting to re-submit X@4 after X was already executed MUST be rejected.
	if admitted, err := pool.Submit(ch, evXh2, EvidenceSourceLocal); !errors.Is(err, ErrDuplicateEvidence) || admitted {
		t.Fatalf("submitting new evidence for already-executed offenderX: admitted=%v err=%v, want ErrDuplicateEvidence", admitted, err)
	}
}

// TestV11_05b_PoolFullEvictionRules covers all 6 cases of requirement (d)
// using a real 257-validator committee and genuine ML-DSA-65 signed proofs.
func TestV11_05b_PoolFullEvictionRules(t *testing.T) {
	const totalVals = DefaultMaxEvidencePoolSize + 1 // 257
	kps := make([]*ncrypto.KeyPair, totalVals)
	var keyWG sync.WaitGroup
	for i := 0; i < totalVals; i++ {
		keyWG.Add(1)
		go func(idx int) {
			defer keyWG.Done()
			kps[idx] = v11PoolKey(t, fmt.Sprintf("d-val-%03d", idx))
		}(i)
	}
	keyWG.Wait()
	vals := make([]Validator, totalVals)
	alloc := make(map[ncrypto.Address]uint64, totalVals)
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, totalVals)
	for i, kp := range kps {
		power := MinValidatorStakeNoets
		if i == 0 {
			// Single supermajority validator keeps 5-block setup to 1 QC vote/block
			// while all 257 validators remain genuine active committee members.
			power = 1_000_000 * protocol.NoetsPerNOE
		}
		vals[i] = Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: power,
		}
		alloc[kp.Address] = 200 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	// Sort kps strictly by ascending 32-byte Address so indices correspond to
	// lexicographical address order (making tie-break assertions explicit).
	sort.Slice(kps, func(i, j int) bool {
		return bytes.Compare(kps[i].Address[:], kps[j].Address[:]) < 0
	})

	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	// Produce 5 blocks so heights 1..5 are all valid and unexpired (nextH=6, max age=5 < 10).
	v11PoolAdvanceBlocks(t, ch, keyMap, 5, ch.Tip().Header.TimestampUnix)
	gen := ch.GenesisHash()

	// Pre-sign height-3 evidence for all 257 validators in parallel, and lazily
	// sign any other specific (i, h) on demand.
	evCache := make([][6]*EquivocationEvidence, totalVals)
	var signWG sync.WaitGroup
	for i := 0; i < totalVals; i++ {
		signWG.Add(1)
		go func(idx int) {
			defer signWG.Done()
			evCache[idx][3] = v11PoolMakeEvidence(t, gen, kps[idx], 3, 0, VoteTypeCommit, "dA", "dB")
		}(i)
	}
	signWG.Wait()
	evAt := func(i int, h uint64) *EquivocationEvidence {
		if evCache[i][h] == nil {
			evCache[i][h] = v11PoolMakeEvidence(t, gen, kps[i], h, 0, VoteTypeCommit, "dA", "dB")
		}
		return evCache[i][h]
	}

	// Subcase 1: 256 remote + 1 newer remote -> evicts strictly smallest Height.
	t.Run("256RemotePlusNewerRemote_EvictsMinHeight", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		minIdx := 137 // arbitrary non-boundary index to prove height dominates address
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			h := uint64(3)
			if i == minIdx {
				h = 2 // unique smallest height
			} else if i == 10 {
				h = 4 // higher height (catches max-height eviction bug)
			}
			if admitted, err := pool.Submit(ch, evAt(i, h), EvidenceSourceRemote); err != nil || !admitted {
				t.Fatalf("seed remote[%d]: admitted=%v err=%v", i, admitted, err)
			}
		}
		incoming := evAt(DefaultMaxEvidencePoolSize, 5) // newer height 5
		if admitted, err := pool.Submit(ch, incoming, EvidenceSourceRemote); err != nil || !admitted {
			t.Fatalf("submit newer remote failed: admitted=%v err=%v", admitted, err)
		}
		if pool.Len() != DefaultMaxEvidencePoolSize {
			t.Fatalf("pool len = %d, want %d", pool.Len(), DefaultMaxEvidencePoolSize)
		}
		if _, ok := pool.Get(kps[minIdx].Address); ok {
			t.Fatalf("expected min-height remote entry (idx=%d, h=2) to be evicted", minIdx)
		}
		if _, ok := pool.Get(kps[10].Address); !ok {
			t.Fatalf("max-height remote entry (idx=10, h=4) must NOT be evicted")
		}
		if _, ok := pool.Get(kps[DefaultMaxEvidencePoolSize].Address); !ok {
			t.Fatalf("incoming newer remote entry must be present")
		}
	})

	// Subcase 2: Tied minimum Height -> evicts lexicographically smallest Offender address.
	t.Run("TiedMinHeight_EvictsSmallestOffenderAddr", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		// Two entries tied at min height 2: kps[50] < kps[120]; all others at height 3.
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			h := uint64(3)
			if i == 50 || i == 120 {
				h = 2
			}
			if admitted, err := pool.Submit(ch, evAt(i, h), EvidenceSourceRemote); err != nil || !admitted {
				t.Fatalf("seed remote[%d]: admitted=%v err=%v", i, admitted, err)
			}
		}
		incoming := evAt(DefaultMaxEvidencePoolSize, 4)
		if admitted, err := pool.Submit(ch, incoming, EvidenceSourceRemote); err != nil || !admitted {
			t.Fatalf("submit newer remote failed: admitted=%v err=%v", admitted, err)
		}
		if _, ok := pool.Get(kps[50].Address); ok {
			t.Fatalf("expected smaller-address tied min-height entry kps[50] to be evicted")
		}
		if _, ok := pool.Get(kps[120].Address); !ok {
			t.Fatalf("larger-address tied min-height entry kps[120] must remain")
		}
		if _, ok := pool.Get(kps[DefaultMaxEvidencePoolSize].Address); !ok {
			t.Fatalf("incoming remote must be admitted")
		}
	})

	// Subcase 3: Incoming remote is itself the oldest -> rejected with ErrMempoolFull.
	t.Run("IncomingRemoteIsOldest_Rejected", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			if admitted, err := pool.Submit(ch, evAt(i, 3), EvidenceSourceRemote); err != nil || !admitted {
				t.Fatalf("seed remote[%d]: admitted=%v err=%v", i, admitted, err)
			}
		}
		// Strictly older (h=2 < 3) rejected.
		if admitted, err := pool.Submit(ch, evAt(DefaultMaxEvidencePoolSize, 2), EvidenceSourceRemote); !errors.Is(err, ErrMempoolFull) || admitted {
			t.Fatalf("older remote (h=2 vs min h=3): admitted=%v err=%v, want ErrMempoolFull", admitted, err)
		}
		// Tied minimum height (h=3 == 3) also rejected.
		if admitted, err := pool.Submit(ch, evAt(DefaultMaxEvidencePoolSize, 3), EvidenceSourceRemote); !errors.Is(err, ErrMempoolFull) || admitted {
			t.Fatalf("equal-min-height remote (h=3 vs min h=3): admitted=%v err=%v, want ErrMempoolFull", admitted, err)
		}
		if pool.Len() != DefaultMaxEvidencePoolSize {
			t.Fatalf("pool len = %d, want %d", pool.Len(), DefaultMaxEvidencePoolSize)
		}
		if _, ok := pool.Get(kps[DefaultMaxEvidencePoolSize].Address); ok {
			t.Fatalf("rejected remote must not be in pool")
		}
	})

	// Subcase 4: 256 remote + 1 local (even older than all remotes!) -> evicts 1 oldest remote, admits local.
	t.Run("256RemotePlus1Local_EvictsOneOldestRemote", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		oldestRemoteIdx := 77
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			h := uint64(3)
			if i == oldestRemoteIdx {
				h = 2
			}
			if admitted, err := pool.Submit(ch, evAt(i, h), EvidenceSourceRemote); err != nil || !admitted {
				t.Fatalf("seed remote[%d]: admitted=%v err=%v", i, admitted, err)
			}
		}
		// Local evidence at height 1 (older than every remote) still evicts oldest remote.
		incomingLocal := evAt(DefaultMaxEvidencePoolSize, 1)
		if admitted, err := pool.Submit(ch, incomingLocal, EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("local evidence must evict remote when full: admitted=%v err=%v", admitted, err)
		}
		if pool.Len() != DefaultMaxEvidencePoolSize {
			t.Fatalf("pool len = %d, want %d", pool.Len(), DefaultMaxEvidencePoolSize)
		}
		if _, ok := pool.Get(kps[oldestRemoteIdx].Address); ok {
			t.Fatalf("oldest remote entry idx=%d should have been evicted for local entry", oldestRemoteIdx)
		}
		got, ok := pool.Get(kps[DefaultMaxEvidencePoolSize].Address)
		if !ok || got.Source != EvidenceSourceLocal {
			t.Fatalf("local entry missing or wrong source: ok=%v src=%s", ok, got.Source)
		}
	})

	// Subcase 5: 256 local + 1 local -> grows to 257, zero entries dropped.
	t.Run("256LocalPlus1Local_GrowsTo257", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			h := uint64(3)
			if i == 0 {
				h = 2
			}
			if admitted, err := pool.Submit(ch, evAt(i, h), EvidenceSourceLocal); err != nil || !admitted {
				t.Fatalf("seed local[%d]: admitted=%v err=%v", i, admitted, err)
			}
		}
		if admitted, err := pool.Submit(ch, evAt(DefaultMaxEvidencePoolSize, 5), EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("257th local evidence must be accepted: admitted=%v err=%v", admitted, err)
		}
		if pool.Len() != totalVals {
			t.Fatalf("pool len = %d, want %d (no local entry may be dropped)", pool.Len(), totalVals)
		}
		for i := 0; i < totalVals; i++ {
			if _, ok := pool.Get(kps[i].Address); !ok {
				t.Fatalf("local entry %d was dropped!", i)
			}
		}
	})

	// Subcase 6: 256 local + 1 remote (even newer than all locals) -> remote rejected, locals untouched.
	t.Run("256LocalPlus1Remote_RejectsRemote", func(t *testing.T) {
		pool := NewEvidencePoolV11()
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			if admitted, err := pool.Submit(ch, evAt(i, 3), EvidenceSourceLocal); err != nil || !admitted {
				t.Fatalf("seed local[%d]: admitted=%v err=%v", i, admitted, err)
			}
		}
		// Even with height 5 > all local height 3, remote must be rejected.
		if admitted, err := pool.Submit(ch, evAt(DefaultMaxEvidencePoolSize, 5), EvidenceSourceRemote); !errors.Is(err, ErrMempoolFull) || admitted {
			t.Fatalf("remote against 256 locals: admitted=%v err=%v, want ErrMempoolFull", admitted, err)
		}
		if pool.Len() != DefaultMaxEvidencePoolSize {
			t.Fatalf("pool len = %d, want %d", pool.Len(), DefaultMaxEvidencePoolSize)
		}
		for i := 0; i < DefaultMaxEvidencePoolSize; i++ {
			if _, ok := pool.Get(kps[i].Address); !ok {
				t.Fatalf("local entry %d was wrongly evicted by remote!", i)
			}
		}
	})
}

// TestV11_05b_PruneBoundaryAndEmptyCommitteeRetention covers requirement (e):
//   - age = EpochDuration-1 kept; age = EpochDuration pruned;
//   - evidence omitted from blocks because executing it would empty the active
//     committee (SPEC-003 §3.8.2 item 4) stays valid and remains in the pool
//     across blocks until age reaches EpochDuration.
func TestV11_05b_PruneBoundaryAndEmptyCommitteeRetention(t *testing.T) {
	sole := v11PoolKey(t, "e-sole-val")
	sched := DefaultTestnetSchedule() // EpochDuration = 10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	alloc := map[ncrypto.Address]uint64{
		sole.Address: 500 * protocol.NoetsPerNOE,
	}
	bootVS, err := NewValidatorSet([]Validator{
		{Address: sole.Address, PubKey: sole.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewChainWithCommittee(sched, policy, sole, alloc, testfixtures.NewBigramBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	keyMap := map[ncrypto.Address]*ncrypto.KeyPair{sole.Address: sole}

	// Block 1: sole stakes 100 NOE; sole is the only validator in the committee.
	stakeTx, err := NewValidatorStakeTx(sole, 100*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(stakeTx); err != nil {
		t.Fatal(err)
	}
	ts := v11PoolAdvanceBlocks(t, ch, keyMap, 3, ch.Tip().Header.TimestampUnix) // tip = 3

	gen := ch.GenesisHash()
	evSoleH3 := v11PoolMakeEvidence(t, gen, sole, 3, 0, VoteTypeCommit, "soleA", "soleB")

	// Under SPEC-003 §3.8.2 item 4, slashing the sole validator would empty the
	// committee at block execution (so v10 SubmitEvidence rejects it with
	// ErrEmptyValidatorSet), but v11 evidence validity and pool admission NEVER
	// reject it — it enters the pool and stays there while omitted from blocks.
	if err := ch.SubmitEvidence(evSoleH3); !errors.Is(err, ErrEmptyValidatorSet) {
		t.Fatalf("expected v10 SubmitEvidence to reject sole-validator evidence with ErrEmptyValidatorSet, got %v", err)
	}
	pool := NewEvidencePoolV11()
	if admitted, err := pool.Submit(ch, evSoleH3, EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("v11 pool must admit sole-validator evidence (SPEC-003 §3.8.2 #4): admitted=%v err=%v", admitted, err)
	}

	// Advance blocks up to tip = 11: nextHeight = 12, age = 12 - 3 = 9 == EpochDuration - 1.
	// Because each block omits evSoleH3 (empty-committee block rule), evSoleH3
	// MUST stay in the pool through tip = 11.
	for ch.Height() < 11 {
		ts += 10
		v11ProduceBFTBlock(t, ch, keyMap, ts)
		rep := pool.PruneAfterBlock(ch)
		if rep.RemovedExpired != 0 || rep.RemovedExecuted != 0 {
			t.Fatalf("tip=%d (age=%d < %d): unexpected prune %+v", ch.Height(), (ch.Height()+1)-3, sched.EpochDuration(), rep)
		}
		if _, ok := pool.Get(sole.Address); !ok {
			t.Fatalf("tip=%d (age=%d == EpochDuration-1 boundary): evidence was prematurely pruned", ch.Height(), (ch.Height()+1)-3)
		}
	}

	// Verify exact age = EpochDuration - 1 boundary.
	if age := (ch.Height() + 1) - evSoleH3.Height; age != sched.EpochDuration()-1 {
		t.Fatalf("expected age=%d, got %d", sched.EpochDuration()-1, age)
	}
	if _, ok := pool.Get(sole.Address); !ok {
		t.Fatalf("evidence must remain at age = EpochDuration-1")
	}

	// Commit block 12: nextHeight = 13, age = 13 - 3 = 10 == EpochDuration -> MUST be pruned.
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts)
	rep := pool.PruneAfterBlock(ch)
	if rep.RemovedExpired != 1 || rep.RemovedExecuted != 0 {
		t.Fatalf("tip=12 (age=EpochDuration): prune report = %+v, want RemovedExpired=1 RemovedExecuted=0", rep)
	}
	if pool.Len() != 0 {
		t.Fatalf("pool len after expiry = %d, want 0", pool.Len())
	}
}

// TestV11_05b_DryRunPoolCloneIsolation verifies that EvidencePoolV11.CloneForDryRun
// produces an isolated deep copy (no shared map or byte slices).
func TestV11_05b_DryRunPoolCloneIsolation(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11PoolKey(t, "h-v0"),
		v11PoolKey(t, "h-v1"),
		v11PoolKey(t, "h-v2"),
		v11PoolKey(t, "h-v3"),
	}
	vals := make([]Validator, len(kps))
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for i, kp := range kps {
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11PoolAdvanceBlocks(t, ch, keyMap, 4, ch.Tip().Header.TimestampUnix)
	gen := ch.GenesisHash()

	realPool := NewEvidencePoolV11()
	ev1 := v11PoolMakeEvidence(t, gen, kps[1], 2, 0, VoteTypeCommit, "r1a", "r1b")
	if admitted, err := realPool.Submit(ch, ev1, EvidenceSourceRemote); err != nil || !admitted {
		t.Fatalf("seed realPool: admitted=%v err=%v", admitted, err)
	}
	beforeJSON, err := realPool.EncodeJSON()
	if err != nil {
		t.Fatal(err)
	}

	dryPool := realPool.CloneForDryRun()
	// Add new entry, replace existing entry, remove entry, and prune in dryPool.
	ev2 := v11PoolMakeEvidence(t, gen, kps[2], 3, 0, VoteTypeCommit, "d2a", "d2b")
	if admitted, err := dryPool.Submit(ch, ev2, EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("dryPool submit: admitted=%v err=%v", admitted, err)
	}
	dryPool.Remove(kps[1].Address)
	dryPool.PruneAfterBlock(ch)

	afterJSON, err := realPool.EncodeJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeJSON, afterJSON) {
		t.Fatalf("realPool was mutated by dry-run clone operations!\nbefore:\n%s\nafter:\n%s", beforeJSON, afterJSON)
	}
	if realPool.Len() != 1 {
		t.Fatalf("realPool len = %d, want 1", realPool.Len())
	}
}

// TestV11_05b_HandoverTipPlusOneUsesCurrentNotNextValidators covers requirement (j):
// creates a live dynamic-staked state where Validators (V_{tip+1}) != NextValidators
// (V_{tip+2}) via simultaneous unstake (departing) and stake (joining) in the
// latest block, then submits Height = tip+1 evidence through EvidencePoolV11.Submit:
//   - validator in V_{tip+1} \ V_{tip+2} (departing): ACCEPTED;
//   - validator in V_{tip+2} \ V_{tip+1} (joining):   REJECTED with ErrUnknownValidator.
func TestV11_05b_HandoverTipPlusOneUsesCurrentNotNextValidators(t *testing.T) {
	v0 := v11PoolKey(t, "j-v0")
	v1 := v11PoolKey(t, "j-v1")
	v2 := v11PoolKey(t, "j-v2")
	vDeparting := v11PoolKey(t, "j-departing")
	vJoining := v11PoolKey(t, "j-joining")

	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	alloc := map[ncrypto.Address]uint64{
		v0.Address:         500 * protocol.NoetsPerNOE,
		v1.Address:         500 * protocol.NoetsPerNOE,
		v2.Address:         500 * protocol.NoetsPerNOE,
		vDeparting.Address: 500 * protocol.NoetsPerNOE,
		vJoining.Address:   500 * protocol.NoetsPerNOE,
	}
	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := NewChainWithCommittee(sched, policy, v0, alloc, testfixtures.NewBigramBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	keyMap := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address:         v0,
		v1.Address:         v1,
		v2.Address:         v2,
		vDeparting.Address: vDeparting,
		vJoining.Address:   vJoining,
	}

	// Block 1: vDeparting stakes (enters NextValidators = V_3 at end of Block 1).
	txStakeDep, err := NewValidatorStakeTx(vDeparting, 100*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(txStakeDep); err != nil {
		t.Fatal(err)
	}
	ts := ch.Tip().Header.TimestampUnix
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // Block 1: V_2=boot, V_3=boot+vDeparting
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // Block 2: V_3=boot+vDeparting (now active in Validators), V_4=boot+vDeparting

	// Block 3: vDeparting unstakes completely AND vJoining stakes simultaneously.
	// Under CometBFT H+2 pipeline delay, at tip=3:
	//   Validators     (V_4 = V_{tip+1}) has vDeparting, does NOT have vJoining.
	//   NextValidators (V_5 = V_{tip+2}) does NOT have vDeparting, HAS vJoining.
	txUnstakeDep, err := NewValidatorUnstakeTx(vDeparting, 100*protocol.NoetsPerNOE, 1_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	txStakeJoin, err := NewValidatorStakeTx(vJoining, 100*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(txUnstakeDep); err != nil {
		t.Fatal(err)
	}
	if err := ch.SubmitTx(txStakeJoin); err != nil {
		t.Fatal(err)
	}
	ts += 10
	v11ProduceBFTBlock(t, ch, keyMap, ts) // Block 3 (tip = 3)

	// Explicitly assert V_{tip+1} != V_{tip+2} before submitting evidence.
	curVS := ch.Validators()
	nextVS := ch.NextValidators()
	if curVS == nil || nextVS == nil {
		t.Fatalf("expected non-nil Validators and NextValidators at tip=%d", ch.Height())
	}
	if curVS.Hash() == nextVS.Hash() {
		t.Fatalf("test setup degenerated: Validators (%s) == NextValidators (%s)", curVS.Hash().Short(), nextVS.Hash().Short())
	}
	if !curVS.HasValidator(vDeparting.Address) || nextVS.HasValidator(vDeparting.Address) {
		t.Fatalf("expected vDeparting in V_{tip+1} and NOT in V_{tip+2}; cur=%v next=%v",
			curVS.HasValidator(vDeparting.Address), nextVS.HasValidator(vDeparting.Address))
	}
	if curVS.HasValidator(vJoining.Address) || !nextVS.HasValidator(vJoining.Address) {
		t.Fatalf("expected vJoining NOT in V_{tip+1} and in V_{tip+2}; cur=%v next=%v",
			curVS.HasValidator(vJoining.Address), nextVS.HasValidator(vJoining.Address))
	}

	tipPlus1 := ch.Height() + 1 // 4
	gen := ch.GenesisHash()
	pool := NewEvidencePoolV11()

	// Departing validator (in V_{tip+1}, not in V_{tip+2}) at Height = tip+1: MUST BE ACCEPTED.
	evDep := v11PoolMakeEvidence(t, gen, vDeparting, tipPlus1, 0, VoteTypeCommit, "depA", "depB")
	if admitted, err := pool.Submit(ch, evDep, EvidenceSourceRemote); err != nil || !admitted {
		t.Fatalf("departing validator in V_{tip+1} at Height=%d must be accepted: admitted=%v err=%v", tipPlus1, admitted, err)
	}

	// Joining validator (in V_{tip+2}, not in V_{tip+1}) at Height = tip+1: MUST BE REJECTED with ErrUnknownValidator.
	evJoin := v11PoolMakeEvidence(t, gen, vJoining, tipPlus1, 0, VoteTypeCommit, "joinA", "joinB")
	admitted, err := pool.Submit(ch, evJoin, EvidenceSourceRemote)
	if !errors.Is(err, ErrUnknownValidator) || admitted {
		t.Fatalf("joining validator only in V_{tip+2} at Height=%d: admitted=%v err=%v, want ErrUnknownValidator", tipPlus1, admitted, err)
	}
}

// TestV11_05b_EncodeJSONSortsByHeightThenOffender verifies that EncodeJSON
// outputs entries strictly ordered by (Height asc, Offender byte order asc),
// including both distinct heights and equal-height tie-breaking by Offender.
func TestV11_05b_EncodeJSONSortsByHeightThenOffender(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]Validator, 4)
	alloc := make(map[ncrypto.Address]uint64, 4)
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, 4)
	for i := 0; i < 4; i++ {
		kp := v11PoolKey(t, fmt.Sprintf("sort-v%d", i))
		kps[i] = kp
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11PoolAdvanceBlocks(t, ch, keyMap, 4, ch.Tip().Header.TimestampUnix)
	gen := ch.GenesisHash()

	// Order kps[2] and kps[3] by address bytes so we explicitly insert the larger
	// address first at the shared height 3.
	tieSmall, tieLarge := kps[2], kps[3]
	if bytes.Compare(tieSmall.Address[:], tieLarge.Address[:]) > 0 {
		tieSmall, tieLarge = tieLarge, tieSmall
	}

	pool := NewEvidencePoolV11()
	// Insert out of order: h=4, h=3 (larger addr), h=2, h=3 (smaller addr).
	evH4 := v11PoolMakeEvidence(t, gen, kps[0], 4, 0, VoteTypeCommit, "s4a", "s4b")
	evH3Large := v11PoolMakeEvidence(t, gen, tieLarge, 3, 0, VoteTypeCommit, "s3la", "s3lb")
	evH2 := v11PoolMakeEvidence(t, gen, kps[1], 2, 0, VoteTypeCommit, "s2a", "s2b")
	evH3Small := v11PoolMakeEvidence(t, gen, tieSmall, 3, 0, VoteTypeCommit, "s3sa", "s3sb")

	for _, item := range []struct {
		ev  *EquivocationEvidence
		src EvidenceSourceV11
	}{
		{evH4, EvidenceSourceRemote},
		{evH3Large, EvidenceSourceLocal},
		{evH2, EvidenceSourceRemote},
		{evH3Small, EvidenceSourceLocal},
	} {
		if admitted, err := pool.Submit(ch, item.ev, item.src); err != nil || !admitted {
			t.Fatalf("Submit h=%d: admitted=%v err=%v", item.ev.Height, admitted, err)
		}
	}

	raw, err := pool.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	var doc PersistedEvidencePoolV11
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(doc.Entries) != 4 {
		t.Fatalf("got %d entries, want 4", len(doc.Entries))
	}

	wantOrder := []struct {
		height uint64
		addr   string
	}{
		{2, hex.EncodeToString(kps[1].Address[:])},
		{3, hex.EncodeToString(tieSmall.Address[:])},
		{3, hex.EncodeToString(tieLarge.Address[:])},
		{4, hex.EncodeToString(kps[0].Address[:])},
	}
	for i, want := range wantOrder {
		got := doc.Entries[i]
		if got.Height != want.height || got.VoteAValidator != want.addr {
			t.Fatalf("entries[%d] = (h=%d, addr=%s), want (h=%d, addr=%s)",
				i, got.Height, got.VoteAValidator, want.height, want.addr)
		}
	}
}

// TestV11_05b_SubmitRejectsUnknownSource verifies that EvidenceSourceUnknown (0)
// and out-of-range EvidenceSourceV11(3) are rejected with ErrInvalidEvidence
// without mutating the pool.
func TestV11_05b_SubmitRejectsUnknownSource(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]Validator, 4)
	alloc := make(map[ncrypto.Address]uint64, 4)
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, 4)
	for i := 0; i < 4; i++ {
		kp := v11PoolKey(t, fmt.Sprintf("src-v%d", i))
		kps[i] = kp
		vals[i] = Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	v11PoolAdvanceBlocks(t, ch, keyMap, 4, ch.Tip().Header.TimestampUnix)
	gen := ch.GenesisHash()

	pool := NewEvidencePoolV11()
	evSeed := v11PoolMakeEvidence(t, gen, kps[1], 3, 0, VoteTypeCommit, "seedA", "seedB")
	if admitted, err := pool.Submit(ch, evSeed, EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("seed Submit: admitted=%v err=%v", admitted, err)
	}
	beforeJSON, err := pool.EncodeJSON()
	if err != nil {
		t.Fatal(err)
	}

	evCand := v11PoolMakeEvidence(t, gen, kps[2], 4, 0, VoteTypeCommit, "candA", "candB")
	for _, badSrc := range []EvidenceSourceV11{EvidenceSourceUnknown, EvidenceSourceV11(3)} {
		admitted, err := pool.Submit(ch, evCand, badSrc)
		if !errors.Is(err, ErrInvalidEvidence) || admitted {
			t.Fatalf("Submit(source=%d): admitted=%v err=%v, want (false, ErrInvalidEvidence)", uint8(badSrc), admitted, err)
		}
		if pool.Len() != 1 {
			t.Fatalf("pool len mutated after rejected source=%d: got %d, want 1", uint8(badSrc), pool.Len())
		}
		afterJSON, err := pool.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeJSON, afterJSON) {
			t.Fatalf("pool JSON mutated after rejected source=%d", uint8(badSrc))
		}
	}
}

// TestV11_05b_ProductionCodeDoesNotReferenceV11EvidencePoolSymbols covers
// requirement (i): parses EVERY non-test Go file in the repository with go/ast
// and verifies zero references to any new Wire v11 item 05b symbol outside the
// dedicated item 05b implementation files themselves.
func TestV11_05b_ProductionCodeDoesNotReferenceV11EvidencePoolSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	v11Files := map[string]bool{
		filepath.Join("ledger", "evidence_pool_v11.go"):       true,
		filepath.Join("node", "evidence_pool_persist_v11.go"): true,
		filepath.Join("p2p", "evidence_regossip_v11.go"):      true,
	}

	// Collect every top-level exported identifier declared in the three v11 item 05b files.
	fset := token.NewFileSet()
	declaredSymbols := make(map[string]string) // symbol -> declaring file
	for rel := range v11Files {
		abs := filepath.Join(repoRoot, rel)
		f, perr := parser.ParseFile(fset, abs, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", rel, perr)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name != nil && d.Name.IsExported() {
					declaredSymbols[d.Name.Name] = rel
				} else if d.Recv != nil && d.Name != nil && d.Name.IsExported() {
					// Include V11-suffixed methods declared on shared types (*Chain, *PeerNode).
					if strings.Contains(d.Name.Name, "V11") {
						declaredSymbols[d.Name.Name] = rel
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name != nil && s.Name.IsExported() {
							declaredSymbols[s.Name.Name] = rel
						}
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if name != nil && name.IsExported() {
								declaredSymbols[name.Name] = rel
							}
						}
					}
				}
			}
		}
	}
	if len(declaredSymbols) < 10 {
		t.Fatalf("expected >= 10 exported Wire v11 05b symbols, found only %d: %v", len(declaredSymbols), declaredSymbols)
	}

	// Walk every non-test Go file in the repo; none outside v11Files may reference any declared symbol.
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
		if v11Files[rel] || rel == filepath.Join("ledger", "execution_v11.go") ||
			rel == filepath.Join("node", "sync_v11.go") || rel == filepath.Join("p2p", "sync_runtime_v11.go") {
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		f, perr := parser.ParseFile(fset, path, src, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", rel, perr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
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
		t.Fatalf("production code references Wire v11 item 05b symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}

// Use short, distinct hex fields to test the persisted encoding independently
// of signature validation and the loader's canonical re-encoding.
func TestV11_05b_PersistedEvidencePoolGolden(t *testing.T) {
	doc := PersistedEvidencePoolV11{
		SchemaVersion: EvidencePoolV11SchemaVersion,
		Entries: []PersistedEvidenceEntryV11{
			{
				Source: "local", GenesisHash: "ab", Height: 7, Round: 1, RoundB: 2, VoteType: 1,
				BlockHashA: "aa", BlockHashB: "bb", OffenderPubKeyHex: "10",
				VoteAValidator: "01", VoteASigHex: "a1", VoteBValidator: "01", VoteBSigHex: "b1",
			},
			{
				Source: "remote", GenesisHash: "ab", Height: 7, Round: 3, RoundB: 4, VoteType: 2,
				BlockHashA: "cc", BlockHashB: "dd", OffenderPubKeyHex: "20",
				VoteAValidator: "02", VoteASigHex: "a2", VoteBValidator: "02", VoteBSigHex: "b2",
			},
		},
	}
	const want = `{
  "schema_version": 1,
  "entries": [
    {
      "source": "local",
      "genesis_hash": "ab",
      "height": 7,
      "round": 1,
      "round_b": 2,
      "vote_type": 1,
      "block_hash_a": "aa",
      "block_hash_b": "bb",
      "offender_pubkey_hex": "10",
      "vote_a_validator_addr": "01",
      "vote_a_signature_hex": "a1",
      "vote_b_validator_addr": "01",
      "vote_b_signature_hex": "b1"
    },
    {
      "source": "remote",
      "genesis_hash": "ab",
      "height": 7,
      "round": 3,
      "round_b": 4,
      "vote_type": 2,
      "block_hash_a": "cc",
      "block_hash_b": "dd",
      "offender_pubkey_hex": "20",
      "vote_a_validator_addr": "02",
      "vote_a_signature_hex": "a2",
      "vote_b_validator_addr": "02",
      "vote_b_signature_hex": "b2"
    }
  ]
}
`
	got, err := EncodePersistedEvidencePoolV11(doc)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("persisted bytes changed: got %q, want %q", got, want)
	}
}
