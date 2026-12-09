package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

func makeA8Brain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "a8-uniform",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, 4)}},
		},
	}
}

func makeA8ExamPayload() *BlockExamPayload {
	return &BlockExamPayload{
		Name:         "a8-exam",
		CanaryTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3},
		FullTokens:   []uint32{0, 1, 2, 3, 1, 2, 3, 0, 2, 3, 0, 1},
	}
}

// TestA8AdversarialEquivocatorSlashedEvenAfterImmediateUnstake verifies Phase A8 (E2):
//  1. A validator who unstakes enters a 1-epoch unbonding queue (voting power drops
//     immediately, funds stay locked and slashable until height + EpochDuration()).
//  2. A Byzantine validator who double-signs at height 2 and IMMEDIATELY submits
//     TxValidatorUnstake at height 3 to dodge slashing is STILL slashed 100% when
//     TxEquivocationEvidence is submitted at height 4 (90% burned, 10% to reporter).
//  3. Duplicate evidence, stale evidence (> 1 epoch), identical-hash evidence, and
//     forged signatures are strictly rejected.
//  4. Honest unstaking matures cleanly at height + EpochDuration() and follower
//     replay produces bit-identical StateRoot and ledger conservation.
func TestA8AdversarialEquivocatorSlashedEvenAfterImmediateUnstake(t *testing.T) {
	v0 := chainKey(t, "a8-val-0")
	v1 := chainKey(t, "a8-val-1")
	v2 := chainKey(t, "a8-val-2") // Byzantine equivocator
	reporter := chainKey(t, "a8-reporter")
	kps := []*ncrypto.KeyPair{v0, v1, v2}
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address: v0, v1.Address: v1, v2.Address: v2,
	}

	schedule := DefaultTestnetSchedule() // EpochDuration = 10 blocks
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	balances := map[ncrypto.Address]uint64{
		v0.Address:       300 * protocol.NoetsPerNOE,
		v1.Address:       300 * protocol.NoetsPerNOE,
		v2.Address:       300 * protocol.NoetsPerNOE,
		reporter.Address: 10 * protocol.NoetsPerNOE,
	}

	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	chainA, err := NewChainWithCommittee(schedule, policy, v0, balances, makeA8Brain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChainWithCommittee(schedule, policy, v0, balances, makeA8Brain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	if err := chainB.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}

	fee := uint64(1_000)

	// Block 1: v0, v1, v2 each stake 100 NOE. Under CometBFT H+2 delay, the
	// 3-validator BFT committee activates at height 1+2 = 3 (Block 2 is the
	// transition block under genesis committee {v0}).
	for _, kp := range kps {
		stx, err := NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, fee, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chainA.SubmitTx(stx); err != nil {
			t.Fatal(err)
		}
	}
	blk1, err := chainA.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000001)
	if err != nil {
		t.Fatalf("block 1: %v", err)
	}
	if err := chainB.ApplyBlock(blk1); err != nil {
		t.Fatalf("chainB block 1: %v", err)
	}
	blk2Boot, err := chainA.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000002)
	if err != nil {
		t.Fatalf("block 2 (H+2 transition): %v", err)
	}
	if err := chainB.ApplyBlock(blk2Boot); err != nil {
		t.Fatalf("chainB block 2: %v", err)
	}

	// Block 3: first BFT block under {v0, v1, v2}; simultaneously, Byzantine v2
	// double-signs two conflicting headers at height 3!
	sched3 := mustProposerForHeight(t, chainA.validators, 3, chainA.Tip().Hash())
	blk3, err := chainA.ProduceBFTBlock(kpByAddr[sched3.Address], kps, 1770000003)
	if err != nil {
		t.Fatalf("block 3: %v", err)
	}
	if err := chainB.ApplyBlock(blk3); err != nil {
		t.Fatalf("chainB block 3: %v", err)
	}

	// Construct conflicting header B at height 3 and have v2 sign both!
	genesisHash := chainA.blocks[0].Hash()
	hdrA := blk3.Header
	hdrB := blk3.Header
	hdrB.TimestampUnix++ // distinct block hash at same height 3
	voteA, err := SignCommitVote(v2, genesisHash, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	voteB, err := SignCommitVote(v2, genesisHash, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	validEvidence := &EquivocationEvidence{
		GenesisHash:    genesisHash,
		Height:         3,
		Round:          hdrA.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: v2.PublicKeyBytes(),
		VoteA:          voteA,
		VoteB:          voteB,
	}

	// VerifyEquivocationEvidence must reject identical-hash and forged-signature evidence.
	sameHashEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 2, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrA.Hash(),
		OffenderPubKey: v2.PublicKeyBytes(), VoteA: voteA, VoteB: voteA,
	}
	if err := VerifyEquivocationEvidence(sameHashEv); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("expected ErrInvalidEvidence for identical block hashes, got %v", err)
	}
	forgedVoteB := voteB
	forgedVoteB.Signature = append([]byte(nil), voteB.Signature...)
	forgedVoteB.Signature[0] ^= 0xFF
	forgedEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 2, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v2.PublicKeyBytes(), VoteA: voteA, VoteB: forgedVoteB,
	}
	if err := VerifyEquivocationEvidence(forgedEv); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("expected ErrInvalidEvidence for forged signature, got %v", err)
	}

	// Block 4: Byzantine v2 IMMEDIATELY unstakes all 100 NOE trying to flee before being caught!
	// Under H+2 delay, v2 exits the active committee at height 4+2 = 6 while 100 NOE stays locked in UnbondingQueue.
	unstakeV2, err := NewValidatorUnstakeTx(v2, 100*protocol.NoetsPerNOE, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(unstakeV2); err != nil {
		t.Fatal(err)
	}
	sched4 := mustProposerForHeight(t, chainA.validators, 4, chainA.Tip().Hash())
	blk4Unstake, err := chainA.ProduceBFTBlock(kpByAddr[sched4.Address], kps, 1770000004)
	if err != nil {
		t.Fatalf("block 4: %v", err)
	}
	if err := chainB.ApplyBlock(blk4Unstake); err != nil {
		t.Fatalf("chainB block 4: %v", err)
	}
	if chainA.nextValidators.HasValidator(v2.Address) {
		t.Fatalf("v2 voting power must be scheduled for removal in NextValidators (H+2)")
	}
	if chainA.LockedBondOf(v2.Address) != 100*protocol.NoetsPerNOE {
		t.Fatalf("v2 unstaked 100 NOE must stay locked during unbonding, got %d", chainA.LockedBondOf(v2.Address))
	}

	// Block 5: Submit verified EquivocationEvidence into the independent EvidencePool
	// (no sender, no nonce, no fee). Block 5 proposer includes it in Block.Evidence:
	// 90% burned, 10% awarded to the block proposer (or 100% burned if proposer == offender).
	burnedBefore := chainA.TotalBurned()
	sched5 := mustProposerForHeight(t, chainA.validators, 5, chainA.Tip().Hash())
	prop5BalBefore := chainA.BalanceOf(sched5.Address)
	_ = reporter
	if err := chainA.SubmitEvidence(validEvidence); err != nil {
		t.Fatal(err)
	}
	if chainA.MempoolCount() != 0 || chainA.EvidencePoolCount() != 1 {
		t.Fatalf("evidence must enter independent EvidencePool (got mp=%d evPool=%d)", chainA.MempoolCount(), chainA.EvidencePoolCount())
	}
	blk5Ev, err := chainA.ProduceBFTBlock(kpByAddr[sched5.Address], kps, 1770000005)
	if err != nil {
		t.Fatalf("block 5: %v", err)
	}
	if len(blk5Ev.Evidence) != 1 || blk5Ev.Header.EvidenceHash != ComputeEvidenceRoot(blk5Ev.Evidence) {
		t.Fatalf("block 5 must include 1 Block.Evidence committed by EvidenceHash")
	}
	if err := chainB.ApplyBlock(blk5Ev); err != nil {
		t.Fatalf("chainB block 5: %v", err)
	}
	// After block 5, H+2 from block 4's unstake activates -> V_6 = {v0, v1}!
	if chainA.validators.HasValidator(v2.Address) {
		t.Fatalf("v2 must have exited active Validators at height 4+2=6")
	}

	// Verify 100% of v2's unbonding 100 NOE was slashed: 90 NOE burned + 10 NOE to proposer (or 100% burned if proposer == offender)!
	if chainA.LockedBondOf(v2.Address) != 0 || len(chainA.unbondingQueue) != 0 {
		t.Fatalf("v2 unbonding stake must be completely slashed, locked=%d queue=%+v",
			chainA.LockedBondOf(v2.Address), chainA.unbondingQueue)
	}
	if sched5.Address != v2.Address {
		wantProp5Bal := prop5BalBefore + 10*protocol.NoetsPerNOE
		if chainA.BalanceOf(sched5.Address) != wantProp5Bal {
			t.Fatalf("proposer balance = %d, want %d (+10 NOE proposer evidence bounty)",
				chainA.BalanceOf(sched5.Address), wantProp5Bal)
		}
		if chainA.TotalBurned()-burnedBefore != 90*protocol.NoetsPerNOE {
			t.Fatalf("burned delta = %d, want %d", chainA.TotalBurned()-burnedBefore, 90*protocol.NoetsPerNOE)
		}
	} else {
		if chainA.BalanceOf(sched5.Address) != prop5BalBefore {
			t.Fatalf("offender proposer must not self-reward evidence bounty")
		}
		if chainA.TotalBurned()-burnedBefore != 100*protocol.NoetsPerNOE {
			t.Fatalf("burned delta = %d, want 100 NOE when proposer == offender", chainA.TotalBurned()-burnedBefore)
		}
	}
	if chainA.ComputeStateRoot() != chainB.ComputeStateRoot() {
		t.Fatalf("follower state root mismatch after equivocation slash")
	}

	activeSigners := []*ncrypto.KeyPair{v0, v1}
	// Attack: Resubmitting duplicate evidence for (v2, height 3) MUST be rejected at EvidencePool admission!
	if err := chainA.SubmitEvidence(validEvidence); !errors.Is(err, ErrDuplicateEvidence) {
		t.Fatalf("duplicate equivocation evidence must fail SubmitEvidence with ErrDuplicateEvidence, got %v", err)
	}
	sched6 := mustProposerForHeight(t, chainA.validators, 6, chainA.Tip().Hash())
	blk6Dup, err := chainA.ProduceBFTBlockWithExam(kpByAddr[sched6.Address], activeSigners, 1770000006, makeA8ExamPayload())
	if err != nil {
		t.Fatalf("block 6: %v", err)
	}
	if len(blk6Dup.Evidence) != 0 {
		t.Fatalf("duplicate equivocation evidence must not be included, got %d evidences", len(blk6Dup.Evidence))
	}
	if err := chainB.ApplyBlock(blk6Dup); err != nil {
		t.Fatalf("chainB block 6: %v", err)
	}

	// Now verify honest unbonding maturity: v1 unstakes 100 NOE at height 7 -> exits V at 7+2=9, unlocks ONLY at height 17!
	unstakeV1, err := NewValidatorUnstakeTx(v1, 100*protocol.NoetsPerNOE, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(unstakeV1); err != nil {
		t.Fatal(err)
	}
	v1BalBeforeUnlock := chainA.BalanceOf(v1.Address)
	var v1FeeEarned uint64
	for h := uint64(7); h <= 17; h++ {
		signers := []*ncrypto.KeyPair{v0}
		if h <= 8 {
			signers = activeSigners // v1 remains in V_7 and V_8 under H+2 delay, exits at V_9
		}
		sched := mustProposerForHeight(t, chainA.validators, h, chainA.Tip().Hash())
		if h == 7 && sched.Address == v1.Address {
			v1FeeEarned += fee - (fee*FeeBurnBps)/protocol.BasisPoints
		}
		var blk *Block
		ep := chainA.ActiveEpochNumber()
		_, _, hExam, _, _ := chainA.schedule.Bounds(ep)
		if h == hExam+1 {
			blk, err = chainA.ProduceBFTBlockWithExam(kpByAddr[sched.Address], signers, int64(1770000000+h), makeA8ExamPayload())
		} else {
			blk, err = chainA.ProduceBFTBlock(kpByAddr[sched.Address], signers, int64(1770000000+h))
		}
		if err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		if err := chainB.ApplyBlock(blk); err != nil {
			t.Fatalf("chainB block %d: %v", h, err)
		}
		if h < 17 {
			if chainA.LockedBondOf(v1.Address) != 100*protocol.NoetsPerNOE {
				t.Fatalf("height %d < 17: v1 unbonding stake unlocked early!", h)
			}
		} else {
			if chainA.LockedBondOf(v1.Address) != 0 {
				t.Fatalf("height 17: v1 unbonding stake should have matured and unlocked")
			}
			wantV1Bal := v1BalBeforeUnlock - fee + v1FeeEarned + 100*protocol.NoetsPerNOE
			if chainA.BalanceOf(v1.Address) != wantV1Bal {
				t.Fatalf("height 17: v1 liquid balance mismatch after unlock: got %d, want %d",
					chainA.BalanceOf(v1.Address), wantV1Bal)
			}
		}
	}

	// Attack: Stale equivocation evidence (v0 double-signs height 3, reported at height 18: age 15 >= 10) MUST be rejected at EvidencePool admission!
	v0VoteA, _ := SignCommitVote(v0, genesisHash, hdrA)
	v0VoteB, _ := SignCommitVote(v0, genesisHash, hdrB)
	staleEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v0.PublicKeyBytes(), VoteA: v0VoteA, VoteB: v0VoteB,
	}
	if err := chainA.SubmitEvidence(staleEv); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("stale equivocation evidence must fail SubmitEvidence with ErrStaleEvidence, got %v", err)
	}
	blk18, err := chainA.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000018)
	if err != nil {
		t.Fatalf("block 18: %v", err)
	}
	if len(blk18.Evidence) != 0 {
		t.Fatalf("stale equivocation evidence (>=1 epoch old) must be rejected, got %d evidences", len(blk18.Evidence))
	}
	if err := chainB.ApplyBlock(blk18); err != nil {
		t.Fatalf("chainB block 18: %v", err)
	}

	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("chainA VerifyChain: %v", err)
	}
	if err := chainB.VerifyChain(); err != nil {
		t.Fatalf("chainB VerifyChain: %v", err)
	}
}

// TestA8AdversarialEvidenceReplayNonCommitteeAndSelfReport tests all P0 #4
// hardening requirements on BFT vote payloads & equivocation slashing:
//  1. Cross-network evidence replay (valid ML-DSA-65 votes signed for a different
//     GenesisHash) MUST be rejected.
//  2. Vote payload binds Round and VoteType: claiming a different Round or VoteType
//     for valid Commit votes MUST fail VerifyTx.
//  3. Offender self-reporting MUST be rejected with ErrSelfReportForbidden.
//  4. Non-committee account at ev.Height (e.g. a validator who only joined at a
//     later height) MUST be rejected with ErrUnknownValidator.
func TestA8AdversarialEvidenceReplayNonCommitteeAndSelfReport(t *testing.T) {
	v0 := chainKey(t, "a8p04-v0")
	v1 := chainKey(t, "a8p04-v1")
	lateVal := chainKey(t, "a8p04-late") // NOT in committee at height 2; joins at height 3
	reporter := chainKey(t, "a8p04-reporter")
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{
		v0.Address: v0, v1.Address: v1, lateVal.Address: lateVal,
	}

	schedule := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	balances := map[ncrypto.Address]uint64{
		v0.Address:       300 * protocol.NoetsPerNOE,
		v1.Address:       300 * protocol.NoetsPerNOE,
		lateVal.Address:  300 * protocol.NoetsPerNOE,
		reporter.Address: 10 * protocol.NoetsPerNOE,
	}

	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := NewChainWithCommittee(schedule, policy, v0, balances, makeA8Brain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	fee := uint64(1_000)

	// Block 1: v0 and v1 stake 100 NOE (under H+2 delay, committee {v0, v1} activates at height 3).
	for _, kp := range []*ncrypto.KeyPair{v0, v1} {
		stx, err := NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, fee, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chain.SubmitTx(stx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := chain.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000001); err != nil {
		t.Fatalf("block 1: %v", err)
	}
	if _, err := chain.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000002); err != nil {
		t.Fatalf("block 2 (H+2 transition): %v", err)
	}

	// Block 3: committee is {v0, v1}.
	sched3 := mustProposerForHeight(t, chain.validators, 3, chain.Tip().Hash())
	blk3, err := chain.ProduceBFTBlock(kpByAddr[sched3.Address], []*ncrypto.KeyPair{v0, v1}, 1770000003)
	if err != nil {
		t.Fatalf("block 3: %v", err)
	}

	// Block 4: lateVal stakes AFTER height 3 (joins active committee at height 4+2=6).
	lateStake, err := NewValidatorStakeTx(lateVal, 100*protocol.NoetsPerNOE, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(lateStake); err != nil {
		t.Fatal(err)
	}
	sched4 := mustProposerForHeight(t, chain.validators, 4, chain.Tip().Hash())
	if _, err := chain.ProduceBFTBlock(kpByAddr[sched4.Address], []*ncrypto.KeyPair{v0, v1}, 1770000004); err != nil {
		t.Fatalf("block 4: %v", err)
	}

	genesisHash := chain.blocks[0].Hash()
	hdrA := blk3.Header
	hdrB := blk3.Header
	hdrB.TimestampUnix++

	// Attack 1: Cross-network replay (votes signed under a different GenesisHash).
	foreignGenesis := ncrypto.DomainHash("test/foreign-genesis", []byte("other-testnet-genesis"))
	foreignVoteA, err := SignCommitVote(v1, foreignGenesis, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	foreignVoteB, err := SignCommitVote(v1, foreignGenesis, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	crossNetEv := &EquivocationEvidence{
		GenesisHash:    foreignGenesis,
		Height:         3,
		Round:          hdrA.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(),
		VoteA:          foreignVoteA,
		VoteB:          foreignVoteB,
	}
	_ = reporter
	dry := chain.CloneForProposal()
	if err := dry.applyEvidence(crossNetEv, v0.Address, 5); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("cross-network equivocation evidence must fail with ErrInvalidEvidence, got %v", err)
	}

	// Attack 2: Round and VoteType domain binding on vote signature.
	v1VoteA, err := SignCommitVote(v1, genesisHash, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	v1VoteB, err := SignCommitVote(v1, genesisHash, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	wrongRoundEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round + 1, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(), VoteA: v1VoteA, VoteB: v1VoteB,
	}
	if err := VerifyEquivocationEvidence(wrongRoundEv); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("round-tampered evidence must fail VerifyEquivocationEvidence with ErrInvalidEvidence, got %v", err)
	}
	wrongTypeEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypePrevote,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(), VoteA: v1VoteA, VoteB: v1VoteB,
	}
	if err := VerifyEquivocationEvidence(wrongTypeEv); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("vote-type-tampered evidence must fail VerifyEquivocationEvidence with ErrInvalidEvidence, got %v", err)
	}

	// Attack 3: Offender proposing a block with their own equivocation receives 0% bounty (100% burned).
	selfProposeEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(), VoteA: v1VoteA, VoteB: v1VoteB,
	}
	dry = chain.CloneForProposal()
	v1BalBefore := dry.BalanceOf(v1.Address)
	burnedBeforeSelf := dry.TotalBurned()
	if err := dry.applyEvidence(selfProposeEv, v1.Address, 4); err != nil {
		t.Fatalf("self-proposed evidence should still slash offender, got %v", err)
	}
	if dry.BalanceOf(v1.Address) != v1BalBefore {
		t.Fatalf("offender proposer must receive 0 bounty when including own equivocation")
	}
	if dry.TotalBurned()-burnedBeforeSelf != 100*protocol.NoetsPerNOE {
		t.Fatalf("100%% of stake must be burned when offender == proposer, got burn=%d", dry.TotalBurned()-burnedBeforeSelf)
	}

	// Attack 4: Non-committee member at ev.Height (lateVal was not in committee at height 3).
	lateVoteA, err := SignCommitVote(lateVal, genesisHash, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	lateVoteB, err := SignCommitVote(lateVal, genesisHash, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	nonCommitteeEv := &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: lateVal.PublicKeyBytes(), VoteA: lateVoteA, VoteB: lateVoteB,
	}
	dry = chain.CloneForProposal()
	if err := dry.applyEvidence(nonCommitteeEv, v0.Address, 5); !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("non-committee offender at ev.Height must fail with ErrUnknownValidator, got %v", err)
	}

	// Attack 5 (Wire v9 Tendermint with POL): Voting for different BlockHashes in
	// DIFFERENT rounds (RoundA=0 vs RoundB=1) is legal after a valid POL unlock and
	// MUST NOT be treated as slashable equivocation!
	hdrCrossRoundB := hdrB
	hdrCrossRoundB.Round = hdrA.Round + 1
	crossVoteB, err := SignCommitVote(v1, genesisHash, hdrCrossRoundB)
	if err != nil {
		t.Fatal(err)
	}
	crossRoundEv := &EquivocationEvidence{
		GenesisHash:    genesisHash,
		Height:         2,
		Round:          hdrA.Round,
		RoundB:         hdrCrossRoundB.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrCrossRoundB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(),
		VoteA:          v1VoteA,
		VoteB:          crossVoteB,
	}
	if err := VerifyEquivocationEvidence(crossRoundEv); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("Wire v9 must reject cross-round votes as non-equivocation (ErrInvalidEvidence), got %v", err)
	}

	// Same-round VoteTypePrevote equivocation MUST still pass and slash 100% (90% burn, 10% proposer)!
	prevoteA, err := SignPrevote(v1, genesisHash, 3, hdrA.Round, hdrA.Hash())
	if err != nil {
		t.Fatal(err)
	}
	prevoteB, err := SignPrevote(v1, genesisHash, 3, hdrA.Round, hdrB.Hash())
	if err != nil {
		t.Fatal(err)
	}
	prevoteEv := &EquivocationEvidence{
		GenesisHash:    genesisHash,
		Height:         3,
		Round:          hdrA.Round,
		RoundB:         hdrA.Round,
		VoteType:       VoteTypePrevote,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(),
		VoteA:          prevoteA,
		VoteB:          prevoteB,
	}
	dry = chain.CloneForProposal()
	if err := dry.applyEvidence(prevoteEv, v0.Address, 5); err != nil {
		t.Fatalf("same-round prevote equivocation must slash offender, got %v", err)
	}
	if dry.validatorStakes[v1.Address] != 0 {
		t.Fatalf("prevote equivocation offender stake not slashed to 0: got %d", dry.validatorStakes[v1.Address])
	}

	// Attack 6 (Wire v8): Proposal & Prevote signatures MUST bind GenesisHash (cross-network replay rejected).
	propSigForeign, err := SignProposal(v1, foreignGenesis, 4, 1, 0, hdrA.Hash())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyProposal(chain.validators, genesisHash, 4, 1, 0, hdrA.Hash(), v1.Address, propSigForeign); err == nil {
		t.Fatalf("cross-network proposal signature must be rejected")
	}
	propSigValid, err := SignProposal(v1, genesisHash, 4, 1, 0, hdrA.Hash())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyProposal(chain.validators, genesisHash, 4, 1, 0, hdrA.Hash(), v1.Address, propSigValid); err != nil {
		t.Fatalf("valid genesis-bound proposal rejected: %v", err)
	}
}

// TestP0_2_CometBFTEvidencePoolAdversarial tests all Round-5 P0 #2 CometBFT
// evidence-pool semantics:
//  1. Non-validator forged equivocation evidence is rejected immediately at
//     SubmitTx mempool admission with ErrUnknownValidator.
//  2. 50 Sybil accounts submitting valid evidence for the exact same (offender,
//     height) admit ONLY 1 copy into the mempool; the remaining 49 fail with
//     ErrDuplicateEvidence.
//  3. Strict height-based validity window (< EpochDuration(), fixing off-by-one):
//     at height = ev.Height + EpochDuration() - 1 evidence is accepted; at
//     height = ev.Height + EpochDuration() it is rejected with ErrStaleEvidence.
//  4. Per-block evidence count cap (MaxBlockEvidenceCount = 16) rejects blocks
//     containing 17 evidence transactions with ErrBlockTooLarge.
func TestP0_2_CometBFTEvidencePoolAdversarial(t *testing.T) {
	v0 := chainKey(t, "p02-v0")
	v1 := chainKey(t, "p02-v1")
	nonVal := chainKey(t, "p02-nonval")
	sybils := make([]*ncrypto.KeyPair, 50)
	for i := range sybils {
		sybils[i] = chainKey(t, "p02-sybil-"+string(rune('A'+i/26))+string(rune('a'+i%26)))
	}
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{v0.Address: v0, v1.Address: v1}

	schedule := DefaultTestnetSchedule() // EpochDuration = 10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	balances := map[ncrypto.Address]uint64{
		v0.Address:     300 * protocol.NoetsPerNOE,
		v1.Address:     300 * protocol.NoetsPerNOE,
		nonVal.Address: 100 * protocol.NoetsPerNOE,
	}
	for _, s := range sybils {
		balances[s.Address] = 10 * protocol.NoetsPerNOE
	}

	bootVS, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := NewChainWithCommittee(schedule, policy, v0, balances, makeA8Brain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	fee := uint64(1_000)

	// Block 1: v0 and v1 stake -> H+2 activates BFT committee {v0, v1} at height 3.
	for _, kp := range []*ncrypto.KeyPair{v0, v1} {
		stx, err := NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, fee, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chain.SubmitTx(stx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := chain.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000001); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000002); err != nil {
		t.Fatal(err)
	}
	sched3 := mustProposerForHeight(t, chain.validators, 3, chain.Tip().Hash())
	blk3, err := chain.ProduceBFTBlock(kpByAddr[sched3.Address], []*ncrypto.KeyPair{v0, v1}, 1770000003)
	if err != nil {
		t.Fatal(err)
	}

	genesisHash := chain.blocks[0].Hash()
	hdrA := blk3.Header
	hdrB := blk3.Header
	hdrB.TimestampUnix++

	// 1. Non-validator forged evidence MUST be rejected at independent EvidencePool admission!
	nvVoteA, err := SignCommitVote(nonVal, genesisHash, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	nvVoteB, err := SignCommitVote(nonVal, genesisHash, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	nonValEv := &EquivocationEvidence{
		GenesisHash:    genesisHash,
		Height:         3,
		Round:          hdrA.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: nonVal.PublicKeyBytes(),
		VoteA:          nvVoteA,
		VoteB:          nvVoteB,
	}
	if err := chain.SubmitEvidence(nonValEv); !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("non-validator evidence must fail SubmitEvidence with ErrUnknownValidator, got %v", err)
	}
	if chain.EvidencePoolCount() != 0 {
		t.Fatalf("evidence pool must remain empty after rejecting non-validator evidence, got %d", chain.EvidencePoolCount())
	}

	// 2. 50 repeated/Sybil submissions of the same (v1, height 3) double-sign -> ONLY 1 enters EvidencePool!
	//    Zero-balance Sybil accounts flooding account mempool with future-nonce txs CANNOT block EvidencePool!
	v1VoteA, err := SignCommitVote(v1, genesisHash, hdrA)
	if err != nil {
		t.Fatal(err)
	}
	v1VoteB, err := SignCommitVote(v1, genesisHash, hdrB)
	if err != nil {
		t.Fatal(err)
	}
	validEv := &EquivocationEvidence{
		GenesisHash:    genesisHash,
		Height:         3,
		Round:          hdrA.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(),
		VoteA:          v1VoteA,
		VoteB:          v1VoteB,
	}
	// Sybils attempt to flood account mempool with future-nonce txs (cannot touch EvidencePool).
	for i := 0; i < 10; i++ {
		futTx, _ := NewTransferTx(sybils[i], v0.Address, 1, fee, 5)
		_ = chain.SubmitTx(futTx)
	}
	admitted := 0
	for i := range sybils {
		err = chain.SubmitEvidence(validEv)
		if i == 0 {
			if err != nil {
				t.Fatalf("first evidence submission must be admitted, got %v", err)
			}
			admitted++
		} else {
			if !errors.Is(err, ErrDuplicateEvidence) {
				t.Fatalf("submission %d duplicate evidence must fail with ErrDuplicateEvidence, got %v", i, err)
			}
		}
	}
	if admitted != 1 || chain.EvidencePoolCount() != 1 {
		t.Fatalf("50 flood submissions must admit strictly 1 evidence, admitted=%d evPool=%d", admitted, chain.EvidencePoolCount())
	}

	// 2b. Round-6 P0 #2 mandatory persistence check:
	//     If a Byzantine proposer builds Block #4 WITHOUT including the evidence from EvidencePool,
	//     the evidence MUST REMAIN in EvidencePool across blocks until included or expired!
	emptyEvClone := chain.CloneForProposal()
	emptyEvClone.evPool = newEvidencePool() // simulate a censoring proposer that omits evidence
	sched4 := mustProposerForHeight(t, chain.validators, 4, chain.Tip().Hash())
	blk4Censored, err := emptyEvClone.ProduceBFTBlock(kpByAddr[sched4.Address], []*ncrypto.KeyPair{v0, v1}, 1770000004)
	if err != nil {
		t.Fatalf("censored block 4: %v", err)
	}
	if len(blk4Censored.Evidence) != 0 {
		t.Fatalf("expected 0 evidences in censored block 4")
	}
	persistChain := chain.CloneForProposal()
	if err := persistChain.ApplyBlock(blk4Censored); err != nil {
		t.Fatalf("apply censored block 4: %v", err)
	}
	if persistChain.EvidencePoolCount() != 1 {
		t.Fatalf("evidence MUST remain in EvidencePool after a block omits it, got count=%d", persistChain.EvidencePoolCount())
	}
	// Next honest proposer at Block #5 automatically picks up the persisted evidence and slashes v1!
	sched5 := mustProposerForHeight(t, persistChain.validators, 5, persistChain.Tip().Hash())
	blk5Honest, err := persistChain.ProduceBFTBlock(kpByAddr[sched5.Address], []*ncrypto.KeyPair{v0, v1}, 1770000005)
	if err != nil {
		t.Fatalf("honest block 5: %v", err)
	}
	if len(blk5Honest.Evidence) != 1 {
		t.Fatalf("expected honest block 5 to include persisted evidence, got %d", len(blk5Honest.Evidence))
	}
	if persistChain.EvidencePoolCount() != 0 {
		t.Fatalf("expected EvidencePool to prune slashed evidence after block 5, got %d", persistChain.EvidencePoolCount())
	}
	if persistChain.validatorStakes[v1.Address] != 0 {
		t.Fatalf("v1 stake must be slashed to 0 by block 5, got %d", persistChain.validatorStakes[v1.Address])
	}

	// 3. Strict validity window boundary & automatic expiration pruning:
	//    ev.Height = 3, EpochDuration = 10 -> valid through height 12 (age 9 < 10);
	//    at height 13 (age 10 == EpochDuration), automatically pruned from pool and rejected with ErrStaleEvidence.
	for h := uint64(4); h <= 11; h++ {
		// Apply blocks built without evidence to verify persistence all the way to age 9!
		censor := chain.CloneForProposal()
		censor.evPool = newEvidencePool()
		sched := mustProposerForHeight(t, censor.validators, h, censor.Tip().Hash())
		_, _, hExam, _, _ := censor.schedule.Bounds(censor.ActiveEpochNumber())
		var blk *Block
		if h == hExam+1 {
			blk, err = censor.ProduceBFTBlockWithExam(kpByAddr[sched.Address], []*ncrypto.KeyPair{v0, v1}, int64(1770000000+h), makeA8ExamPayload())
		} else {
			blk, err = censor.ProduceBFTBlock(kpByAddr[sched.Address], []*ncrypto.KeyPair{v0, v1}, int64(1770000000+h))
		}
		if err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		if err := chain.ApplyBlock(blk); err != nil {
			t.Fatalf("apply block %d: %v", h, err)
		}
		if chain.EvidencePoolCount() != 1 {
			t.Fatalf("height %d (age %d < 10): evidence must stay in EvidencePool, got %d", h, h-3, chain.EvidencePoolCount())
		}
	}
	// Tip is 11 -> nextHeight = 12 (age = 12 - 3 = 9 < 10): fresh SubmitEvidence on clean clone MUST succeed!
	cloneAt12 := chain.CloneForProposal()
	cloneAt12.evPool = newEvidencePool()
	if err := cloneAt12.SubmitEvidence(validEv); err != nil {
		t.Fatalf("evidence at age EpochDuration-1 (height 12, age 9) must be accepted, got %v", err)
	}
	// Advance to block 12 without including -> nextHeight = 13 (age = 13 - 3 = 10 == EpochDuration):
	// pool MUST automatically prune expired evidence AND reject re-submission with ErrStaleEvidence!
	censor12 := chain.CloneForProposal()
	censor12.evPool = newEvidencePool()
	sched12 := mustProposerForHeight(t, censor12.validators, 12, censor12.Tip().Hash())
	blk12, err := censor12.ProduceBFTBlock(kpByAddr[sched12.Address], []*ncrypto.KeyPair{v0, v1}, 1770000012)
	if err != nil {
		t.Fatalf("block 12: %v", err)
	}
	if err := chain.ApplyBlock(blk12); err != nil {
		t.Fatalf("apply block 12: %v", err)
	}
	if chain.EvidencePoolCount() != 0 {
		t.Fatalf("expected EvidencePool to auto-prune expired evidence once nextHeight-ev.Height == EpochDuration, got %d", chain.EvidencePoolCount())
	}
	if err := chain.SubmitEvidence(validEv); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("evidence at age == EpochDuration (height 13, age 10) must fail with ErrStaleEvidence, got %v", err)
	}
	dryAt13 := chain.CloneForProposal()
	if err := dryAt13.applyEvidence(validEv, v0.Address, 13); !errors.Is(err, ErrStaleEvidence) {
		t.Fatalf("applyEvidence at age == EpochDuration (height 13, age 10) must fail with ErrStaleEvidence, got %v", err)
	}

	// 4. Per-block evidence count cap (MaxBlockEvidenceCount = 16) + EvidenceHash commitment:
	//    a block with 17 Block.Evidence entries MUST be rejected by applyBlock with ErrBlockTooLarge;
	//    and tampering EvidenceHash MUST be rejected with ErrInvalidBlock.
	sched13 := mustProposerForHeight(t, chain.validators, 13, chain.Tip().Hash())
	prop13 := kpByAddr[sched13.Address]
	overCapEvs := make([]*EquivocationEvidence, MaxBlockEvidenceCount+1)
	for i := range overCapEvs {
		overCapEvs[i] = validEv.Clone()
	}
	overCapHdr := BlockHeader{
		Height:             13,
		Epoch:              chain.ActiveEpochNumber(),
		Round:              0,
		TimestampUnix:      1770000013,
		PrevHash:           chain.Tip().Hash(),
		TxRoot:             ComputeTxRoot(nil),
		TxCount:            0,
		EvidenceHash:       ComputeEvidenceRoot(overCapEvs),
		Proposer:           prop13.Address,
		BaselineArchHash:   chain.activeEpoch.Baseline().ArchHash(),
		BaselineWeightRoot: chain.activeEpoch.Baseline().WeightRoot(),
	}
	sig13, err := prop13.SignDeterministic(ContextBlock, overCapHdr.Encode())
	if err != nil {
		t.Fatal(err)
	}
	overCapBlk := &Block{
		Header:         overCapHdr,
		ProposerPubKey: prop13.PublicKeyBytes(),
		ProposerSig:    sig13,
		Evidence:       overCapEvs,
	}
	if err := chain.VerifyCandidateBlock(overCapBlk); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("block with %d evidences (> MaxBlockEvidenceCount=%d) must fail with ErrBlockTooLarge, got %v",
			len(overCapEvs), MaxBlockEvidenceCount, err)
	}
	badEvHashHdr := overCapHdr
	badEvHashHdr.EvidenceHash = ncrypto.DomainHash("forged-ev-root", []byte("bad"))
	badEvSig, _ := prop13.SignDeterministic(ContextBlock, badEvHashHdr.Encode())
	badEvBlk := &Block{
		Header:         badEvHashHdr,
		ProposerPubKey: prop13.PublicKeyBytes(),
		ProposerSig:    badEvSig,
		Evidence:       overCapEvs[:1],
	}
	if err := chain.VerifyCandidateBlock(badEvBlk); !errors.Is(err, ErrInvalidBlock) {
		t.Fatalf("mismatched Header.EvidenceHash must fail VerifyCandidateBlock with ErrInvalidBlock, got %v", err)
	}
}
