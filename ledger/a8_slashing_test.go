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
	policy := protocol.DefaultEdgePolicy()
	balances := map[ncrypto.Address]uint64{
		v0.Address:       300 * protocol.NoetsPerNOE,
		v1.Address:       300 * protocol.NoetsPerNOE,
		v2.Address:       300 * protocol.NoetsPerNOE,
		reporter.Address: 10 * protocol.NoetsPerNOE,
	}

	chainA, err := NewChain(schedule, policy, v0, balances, makeA8Brain())
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(schedule, policy, v0, balances, makeA8Brain())
	if err != nil {
		t.Fatal(err)
	}
	chainA.EnableDynamicStakedBFT()
	chainB.EnableDynamicStakedBFT()

	fee := uint64(1_000)

	// Block 1: v0, v1, v2 each stake 100 NOE. Under CometBFT H+2 delay, the
	// 3-validator BFT committee activates at height 1+2 = 3 (Block 2 is the
	// transition bootstrap block).
	for _, kp := range kps {
		stx, err := NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, fee, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chainA.SubmitTx(stx); err != nil {
			t.Fatal(err)
		}
	}
	blk1, err := chainA.ProduceBlock(v0, 1770000001)
	if err != nil {
		t.Fatalf("block 1: %v", err)
	}
	if err := chainB.ApplyBlock(blk1); err != nil {
		t.Fatalf("chainB block 1: %v", err)
	}
	blk2Boot, err := chainA.ProduceBlock(v0, 1770000002)
	if err != nil {
		t.Fatalf("block 2 (H+2 transition): %v", err)
	}
	if err := chainB.ApplyBlock(blk2Boot); err != nil {
		t.Fatalf("chainB block 2: %v", err)
	}

	// Block 3: first BFT block under {v0, v1, v2}; simultaneously, Byzantine v2
	// double-signs two conflicting headers at height 3!
	sched3 := chainA.validators.ProposerForHeight(3, chainA.Tip().Hash())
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

	// VerifyTx must reject identical-hash and forged-signature evidence.
	sameHashTx, _ := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 2, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrA.Hash(),
		OffenderPubKey: v2.PublicKeyBytes(), VoteA: voteA, VoteB: voteA,
	}, fee, 0)
	if err := VerifyTx(sameHashTx); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("expected ErrInvalidEvidence for identical block hashes, got %v", err)
	}
	forgedVoteB := voteB
	forgedVoteB.Signature = append([]byte(nil), voteB.Signature...)
	forgedVoteB.Signature[0] ^= 0xFF
	forgedTx, _ := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 2, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v2.PublicKeyBytes(), VoteA: voteA, VoteB: forgedVoteB,
	}, fee, 0)
	if err := VerifyTx(forgedTx); !errors.Is(err, ErrInvalidEvidence) {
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
	sched4 := chainA.validators.ProposerForHeight(4, chainA.Tip().Hash())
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

	// Block 5: Honest reporter submits TxEquivocationEvidence for v2's height-3 double-sign!
	// (v2 is still in V_5 due to H+2 delay, so activeSigners {v0,v1} has 2/3 quorum = 200/300 -> include v0,v1,v2 or 2/3? 200 < 201! Use kps for V_5!)
	burnedBefore := chainA.TotalBurned()
	reporterBalBefore := chainA.BalanceOf(reporter.Address)
	evTx, err := NewEquivocationEvidenceTx(reporter, validEvidence, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(evTx); err != nil {
		t.Fatal(err)
	}
	sched5 := chainA.validators.ProposerForHeight(5, chainA.Tip().Hash())
	blk5Ev, err := chainA.ProduceBFTBlock(kpByAddr[sched5.Address], kps, 1770000005)
	if err != nil {
		t.Fatalf("block 5: %v", err)
	}
	if err := chainB.ApplyBlock(blk5Ev); err != nil {
		t.Fatalf("chainB block 5: %v", err)
	}
	// After block 5, H+2 from block 4's unstake activates -> V_6 = {v0, v1}!
	if chainA.validators.HasValidator(v2.Address) {
		t.Fatalf("v2 must have exited active Validators at height 4+2=6")
	}

	// Verify 100% of v2's unbonding 100 NOE was slashed: 90 NOE burned + 10 NOE to reporter!
	if chainA.LockedBondOf(v2.Address) != 0 || len(chainA.unbondingQueue) != 0 {
		t.Fatalf("v2 unbonding stake must be completely slashed, locked=%d queue=%+v",
			chainA.LockedBondOf(v2.Address), chainA.unbondingQueue)
	}
	wantReporterBal := reporterBalBefore - fee + 10*protocol.NoetsPerNOE
	if chainA.BalanceOf(reporter.Address) != wantReporterBal {
		t.Fatalf("reporter balance = %d, want %d (10 NOE slash reward - fee)",
			chainA.BalanceOf(reporter.Address), wantReporterBal)
	}
	wantBurnDelta := 90*protocol.NoetsPerNOE + (fee*FeeBurnBps)/protocol.BasisPoints
	if chainA.TotalBurned()-burnedBefore != wantBurnDelta {
		t.Fatalf("burned delta = %d, want %d", chainA.TotalBurned()-burnedBefore, wantBurnDelta)
	}
	if chainA.ComputeStateRoot() != chainB.ComputeStateRoot() {
		t.Fatalf("follower state root mismatch after equivocation slash")
	}

	activeSigners := []*ncrypto.KeyPair{v0, v1}
	// Attack: Resubmitting duplicate evidence for (v2, height 3) MUST be rejected!
	dupEvTx, err := NewEquivocationEvidenceTx(reporter, validEvidence, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(dupEvTx); err != nil {
		t.Fatal(err)
	}
	sched6 := chainA.validators.ProposerForHeight(6, chainA.Tip().Hash())
	blk6Dup, err := chainA.ProduceBFTBlockWithExam(kpByAddr[sched6.Address], activeSigners, 1770000006, makeA8ExamPayload())
	if err != nil {
		t.Fatalf("block 6: %v", err)
	}
	if len(blk6Dup.Txs) != 0 {
		t.Fatalf("duplicate equivocation evidence must not be included, got %d txs", len(blk6Dup.Txs))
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
		sched := chainA.validators.ProposerForHeight(h, chainA.Tip().Hash())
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

	// Attack: Stale equivocation evidence (v0 double-signs height 3, reported at height 18: age 15 >= 10) MUST be rejected!
	v0VoteA, _ := SignCommitVote(v0, genesisHash, hdrA)
	v0VoteB, _ := SignCommitVote(v0, genesisHash, hdrB)
	staleEvTx, err := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v0.PublicKeyBytes(), VoteA: v0VoteA, VoteB: v0VoteB,
	}, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(staleEvTx); err != nil {
		t.Fatal(err)
	}
	blk18, err := chainA.ProduceBFTBlock(v0, []*ncrypto.KeyPair{v0}, 1770000018)
	if err != nil {
		t.Fatalf("block 18: %v", err)
	}
	if len(blk18.Txs) != 0 {
		t.Fatalf("stale equivocation evidence (>=1 epoch old) must be rejected, got %d txs", len(blk18.Txs))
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
	policy := protocol.DefaultEdgePolicy()
	balances := map[ncrypto.Address]uint64{
		v0.Address:       300 * protocol.NoetsPerNOE,
		v1.Address:       300 * protocol.NoetsPerNOE,
		lateVal.Address:  300 * protocol.NoetsPerNOE,
		reporter.Address: 10 * protocol.NoetsPerNOE,
	}

	chain, err := NewChain(schedule, policy, v0, balances, makeA8Brain())
	if err != nil {
		t.Fatal(err)
	}
	chain.EnableDynamicStakedBFT()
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
	if _, err := chain.ProduceBlock(v0, 1770000001); err != nil {
		t.Fatalf("block 1: %v", err)
	}
	if _, err := chain.ProduceBlock(v0, 1770000002); err != nil {
		t.Fatalf("block 2 (H+2 transition): %v", err)
	}

	// Block 3: committee is {v0, v1}.
	sched3 := chain.validators.ProposerForHeight(3, chain.Tip().Hash())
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
	sched4 := chain.validators.ProposerForHeight(4, chain.Tip().Hash())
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
	crossNetTx, err := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash:    foreignGenesis,
		Height:         3,
		Round:          hdrA.Round,
		VoteType:       VoteTypeCommit,
		BlockHashA:     hdrA.Hash(),
		BlockHashB:     hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(),
		VoteA:          foreignVoteA,
		VoteB:          foreignVoteB,
	}, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, hCommit, hExam, hReveal, hFinal := chain.schedule.Bounds(chain.ActiveEpochNumber())
	dry := chain.CloneForProposal()
	if err := dry.applyTx(crossNetTx, v0.Address, 5, hCommit, hExam, hReveal, hFinal); !errors.Is(err, ErrInvalidEvidence) {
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
	wrongRoundTx, _ := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round + 1, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(), VoteA: v1VoteA, VoteB: v1VoteB,
	}, fee, 0)
	if err := VerifyTx(wrongRoundTx); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("round-tampered evidence must fail VerifyTx with ErrInvalidEvidence, got %v", err)
	}
	wrongTypeTx, _ := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypePrevote,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(), VoteA: v1VoteA, VoteB: v1VoteB,
	}, fee, 0)
	if err := VerifyTx(wrongTypeTx); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("vote-type-tampered evidence must fail VerifyTx with ErrInvalidEvidence, got %v", err)
	}

	// Attack 3: Offender self-reporting MUST be rejected with ErrSelfReportForbidden.
	selfReportTx, err := NewEquivocationEvidenceTx(v1, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: v1.PublicKeyBytes(), VoteA: v1VoteA, VoteB: v1VoteB,
	}, fee, 1)
	if err != nil {
		t.Fatal(err)
	}
	dry = chain.CloneForProposal()
	if err := dry.applyTx(selfReportTx, v0.Address, 4, hCommit, hExam, hReveal, hFinal); !errors.Is(err, ErrSelfReportForbidden) {
		t.Fatalf("offender self-report must fail with ErrSelfReportForbidden, got %v", err)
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
	nonCommitteeTx, err := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
		GenesisHash: genesisHash, Height: 3, Round: hdrA.Round, VoteType: VoteTypeCommit,
		BlockHashA: hdrA.Hash(), BlockHashB: hdrB.Hash(),
		OffenderPubKey: lateVal.PublicKeyBytes(), VoteA: lateVoteA, VoteB: lateVoteB,
	}, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	dry = chain.CloneForProposal()
	if err := dry.applyTx(nonCommitteeTx, v0.Address, 5, hCommit, hExam, hReveal, hFinal); !errors.Is(err, ErrUnknownValidator) {
		t.Fatalf("non-committee offender at ev.Height must fail with ErrUnknownValidator, got %v", err)
	}

	// Attack 5 (Wire v8 Tendermint with POL): Voting for different BlockHashes in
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
	crossRoundTx, err := NewEquivocationEvidenceTx(reporter, crossRoundEv, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTx(crossRoundTx); !errors.Is(err, ErrInvalidEvidence) {
		t.Fatalf("Wire v8 must reject cross-round votes as non-equivocation (ErrInvalidEvidence), got %v", err)
	}

	// Same-round VoteTypePrevote equivocation MUST still pass VerifyTx and slash 100%!
	prevoteA, err := SignPrevote(v1, genesisHash, 3, hdrA.Round, hdrA.Hash())
	if err != nil {
		t.Fatal(err)
	}
	prevoteB, err := SignPrevote(v1, genesisHash, 3, hdrA.Round, hdrB.Hash())
	if err != nil {
		t.Fatal(err)
	}
	prevoteEvTx, err := NewEquivocationEvidenceTx(reporter, &EquivocationEvidence{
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
	}, fee, 0)
	if err != nil {
		t.Fatal(err)
	}
	dry = chain.CloneForProposal()
	if err := dry.applyTx(prevoteEvTx, v0.Address, 5, hCommit, hExam, hReveal, hFinal); err != nil {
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
