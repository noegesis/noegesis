package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// TestA3AdversarialBlockTimestampValidation verifies from an attacker's
// perspective that non-monotonic, zero/negative height-1, or excessive
// clock-jump block timestamps are rejected deterministically by consensus.
func TestA3AdversarialBlockTimestampValidation(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("test/a3", []byte("proposer")))
	if err != nil {
		t.Fatalf("KeyPairFromSeed: %v", err)
	}
	genesisBrain := &evalvm.Brain{
		Name: "a3-uniform",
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
	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), proposer, nil, genesisBrain)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	// 1. Height 1 with timestamp <= 0 MUST be rejected.
	if _, err := chain.ProduceBlock(proposer, 0); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for height 1 ts=0, got %v", err)
	}
	if _, err := chain.ProduceBlock(proposer, -100); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for height 1 ts=-100, got %v", err)
	}

	// Valid block 1
	blk1, err := chain.ProduceBlock(proposer, 1770000100)
	if err != nil {
		t.Fatalf("valid block 1 failed: %v", err)
	}

	// 2. Equal or backdated timestamp on height 2 MUST be rejected.
	if _, err := chain.ProduceBlock(proposer, blk1.Header.TimestampUnix); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for equal timestamp, got %v", err)
	}
	if _, err := chain.ProduceBlock(proposer, blk1.Header.TimestampUnix-5); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for backdated timestamp, got %v", err)
	}

	// 3. Forward jump > MaxBlockTimestampStepSeconds MUST be rejected.
	if _, err := chain.ProduceBlock(proposer, blk1.Header.TimestampUnix+MaxBlockTimestampStepSeconds+1); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for clock-jump timestamp, got %v", err)
	}

	// 4. Forged remote block with clock-jump timestamp MUST be rejected in ApplyBlock.
	follower, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), proposer, nil, genesisBrain)
	if err != nil {
		t.Fatalf("follower NewChain: %v", err)
	}
	if err := follower.ApplyBlock(blk1); err != nil {
		t.Fatalf("follower ApplyBlock(blk1): %v", err)
	}

	forgedHeader := BlockHeader{
		Height:             2,
		PrevHash:           blk1.Hash(),
		Epoch:              1,
		TimestampUnix:      blk1.Header.TimestampUnix + MaxBlockTimestampStepSeconds + 60,
		TxRoot:             ComputeTxRoot(nil),
		StateRoot:          follower.ComputeStateRoot(),
		BaselineArchHash:   follower.ActiveEpoch.Baseline.ArchHash(),
		BaselineWeightRoot: follower.ActiveEpoch.Baseline.WeightRoot(),
		Proposer:           proposer.Address,
	}
	sig, err := proposer.SignDeterministic(ContextBlock, forgedHeader.Encode())
	if err != nil {
		t.Fatalf("sign forged header: %v", err)
	}
	badBlk := &Block{
		Header:         forgedHeader,
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}
	if err := follower.ApplyBlock(badBlk); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("follower ApplyBlock accepted clock-jump block, got err=%v", err)
	}

	// 5. Boundary: exact +MaxBlockTimestampStepSeconds MUST succeed.
	if _, err := chain.ProduceBlock(proposer, blk1.Header.TimestampUnix+MaxBlockTimestampStepSeconds); err != nil {
		t.Fatalf("expected boundary +MaxBlockTimestampStepSeconds to succeed, got %v", err)
	}
}

// TestA9AdversarialRushedEpochPhasesRejected verifies Phase A9 (E6): a validator
// cartel accelerating block production to compress Commit, Future-Reality, Reveal,
// or Challenge windows below consensus minimum phase durations is rejected on
// both block production and follower replay with ErrPhaseDurationTooShort.
func TestA9AdversarialRushedEpochPhasesRejected(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("a9-test", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	baseBrain := &evalvm.Brain{
		Name: "a9-uniform",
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

	sched := EpochSchedule{
		CommitBlocks:            3, // H_start=1, H_commit=3
		FutureDelayBlocks:       2, // H_exam=5
		RevealBlocks:            3, // H_reveal=8
		ChallengeBlocks:         2, // H_final=10
		MinCommitDurationSec:    600,
		MinExamDurationSec:      1800,
		MinRevealDurationSec:    1200,
		MinChallengeDurationSec: 900,
	}
	policy := protocol.DefaultEdgePolicy()
	chain, err := NewChain(sched, policy, proposer, nil, baseBrain)
	if err != nil {
		t.Fatal(err)
	}
	follower, err := NewChain(sched, policy, proposer, nil, baseBrain)
	if err != nil {
		t.Fatal(err)
	}

	applyBoth := func(ts int64, ep *BlockExamPayload) *Block {
		t.Helper()
		blk, err := chain.ProduceBlockWithExam(proposer, ts, ep)
		if err != nil {
			t.Fatalf("produce height %d at ts=%d: %v", chain.Height()+1, ts, err)
		}
		if err := follower.ApplyBlock(blk); err != nil {
			t.Fatalf("follower apply height %d: %v", blk.Header.Height, err)
		}
		return blk
	}

	// Blocks 1 & 2 (Commit phase starts at T0=1_770_000_000)
	t0 := int64(1_770_000_000)
	applyBoth(t0, nil)     // h=1 (H_start)
	applyBoth(t0+100, nil) // h=2

	// Attack 1: Rush H_commit (h=3) after only 599s (< 600s min) -> MUST fail!
	if _, err := chain.ProduceBlock(proposer, t0+599); !errors.Is(err, ErrPhaseDurationTooShort) {
		t.Fatalf("Attack 1 failed: expected ErrPhaseDurationTooShort for rushed H_commit, got %v", err)
	}
	// Also test follower rejection on a crafted premature H_commit block
	craftRushed := func(ts int64, ep *BlockExamPayload) *Block {
		t.Helper()
		badHdr := BlockHeader{
			Height:             follower.Height() + 1,
			PrevHash:           follower.Tip().Hash(),
			Epoch:              follower.ActiveEpoch.Epoch,
			TimestampUnix:      ts,
			TxRoot:             ComputeTxRoot(nil),
			StateRoot:          follower.ComputeStateRoot(),
			BaselineArchHash:   baseBrain.ArchHash(),
			BaselineWeightRoot: baseBrain.WeightRoot(),
			Proposer:           proposer.Address,
		}
		sig, _ := proposer.SignDeterministic(ContextBlock, badHdr.Encode())
		return &Block{Header: badHdr, ExamPayload: ep, ProposerPubKey: proposer.PublicKeyBytes(), ProposerSig: sig}
	}
	if err := follower.ApplyBlock(craftRushed(t0+599, nil)); !errors.Is(err, ErrPhaseDurationTooShort) {
		t.Fatalf("Attack 1 follower failed: expected ErrPhaseDurationTooShort, got %v", err)
	}

	// Honest H_commit at exact boundary t0+600 -> succeeds
	tCommit := t0 + 600
	applyBoth(tCommit, nil)     // h=3 (H_commit)
	applyBoth(tCommit+500, nil) // h=4

	// Attack 2: Rush H_exam (h=5) after only 1799s (< 1800s min) -> compresses reality window -> MUST fail!
	if _, err := chain.ProduceBlock(proposer, tCommit+1799); !errors.Is(err, ErrPhaseDurationTooShort) {
		t.Fatalf("Attack 2 failed: expected ErrPhaseDurationTooShort for rushed H_exam, got %v", err)
	}
	tExam := tCommit + 1800
	applyBoth(tExam, nil) // h=5 (H_exam)

	// Block 6 (H_exam+1) embeds ExamPayload; block 7 advances inside reveal window
	ep := &BlockExamPayload{
		Name:         "a9-exam",
		CanaryTokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3},
		FullTokens:   []uint32{0, 1, 2, 3, 1, 2, 3, 0, 2, 3, 0, 1},
	}
	applyBoth(tExam+300, ep)  // h=6 (H_exam+1)
	applyBoth(tExam+600, nil) // h=7

	// Attack 3: Rush H_reveal (h=8) after only 1199s (< 1200s min) -> censors reveals -> MUST fail!
	if _, err := chain.ProduceBlock(proposer, tExam+1199); !errors.Is(err, ErrPhaseDurationTooShort) {
		t.Fatalf("Attack 3 failed: expected ErrPhaseDurationTooShort for rushed H_reveal, got %v", err)
	}
	tReveal := tExam + 1200
	applyBoth(tReveal, nil)     // h=8 (H_reveal)
	applyBoth(tReveal+400, nil) // h=9

	// Attack 4: Rush H_final (h=10) after only 899s (< 900s min) -> skips challenge window -> MUST fail!
	if _, err := chain.ProduceBlock(proposer, tReveal+899); !errors.Is(err, ErrPhaseDurationTooShort) {
		t.Fatalf("Attack 4 failed: expected ErrPhaseDurationTooShort for rushed H_final, got %v", err)
	}
	tFinal := tReveal + 900
	applyBoth(tFinal, nil) // h=10 (H_final)

	if chain.Height() != 10 || follower.Height() != 10 {
		t.Fatalf("expected height 10 on both chains, got %d / %d", chain.Height(), follower.Height())
	}
	if chain.ComputeStateRoot() != follower.ComputeStateRoot() {
		t.Fatalf("state root mismatch after Epoch 1")
	}
}

// TestEpochScheduleValidateFeasibility verifies that EpochSchedule.Validate
// rejects impossible schedules where Min*DurationSec exceeds the maximum time
// reachable under MaxBlockTimestampStepSeconds per block.
func TestEpochScheduleValidateFeasibility(t *testing.T) {
	if err := DefaultTestnetSchedule().Validate(); err != nil {
		t.Fatalf("DefaultTestnetSchedule should be feasible: %v", err)
	}
	if err := DefaultMainnetSchedule().Validate(); err != nil {
		t.Fatalf("DefaultMainnetSchedule should be feasible: %v", err)
	}

	infeasibleCases := []struct {
		name  string
		sched EpochSchedule
	}{
		{
			name: "commit_single_block_nonzero_min",
			sched: EpochSchedule{
				CommitBlocks: 1, FutureDelayBlocks: 2, RevealBlocks: 2, ChallengeBlocks: 2,
				MinCommitDurationSec: 1, // H_commit == H_start -> 0 steps -> impossible!
			},
		},
		{
			name: "commit_exceeds_steps_times_maxstep",
			sched: EpochSchedule{
				CommitBlocks: 3, FutureDelayBlocks: 2, RevealBlocks: 2, ChallengeBlocks: 2,
				MinCommitDurationSec: 2*MaxBlockTimestampStepSeconds + 1,
			},
		},
		{
			name: "exam_exceeds_steps_times_maxstep",
			sched: EpochSchedule{
				CommitBlocks: 3, FutureDelayBlocks: 2, RevealBlocks: 2, ChallengeBlocks: 2,
				MinExamDurationSec: 2*MaxBlockTimestampStepSeconds + 1,
			},
		},
		{
			name: "reveal_exceeds_steps_times_maxstep",
			sched: EpochSchedule{
				CommitBlocks: 3, FutureDelayBlocks: 2, RevealBlocks: 2, ChallengeBlocks: 2,
				MinRevealDurationSec: 2*MaxBlockTimestampStepSeconds + 1,
			},
		},
		{
			name: "challenge_exceeds_steps_times_maxstep",
			sched: EpochSchedule{
				CommitBlocks: 3, FutureDelayBlocks: 2, RevealBlocks: 2, ChallengeBlocks: 2,
				MinChallengeDurationSec: 2*MaxBlockTimestampStepSeconds + 1,
			},
		},
	}

	for _, tc := range infeasibleCases {
		if err := tc.sched.Validate(); !errors.Is(err, ErrInvalidEpochSchedule) {
			t.Fatalf("case %s: expected ErrInvalidEpochSchedule, got %v", tc.name, err)
		}
	}
}
