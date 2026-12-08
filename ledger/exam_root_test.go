package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

func makeExamForSeed(salt uint32) ExamProvider {
	return func(epoch uint64, futureBH ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		canary := &evalvm.Exam{
			Name:   "canary",
			Tokens: []uint32{(salt + 0) % 4, (salt + 1) % 4, (salt + 2) % 4, (salt + 3) % 4},
		}
		full := &evalvm.Exam{
			Name:   "full",
			Tokens: []uint32{(salt + 0) % 4, (salt + 1) % 4, (salt + 2) % 4, (salt + 3) % 4, (salt + 1) % 4, (salt + 2) % 4},
		}
		return canary, full, nil
	}
}

func TestBlockHeaderExamRootAnchoringAndPartitionForkDefense(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("exam-root-test", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.DefaultEdgePolicy()
	schedule := DefaultTestnetSchedule() // H_commit=3, H_exam=5, H_reveal=8, H_final=10
	baseline := &evalvm.Brain{
		Name: "uniform-v4",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Values: make([]int32, 4)}},
		},
	}

	// Chain A and Chain B share identical Genesis, but simulate a network partition at H_exam
	// where Chain B locally assembled a DIFFERENT post-cutoff exam!
	chainA, err := NewChain(schedule, policy, proposer, nil, baseline, makeExamForSeed(0))
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(schedule, policy, proposer, nil, baseline, makeExamForSeed(1))
	if err != nil {
		t.Fatal(err)
	}
	if chainA.Blocks[0].Hash() != chainB.Blocks[0].Hash() {
		t.Fatalf("genesis hash mismatch")
	}
	if !chainA.Blocks[0].Header.ExamRoot.IsZero() {
		t.Fatalf("genesis header ExamRoot must be zero")
	}

	// Seal and sync blocks 1..5 (up to and including H_exam = 5)
	for h := uint64(1); h <= 5; h++ {
		blk, err := chainA.ProduceBlock(proposer, int64(1770000000+h))
		if err != nil {
			t.Fatalf("chainA ProduceBlock %d: %v", h, err)
		}
		if !blk.Header.ExamRoot.IsZero() {
			t.Fatalf("height %d <= H_exam must have zero ExamRoot, got %s", h, blk.Header.ExamRoot.Short())
		}
		if err := chainB.ApplyBlock(blk); err != nil {
			t.Fatalf("chainB ApplyBlock %d: %v", h, err)
		}
	}

	// After H_exam (height 5), chainA and chainB have DIFFERENT locally locked ExamRoots!
	if chainA.ActiveEpoch.ExamRoot.IsZero() || chainB.ActiveEpoch.ExamRoot.IsZero() {
		t.Fatalf("expected non-zero ExamRoot locked after H_exam")
	}
	if chainA.ActiveEpoch.ExamRoot == chainB.ActiveEpoch.ExamRoot {
		t.Fatalf("expected partitioned chains A and B to have distinct ExamRoots")
	}

	// Block 6 (H_exam + 1) on Chain A anchors Chain A's canonical ExamRoot in BlockHeader!
	blk6, err := chainA.ProduceBlock(proposer, 1770000006)
	if err != nil {
		t.Fatalf("chainA ProduceBlock 6: %v", err)
	}
	if blk6.Header.ExamRoot != chainA.ActiveEpoch.ExamRoot {
		t.Fatalf("block 6 header ExamRoot=%s != ActiveEpoch.ExamRoot=%s",
			blk6.Header.ExamRoot.Short(), chainA.ActiveEpoch.ExamRoot.Short())
	}

	// Attack / Partition Defense: Chain B MUST immediately reject Block 6 with ErrExamRootMismatch
	// instead of silently applying reveals/challenges against a divergent exam!
	if err := chainB.ApplyBlock(blk6); !errors.Is(err, ErrExamRootMismatch) {
		t.Fatalf("expected ErrExamRootMismatch on partitioned chainB at height 6, got %v", err)
	}

	// Premature ExamRoot Injection Attack: forged block at height 1 (<= H_exam) with non-zero ExamRoot
	chainC, err := NewChain(schedule, policy, proposer, nil, baseline, makeExamForSeed(0))
	if err != nil {
		t.Fatal(err)
	}
	forgedHdr := BlockHeader{
		Height:             1,
		PrevHash:           chainC.Tip().Hash(),
		Epoch:              1,
		TimestampUnix:      1770000001,
		TxRoot:             ComputeTxRoot(nil),
		StateRoot:          chainC.ComputeStateRoot(),
		BaselineArchHash:   baseline.ArchHash(),
		BaselineWeightRoot: baseline.WeightRoot(),
		ExamRoot:           chainA.ActiveEpoch.ExamRoot, // Prematurely injected before H_exam!
		Proposer:           proposer.Address,
	}
	sig, err := proposer.SignDeterministic(ContextBlock, forgedHdr.Encode())
	if err != nil {
		t.Fatal(err)
	}
	forgedBlk := &Block{
		Header:         forgedHdr,
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}
	if err := chainC.ApplyBlock(forgedBlk); !errors.Is(err, ErrExamRootMismatch) {
		t.Fatalf("expected ErrExamRootMismatch on premature ExamRoot at height 1, got %v", err)
	}

	// Continue Chain A through H_final (height 10) and verify blocks 6..10 all anchor ExamRoot,
	// while height 11 (Epoch 2 Commit) resets to zero ExamRoot!
	ep1ExamRoot := chainA.ActiveEpoch.ExamRoot
	for h := uint64(7); h <= 11; h++ {
		blk, err := chainA.ProduceBlock(proposer, int64(1770000000+h))
		if err != nil {
			t.Fatalf("chainA ProduceBlock %d: %v", h, err)
		}
		if h <= 10 && blk.Header.ExamRoot != ep1ExamRoot {
			t.Fatalf("height %d header ExamRoot=%s != ep1ExamRoot=%s", h, blk.Header.ExamRoot.Short(), ep1ExamRoot.Short())
		}
		if h == 11 && !blk.Header.ExamRoot.IsZero() {
			t.Fatalf("epoch 2 height 11 must reset ExamRoot to zero, got %s", blk.Header.ExamRoot.Short())
		}
	}
	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	t.Logf("CONSENSUS HEADER EXAMROOT ANCHORING + PARTITION DEFENSE VERIFIED: Ep1ExamRoot=%s", ep1ExamRoot.Short())
}
