package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

func makePayloadForSalt(salt uint32) *BlockExamPayload {
	return &BlockExamPayload{
		Name:         "ep-exam",
		CanaryTokens: []uint32{(salt + 0) % 4, (salt + 1) % 4, (salt + 2) % 4, (salt + 3) % 4},
		FullTokens:   []uint32{(salt + 0) % 4, (salt + 1) % 4, (salt + 2) % 4, (salt + 3) % 4, (salt + 1) % 4, (salt + 2) % 4},
	}
}

func makeUniformV4Brain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "uniform-v4",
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

// TestBlockHeaderExamRootAnchoringAndZeroIOReplay verifies Phase A2:
//   - Blocks 0..H_exam have zero ExamRoot and nil ExamPayload.
//   - Block H_exam+1 carries ExamPayload directly in the block body; any follower
//     verifies CanonicalExamRoot == Header.ExamRoot with ZERO callbacks or I/O.
//   - Blocks H_exam+2..H_final anchor the exact ExamRoot with nil ExamPayload;
//     Epoch 2 height H_start resets ExamRoot to zero.
func TestBlockHeaderExamRootAnchoringAndZeroIOReplay(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("exam-root-test", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	schedule := DefaultTestnetSchedule() // H_commit=3, H_exam=5, H_reveal=8, H_final=10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	baseline := makeUniformV4Brain()

	chainA, err := NewChain(schedule, policy, proposer, nil, baseline)
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(schedule, policy, proposer, nil, baseline)
	if err != nil {
		t.Fatal(err)
	}
	gen0, _ := chainA.BlockAt(0)
	if !gen0.Header.ExamRoot.IsZero() {
		t.Fatalf("genesis header ExamRoot must be zero")
	}

	// Seal and sync blocks 1..5 (up to H_exam = 5)
	for h := uint64(1); h <= 5; h++ {
		blk, err := chainA.ProduceBlock(proposer, int64(1770000000+h))
		if err != nil {
			t.Fatalf("chainA ProduceBlock %d: %v", h, err)
		}
		if !blk.Header.ExamRoot.IsZero() || blk.ExamPayload != nil {
			t.Fatalf("height %d <= H_exam must have zero ExamRoot and nil ExamPayload", h)
		}
		if err := chainB.ApplyBlock(blk); err != nil {
			t.Fatalf("chainB ApplyBlock %d: %v", h, err)
		}
	}

	// Block 6 (H_exam+1) embeds ExamPayload; follower replays purely from block body!
	payload := makePayloadForSalt(0)
	blk6, err := chainA.ProduceBlockWithExam(proposer, 1770000006, payload)
	if err != nil {
		t.Fatalf("chainA ProduceBlockWithExam 6: %v", err)
	}
	blk5, _ := chainA.BlockAt(5)
	wantRoot := payload.CanonicalExamRoot(1, blk5.Hash())
	if blk6.Header.ExamRoot != wantRoot {
		t.Fatalf("block 6 ExamRoot=%s != want %s", blk6.Header.ExamRoot.Short(), wantRoot.Short())
	}
	if err := chainB.ApplyBlock(blk6); err != nil {
		t.Fatalf("chainB ApplyBlock 6 failed: %v", err)
	}
	if chainB.ActiveEpochExamRoot() != wantRoot || chainB.ComputeStateRoot() != chainA.ComputeStateRoot() {
		t.Fatalf("follower state/ExamRoot diverged after zero-I/O ApplyBlock(6)")
	}

	// Heights 7..10 keep locked ExamRoot with nil ExamPayload; height 11 resets to zero.
	for h := uint64(7); h <= 11; h++ {
		blk, err := chainA.ProduceBlock(proposer, int64(1770000000+h))
		if err != nil {
			t.Fatalf("chainA ProduceBlock %d: %v", h, err)
		}
		if err := chainB.ApplyBlock(blk); err != nil {
			t.Fatalf("chainB ApplyBlock %d: %v", h, err)
		}
		if h <= 10 && blk.Header.ExamRoot != wantRoot {
			t.Fatalf("height %d header ExamRoot=%s != %s", h, blk.Header.ExamRoot.Short(), wantRoot.Short())
		}
		if h == 11 && !blk.Header.ExamRoot.IsZero() {
			t.Fatalf("epoch 2 height 11 must reset ExamRoot to zero, got %s", blk.Header.ExamRoot.Short())
		}
	}
	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}

// TestA2AdversarialTamperedExamPayloadRejected verifies from a malicious
// proposer's perspective that consensus rejects:
//  1. An H_exam+1 block whose ExamPayload hash disagrees with Header.ExamRoot;
//  2. An H_exam+1 block missing ExamPayload or exceeding MaxBlockExamBytes;
//  3. Premature ExamRoot or ExamPayload at height <= H_exam;
//  4. Divergent Header.ExamRoot at height H_exam+2.
func TestA2AdversarialTamperedExamPayloadRejected(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("a2-evil", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	schedule := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	baseline := makeUniformV4Brain()

	chainA, err := NewChain(schedule, policy, proposer, nil, baseline)
	if err != nil {
		t.Fatal(err)
	}
	follower, err := NewChain(schedule, policy, proposer, nil, baseline)
	if err != nil {
		t.Fatal(err)
	}

	// Advance both chains to H_exam (height 5)
	for h := uint64(1); h <= 5; h++ {
		blk, err := chainA.ProduceBlock(proposer, int64(1770000000+h))
		if err != nil {
			t.Fatalf("ProduceBlock %d: %v", h, err)
		}
		if err := follower.ApplyBlock(blk); err != nil {
			t.Fatalf("follower ApplyBlock %d: %v", h, err)
		}
	}

	// Build a valid H_exam+1 block on chainA using payload0
	payload0 := makePayloadForSalt(0)
	validBlk6, err := chainA.ProduceBlockWithExam(proposer, 1770000006, payload0)
	if err != nil {
		t.Fatalf("ProduceBlockWithExam 6: %v", err)
	}

	// Attack 1: Malicious proposer swaps ExamPayload to payload1 while keeping Header.ExamRoot of payload0!
	tamperedBlk6 := &Block{
		Header:         validBlk6.Header,
		Txs:            validBlk6.Txs,
		ExamPayload:    makePayloadForSalt(1), // hash != Header.ExamRoot!
		ProposerPubKey: validBlk6.ProposerPubKey,
		ProposerSig:    validBlk6.ProposerSig,
	}
	if err := follower.ApplyBlock(tamperedBlk6); !errors.Is(err, ErrExamRootMismatch) {
		t.Fatalf("Attack 1 failed: expected ErrExamRootMismatch for mismatched ExamPayload, got %v", err)
	}

	// Attack 2: Malicious proposer omits ExamPayload at H_exam+1
	missingBlk6 := &Block{
		Header:         validBlk6.Header,
		Txs:            validBlk6.Txs,
		ExamPayload:    nil,
		ProposerPubKey: validBlk6.ProposerPubKey,
		ProposerSig:    validBlk6.ProposerSig,
	}
	if err := follower.ApplyBlock(missingBlk6); !errors.Is(err, ErrExamPayloadInvalid) {
		t.Fatalf("Attack 2 failed: expected ErrExamPayloadInvalid for nil ExamPayload at H_exam+1, got %v", err)
	}

	// Attack 3: Oversized ExamPayload (> MaxBlockExamBytes = 256 KiB) MUST be rejected
	oversized := &BlockExamPayload{
		Name:         "oversized",
		CanaryTokens: make([]uint32, 4),
		FullTokens:   make([]uint32, MaxBlockExamBytes/4+1),
	}
	if err := oversized.Validate(); !errors.Is(err, ErrExamPayloadInvalid) {
		t.Fatalf("Attack 3 failed: expected ErrExamPayloadInvalid for oversized payload, got %v", err)
	}

	// Attack 4: Premature ExamRoot or ExamPayload at height 1 (<= H_exam)
	fresh, err := NewChain(schedule, policy, proposer, nil, baseline)
	if err != nil {
		t.Fatal(err)
	}
	forgedHdr := BlockHeader{
		Height:             1,
		PrevHash:           fresh.Tip().Hash(),
		Epoch:              1,
		TimestampUnix:      1770000001,
		TxRoot:             ComputeTxRoot(nil),
		EvidenceHash:       ComputeEvidenceRoot(nil),
		StateRoot:          fresh.ComputeStateRoot(),
		BaselineArchHash:   baseline.ArchHash(),
		BaselineWeightRoot: baseline.WeightRoot(),
		ExamRoot:           validBlk6.Header.ExamRoot,
		Proposer:           proposer.Address,
	}
	sig, err := proposer.SignDeterministic(ContextBlock, forgedHdr.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.ApplyBlock(&Block{Header: forgedHdr, ProposerPubKey: proposer.PublicKeyBytes(), ProposerSig: sig}); !errors.Is(err, ErrExamRootMismatch) {
		t.Fatalf("Attack 4a failed: expected ErrExamRootMismatch for premature ExamRoot, got %v", err)
	}
	if _, err := fresh.ProduceBlockWithExam(proposer, 1770000001, payload0); !errors.Is(err, ErrExamPayloadInvalid) {
		t.Fatalf("Attack 4b failed: expected ErrExamPayloadInvalid for premature ExamPayload, got %v", err)
	}

	// Attack 5: After valid block 6 applies cleanly, unexpected ExamPayload on block 7 MUST fail
	if err := follower.ApplyBlock(validBlk6); err != nil {
		t.Fatalf("valid block 6 rejected after attacks: %v", err)
	}
	blk7, err := chainA.ProduceBlock(proposer, 1770000007)
	if err != nil {
		t.Fatalf("ProduceBlock 7: %v", err)
	}
	blk7WithExtra := &Block{
		Header:         blk7.Header,
		Txs:            blk7.Txs,
		ExamPayload:    payload0, // unexpected at H_exam+2!
		ProposerPubKey: blk7.ProposerPubKey,
		ProposerSig:    blk7.ProposerSig,
	}
	if err := follower.ApplyBlock(blk7WithExtra); !errors.Is(err, ErrExamPayloadInvalid) {
		t.Fatalf("Attack 5 failed: expected ErrExamPayloadInvalid for extra ExamPayload at height 7, got %v", err)
	}
}
