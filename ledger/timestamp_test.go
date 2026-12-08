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
			Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Values: make([]int32, 4)}},
		},
	}
	examProv := func(epoch uint64, seed ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		ex := &evalvm.Exam{Name: "a3", Tokens: []uint32{0, 1, 2, 3, 0, 1}}
		return ex, ex, nil
	}

	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), proposer, nil, genesisBrain, examProv)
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
	follower, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), proposer, nil, genesisBrain, examProv)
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
