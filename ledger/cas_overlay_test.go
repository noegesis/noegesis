package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// TestRejectedBlockRevealDoesNotPolluteCASStore verifies that when ApplyBlock
// rejects a candidate block containing a TxReveal (e.g. bad StateRoot), the
// dry-run overlay CASStore is discarded without leaking chunks into the live
// chain's CASStore, while an accepted block flushes its tensors cleanly.
func TestRejectedBlockRevealDoesNotPolluteCASStore(t *testing.T) {
	proposer := chainKey(t, "cas-overlay-proposer")
	minerKP := chainKey(t, "cas-overlay-miner")
	policy := protocol.InterimDevnetDesktopPolicy()
	schedule := DefaultTestnetSchedule()

	balances := map[ncrypto.Address]uint64{
		minerKP.Address: 500 * protocol.NoetsPerNOE,
	}

	producer, err := NewChain(schedule, policy, proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	if err := producer.EnableDAS(storage.NewCASStore(), 4); err != nil {
		t.Fatal(err)
	}
	victim, err := NewChain(schedule, policy, proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	if err := victim.EnableDAS(storage.NewCASStore(), 4); err != nil {
		t.Fatal(err)
	}

	// Build a distinct valid candidate brain (not equal to baseline).
	candBrain := &evalvm.Brain{
		Name: "Overlay-Candidate-Brain",
		Program: &evalvm.Program{
			VocabSize:    256,
			RegisterDims: []uint32{256},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				func() evalvm.WeightTensor {
					vals := make([]int32, 256*256)
					for i := range vals {
						vals[i] = int32((i*7 + 13) % 1024)
					}
					return evalvm.WeightTensor{
						Rows:   256,
						Cols:   256,
						Format: evalvm.TensorFormatDenseQ16,
						Values: vals,
					}
				}(),
			},
		},
	}

	nonceVal := ncrypto.DomainHash("cas-overlay-nonce", []byte("ep1"))
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  minerKP.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   candBrain.ArchHash(),
		WeightRoot: candBrain.WeightRoot(),
		Nonce:      nonceVal,
	})
	sc, err := ncrypto.SignCommitment(minerKP, policy.Tier.TierID, 1, policy.MinBondNoets, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	txCommit, err := NewCommitTx(minerKP, sc, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := producer.SubmitTx(txCommit); err != nil {
		t.Fatal(err)
	}

	// Advance heights 1..6 (Commit -> Delay -> Exam payload at H_exam+1 = 6).
	ts := int64(1770000010)
	for h := uint64(1); h <= 6; h++ {
		ts += 10
		var payload *BlockExamPayload
		if h == 6 {
			toks := make([]uint32, 1536)
			for i := range toks {
				toks[i] = uint32((i*31 + 5) % 256)
			}
			canary := &evalvm.Exam{Name: "overlay-canary", Tokens: toks[:192]}
			full := &evalvm.Exam{Name: "overlay-full", Tokens: toks}
			payload = ExamPayloadFromExams("ep1-overlay-exam", canary, full)
		}
		blk, err := producer.ProduceBlockWithExam(proposer, ts, payload)
		if err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
		if err := victim.ApplyBlock(blk); err != nil {
			t.Fatalf("victim apply block %d: %v", h, err)
		}
	}

	// Height 7 is in StageReveal: build a valid block containing TxReveal.
	fullEval, err := evalvm.Evaluate(candBrain, producer.ActiveEpochFullExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	canEval, err := evalvm.Evaluate(candBrain, producer.ActiveEpochCanaryExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	revealSub, err := protocol.SignReveal(
		minerKP,
		policy.Tier.TierID,
		1,
		candBrain,
		nonceVal,
		canEval.LossInt64,
		fullEval.LossInt64,
		fullEval.TraceRoot,
		fullEval.StepCheckpoints,
	)
	if err != nil {
		t.Fatal(err)
	}
	txReveal, err := NewRevealTx(minerKP, revealSub, 1_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := producer.SubmitTx(txReveal); err != nil {
		t.Fatal(err)
	}
	goodBlk7, err := producer.ProduceBlock(proposer, ts+10)
	if err != nil {
		t.Fatalf("produce reveal block 7: %v", err)
	}

	countBefore := victim.daStore.ChunkCount()
	bytesBefore := victim.daStore.TotalBytes()

	// Tamper StateRoot on block 7 and re-sign so TxReveal executes inside dry-run
	// before StateRoot check rejects the block!
	badBlk7 := *goodBlk7
	badBlk7.Header.StateRoot[0] ^= 0xff
	sig, err := proposer.SignDeterministic(ContextBlock, badBlk7.Header.Encode())
	if err != nil {
		t.Fatal(err)
	}
	badBlk7.ProposerSig = sig

	if err := victim.ApplyBlock(&badBlk7); !errors.Is(err, ErrStateRootMismatch) {
		t.Fatalf("expected ErrStateRootMismatch on tampered reveal block, got %v", err)
	}
	if victim.daStore.ChunkCount() != countBefore || victim.daStore.TotalBytes() != bytesBefore {
		t.Fatalf("rejected reveal block polluted live CASStore: chunks %d->%d bytes %d->%d",
			countBefore, victim.daStore.ChunkCount(), bytesBefore, victim.daStore.TotalBytes())
	}

	// Now apply the honest reveal block 7 -> overlay MUST flush into live CASStore!
	if err := victim.ApplyBlock(goodBlk7); err != nil {
		t.Fatalf("honest reveal block 7 failed: %v", err)
	}
	if victim.daStore.ChunkCount() != countBefore+1 || victim.daStore.TotalBytes() != bytesBefore+256*256*4 {
		t.Fatalf("accepted reveal block failed to flush overlay into live CASStore: chunks %d->%d bytes %d->%d",
			countBefore, victim.daStore.ChunkCount(), bytesBefore, victim.daStore.TotalBytes())
	}
}
