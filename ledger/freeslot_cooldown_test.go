package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// TestFreeSlotFraudCooldownEnforcedAndCommitted verifies P2 #4:
// A zero-bond free-slot miner who falsifies ClaimedFullLoss to grab rank #1
// (forcing Stage 7 full re-verification) is caught, mints 0 NOE, and is banned
// from zero-bond TxBootstrapCommit slots for FreeSlotFraudCooldownEpochs (8)
// epochs, with the ban map committed into StateRoot and preserved identically
// across follower replay and VerifyChain().
func TestFreeSlotFraudCooldownEnforcedAndCommitted(t *testing.T) {
	proposer := chainKey(t, "fs-proposer")
	liar := chainKey(t, "fs-liar")

	sched := DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy()
	pol.SignificanceBatchBytes = 4
	pol.SignificanceMinBatches = 2

	baseBrain := makeA8Brain()
	chainA, err := NewChain(sched, pol, proposer, nil, baseBrain)
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := NewChain(sched, pol, proposer, nil, baseBrain)
	if err != nil {
		t.Fatal(err)
	}
	chainA.BootstrapDifficultyBits = 4
	chainB.BootstrapDifficultyBits = 4

	exam := makeA8ExamPayload()
	canaryExam := &evalvm.Exam{Name: exam.Name + "-canary", Tokens: exam.CanaryTokens}
	fullExam := &evalvm.Exam{Name: exam.Name, Tokens: exam.FullTokens}

	// Epoch 1: liar uses a 0-bond free slot and submits an honest canary loss
	// paired with a FALSIFIED ClaimedFullLoss (0 micro-nats) to force Stage 7 re-verify.
	nonce1 := ncrypto.DomainHash("fs-nonce", []byte("ep1"))
	cHash1 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  liar.Address,
		Tier:       pol.Tier.TierID,
		Epoch:      1,
		ArchHash:   baseBrain.ArchHash(),
		WeightRoot: baseBrain.WeightRoot(),
		Nonce:      nonce1,
	})
	sc1, err := ncrypto.SignCommitment(liar, pol.Tier.TierID, 1, 0, cHash1)
	if err != nil {
		t.Fatal(err)
	}
	tkt1 := protocol.MineGenesisTicket(liar.Address, 1, pol.Tier.TierID, cHash1, 4)
	bootTx1, err := NewBootstrapCommitTx(liar, sc1, &tkt1, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainA.SubmitTx(bootTx1); err != nil {
		t.Fatalf("submit ep1 bootstrap commit: %v", err)
	}

	_, _, hExam1, _, hFinal1 := sched.Bounds(1)
	for h := uint64(1); h <= hFinal1; h++ {
		if h == hExam1+2 {
			cRes, err := evalvm.Evaluate(baseBrain, canaryExam, pol.Tier)
			if err != nil {
				t.Fatal(err)
			}
			fRes, err := evalvm.Evaluate(baseBrain, fullExam, pol.Tier)
			if err != nil {
				t.Fatal(err)
			}
			// Honest canary loss so it passes Stage 4, but FALSIFIED full loss = 1 micro-nat!
			rev, err := protocol.SignReveal(liar, pol.Tier.TierID, 1, baseBrain, nonce1, cRes.LossInt64, 1, fRes.TraceRoot, fRes.StepCheckpoints)
			if err != nil {
				t.Fatal(err)
			}
			revTx, err := NewRevealTx(liar, rev, 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := chainA.SubmitTx(revTx); err != nil {
				t.Fatalf("submit ep1 reveal: %v", err)
			}
		}
		var blk *Block
		if h == hExam1+1 {
			blk, err = chainA.ProduceBlockWithExam(proposer, int64(1770000000+h), exam)
		} else {
			blk, err = chainA.ProduceBlock(proposer, int64(1770000000+h))
		}
		if err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		if err := chainB.ApplyBlock(blk); err != nil {
			t.Fatalf("chainB block %d: %v", h, err)
		}
	}

	// Verify liar minted 0 NOE and is now banned through Epoch 1 + 8 = 9 on both chains.
	if chainA.Ledger.TotalMinted != 0 {
		t.Fatalf("fraudulent free-slot miner minted %d NOE", chainA.Ledger.TotalMinted)
	}
	wantBanUntil := uint64(1) + protocol.FreeSlotFraudCooldownEpochs
	if got := chainA.FreeSlotBanUntilEpoch[liar.Address]; got != wantBanUntil {
		t.Fatalf("FreeSlotBanUntilEpoch = %d, want %d", got, wantBanUntil)
	}
	if chainA.ComputeStateRoot() != chainB.ComputeStateRoot() {
		t.Fatalf("follower StateRoot mismatch after free-slot fraud ban")
	}

	// Epoch 2: liar tries to abuse another free slot during cooldown -> MUST be rejected with ErrFreeSlotBanned!
	nonce2 := ncrypto.DomainHash("fs-nonce", []byte("ep2"))
	cHash2 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  liar.Address,
		Tier:       pol.Tier.TierID,
		Epoch:      2,
		ArchHash:   baseBrain.ArchHash(),
		WeightRoot: baseBrain.WeightRoot(),
		Nonce:      nonce2,
	})
	sc2, err := ncrypto.SignCommitment(liar, pol.Tier.TierID, 2, 0, cHash2)
	if err != nil {
		t.Fatal(err)
	}
	tkt2 := protocol.MineGenesisTicket(liar.Address, 2, pol.Tier.TierID, cHash2, 4)
	bootTx2, err := NewBootstrapCommitTx(liar, sc2, &tkt2, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	_, hC2, hE2, hR2, hF2 := sched.Bounds(2)
	dry := chainA.CloneForProposal()
	if err := dry.applyTx(bootTx2, proposer.Address, hFinal1+1, hC2, hE2, hR2, hF2); !errors.Is(err, ErrFreeSlotBanned) {
		t.Fatalf("banned free-slot address must be rejected with ErrFreeSlotBanned, got %v", err)
	}

	if err := chainA.VerifyChain(); err != nil {
		t.Fatalf("chainA VerifyChain: %v", err)
	}
	if err := chainB.VerifyChain(); err != nil {
		t.Fatalf("chainB VerifyChain: %v", err)
	}
}
