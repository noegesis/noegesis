package ledger

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func chainKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := ncrypto.DomainHash("ledger-test-key", []byte(label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestDecoupledFastAndSlowLayerChain(t *testing.T) {
	schedule := DefaultTestnetSchedule() // 10 blocks/epoch: commit 1..3, exam 5, reveal 6..8, challenge 9..10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2

	proposer := chainKey(t, "proposer")
	alice := chainKey(t, "alice")
	mallory := chainKey(t, "mallory")
	spammer := chainKey(t, "spammer")
	verifierBob := chainKey(t, "verifier-bob")
	agentPayee := chainKey(t, "agent-payee")

	genesisBalances := map[ncrypto.Address]uint64{
		alice.Address:       1_000 * protocol.NoetsPerNOE,
		mallory.Address:     1_000 * protocol.NoetsPerNOE,
		spammer.Address:     1_000 * protocol.NoetsPerNOE,
		verifierBob.Address: 1_000 * protocol.NoetsPerNOE,
	}

	examCanary := &evalvm.Exam{Name: "post-cutoff-canary", Tokens: []uint32{0, 1, 2, 3, 0, 1}}
	examFull := &evalvm.Exam{Name: "post-cutoff-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0}}
	examPayload := ExamPayloadFromExams("post-cutoff", examCanary, examFull)

	chain, err := NewChain(schedule, policy, proposer, genesisBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	const baseFee uint64 = 1_000 // 1,000 noets burned per tx

	// -------------------------------------------------------------------------
	// EPOCH 1 (Blocks 1..10)
	// -------------------------------------------------------------------------
	m1 := testfixtures.NewBigramBrain()
	malloryBrain := testfixtures.NewGenesisUniformBrain()
	malloryBrain.Name = "Mallory-Fraud-Chain"
	spamBrain := testfixtures.NewSpamGarbageBrain()

	nonceAlice := ncrypto.DomainHash("n", []byte("alice-ep1"))
	nonceMallory := ncrypto.DomainHash("n", []byte("mallory-ep1"))
	nonceSpam := ncrypto.DomainHash("n", []byte("spam-ep1"))

	cAlice := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: alice.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: m1.ArchHash(), WeightRoot: m1.WeightRoot(), Nonce: nonceAlice,
	})
	cMallory := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: mallory.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: malloryBrain.ArchHash(), WeightRoot: malloryBrain.WeightRoot(), Nonce: nonceMallory,
	})
	cSpam := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: spammer.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: spamBrain.ArchHash(), WeightRoot: spamBrain.WeightRoot(), Nonce: nonceSpam,
	})

	scAlice, _ := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, policy.MinBondNoets, cAlice)
	scMallory, _ := ncrypto.SignCommitment(mallory, policy.Tier.TierID, 1, policy.MinBondNoets, cMallory)
	scSpam, _ := ncrypto.SignCommitment(spammer, policy.Tier.TierID, 1, policy.MinBondNoets, cSpam)

	// Block 1 (Commit window): Anchor commitments AND execute a fast-layer micropayment in the same block!
	txC1, _ := NewCommitTx(alice, scAlice, baseFee, chain.NextNonce(alice.Address))
	txPay1, _ := NewTransferTx(alice, agentPayee.Address, 25*protocol.NoetsPerNOE, baseFee, chain.NextNonce(alice.Address)+1)
	txC2, _ := NewCommitTx(mallory, scMallory, baseFee, chain.NextNonce(mallory.Address))
	txC3, _ := NewCommitTx(spammer, scSpam, baseFee, chain.NextNonce(spammer.Address))

	for _, tx := range []*Tx{txC1, txPay1, txC2, txC3} {
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatalf("submit block 1 tx: %v", err)
		}
	}
	blk1, err := chain.ProduceBlock(proposer, 1001)
	if err != nil {
		t.Fatal(err)
	}
	if len(blk1.Txs) != 4 {
		t.Fatalf("expected 4 txs included in block 1, got %d", len(blk1.Txs))
	}
	if chain.BalanceOf(agentPayee.Address) != 25*protocol.NoetsPerNOE {
		t.Fatalf("fast-layer micropayment did not clear in 1 block")
	}

	// Replay attack check: re-submitting txPay1 (stale nonce) must be dropped!
	_ = chain.SubmitTx(txPay1)
	blk2, err := chain.ProduceBlock(proposer, 1002)
	if err != nil {
		t.Fatal(err)
	}
	if len(blk2.Txs) != 0 {
		t.Fatalf("replayed tx with stale nonce MUST be dropped, got %d txs", len(blk2.Txs))
	}

	// Block 3 (H_commit), Block 4 (delay 1), Block 5 (H_exam = H_commit + 2)
	var hExamHash ncrypto.Hash
	for h := uint64(3); h <= 5; h++ {
		blk, err := chain.ProduceBlock(proposer, int64(1000+h))
		if err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
		if h == 5 {
			hExamHash = blk.Hash()
		}
	}

	// Late commit attempt at Block 6 (after H_commit=3) MUST be rejected!
	lateCommitTx, _ := NewCommitTx(verifierBob, scAlice, baseFee, chain.NextNonce(verifierBob.Address))
	if err := chain.SubmitTx(lateCommitTx); err == nil {
		t.Fatalf("expected commit with mismatched sender to fail VerifyTx")
	}

	// Block 6 (H_exam+1): Proposer embeds ExamPayload into Block 6 body; consensus
	// locks FutureBlockHash == blockhash(H_exam) with zero callbacks/I/O.
	blk6, err := chain.ProduceBlockWithExam(proposer, 1006, examPayload)
	if err != nil {
		t.Fatalf("produce block 6 (H_exam+1): %v", err)
	}
	if chain.ActiveEpochFutureBlockHash() != hExamHash {
		t.Fatalf("Arrow of Time violated: FutureBlockHash != blockhash(H_exam)")
	}
	if blk6.Header.ExamRoot != examPayload.CanonicalExamRoot(1, hExamHash) {
		t.Fatalf("Block 6 Header.ExamRoot mismatch")
	}

	// Block 7..8 (Reveal window): Alice, Mallory (forged claim), Spammer reveal
	aCan, _ := evalvm.Evaluate(m1, examCanary, policy.Tier)
	aFull, _ := evalvm.Evaluate(m1, examFull, policy.Tier)
	revAlice, _ := protocol.SignReveal(alice, policy.Tier.TierID, 1, m1, nonceAlice, aCan.LossInt64, aFull.LossInt64, aFull.TraceRoot, aFull.StepCheckpoints)

	mCan, _ := evalvm.Evaluate(malloryBrain, examCanary, policy.Tier)
	mFull, _ := evalvm.Evaluate(malloryBrain, examFull, policy.Tier)
	forgedSteps := append([]ncrypto.Hash(nil), mFull.StepCheckpoints...)
	for i := 7; i < len(forgedSteps); i++ {
		forgedSteps[i][0] ^= 0x55
	}
	revMallory, _ := protocol.SignReveal(mallory, policy.Tier.TierID, 1, malloryBrain, nonceMallory, mCan.LossInt64, 2_000, forgedSteps[len(forgedSteps)-1], forgedSteps)

	sCan, _ := evalvm.Evaluate(spamBrain, examCanary, policy.Tier)
	sFull, _ := evalvm.Evaluate(spamBrain, examFull, policy.Tier)
	revSpam, _ := protocol.SignReveal(spammer, policy.Tier.TierID, 1, spamBrain, nonceSpam, sCan.LossInt64, sFull.LossInt64, sFull.TraceRoot, sFull.StepCheckpoints)

	txR1, _ := NewRevealTx(alice, revAlice, baseFee, chain.NextNonce(alice.Address))
	txR2, _ := NewRevealTx(mallory, revMallory, baseFee, chain.NextNonce(mallory.Address))
	txR3, _ := NewRevealTx(spammer, revSpam, baseFee, chain.NextNonce(spammer.Address))
	for _, tx := range []*Tx{txR1, txR2, txR3} {
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatalf("submit reveal tx: %v", err)
		}
	}

	// Produce blocks 7, 8 (at H_reveal=8, Canary & Ranking execute automatically!)
	for h := uint64(7); h <= 8; h++ {
		if _, err := chain.ProduceBlock(proposer, int64(1000+h)); err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
	}
	if chain.activeEpoch.ProvisionalWinner() == nil || chain.activeEpoch.ProvisionalWinner().Commitment.MinerAddr != mallory.Address {
		t.Fatalf("expected Mallory as optimistic provisional winner at H_reveal=8 before challenge")
	}

	// Block 9 (Challenge window): VerifierBob submits TxChallenge catching Mallory!
	txCh, _ := NewChallengeTx(verifierBob, 1, policy.Tier.TierID, baseFee, chain.NextNonce(verifierBob.Address))
	if err := chain.SubmitTx(txCh); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.ProduceBlock(proposer, 1009); err != nil {
		t.Fatal(err)
	}
	if chain.activeEpoch.ProvisionalWinner() == nil || chain.activeEpoch.ProvisionalWinner().Commitment.MinerAddr != alice.Address {
		t.Fatalf("expected Alice promoted to ProvisionalWinner after TxChallenge at height 9")
	}

	// Block 10 (H_final): Ratchet & Mint executes automatically, Epoch 2 starts with M1 baseline!
	blk10, err := chain.ProduceBlock(proposer, 1010)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.epochHistory) != 1 {
		t.Fatalf("expected 1 finalized epoch at height 10, got %d", len(chain.epochHistory))
	}
	ep1Sum := chain.epochHistory[0]
	if !ep1Sum.Breakthrough || !ep1Sum.Ratcheted || *ep1Sum.WinnerAddr != alice.Address || ep1Sum.MintedNoets == 0 {
		t.Fatalf("unexpected Epoch 1 summary: %+v", ep1Sum)
	}
	if blk10.Header.BaselineArchHash != m1.ArchHash() {
		t.Fatalf("block 10 header must commit to newly ratcheted M1 ArchHash")
	}
	if chain.ActiveEpochNumber() != 2 {
		t.Fatalf("expected active epoch 2 after height 10, got %d", chain.ActiveEpochNumber())
	}

	// -------------------------------------------------------------------------
	// EPOCH 2 (Blocks 11..20): Stagnation Epoch + Fast Layer Deflationary Transfers
	// -------------------------------------------------------------------------
	supplyBeforeEp2 := chain.CirculatingSupply()
	txPay2, _ := NewTransferTx(alice, agentPayee.Address, 10*protocol.NoetsPerNOE, baseFee, chain.NextNonce(alice.Address))
	if err := chain.SubmitTx(txPay2); err != nil {
		t.Fatal(err)
	}
	for h := uint64(11); h <= 20; h++ {
		var epPayload *BlockExamPayload
		if h == 16 { // Epoch 2 H_exam+1 = 15 + 1 = 16
			epPayload = examPayload
		}
		if _, err := chain.ProduceBlockWithExam(proposer, int64(1000+h), epPayload); err != nil {
			t.Fatalf("produce block %d: %v", h, err)
		}
	}
	if len(chain.epochHistory) != 2 {
		t.Fatalf("expected 2 finalized epochs at height 20, got %d", len(chain.epochHistory))
	}
	ep2Sum := chain.epochHistory[1]
	if ep2Sum.Breakthrough || ep2Sum.MintedNoets != 0 {
		t.Fatalf("Epoch 2 stagnation must mint 0 NOE, got %+v", ep2Sum)
	}
	if chain.CirculatingSupply() >= supplyBeforeEp2 {
		t.Fatalf("expected net deflation during stagnant epoch from burned base fee")
	}

	// Full cryptographic chain & ledger verification from Genesis to Height 20
	if err := chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}
