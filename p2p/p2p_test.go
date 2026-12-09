package p2p

import (
	"errors"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

func p2pKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-test-key", []byte(label)))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func makeDeterministicExamPayload(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, error) {
	start := uint32(futureBlockHash[0] & 3)
	cToks := make([]uint32, 6)
	for i := range cToks {
		cToks[i] = (start + uint32(i)) & 3
	}
	fToks := make([]uint32, 17)
	for i := range fToks {
		fToks[i] = (start + uint32(i)) & 3
	}
	return &ledger.BlockExamPayload{
		Name:         "p2p-exam",
		CanaryTokens: cToks,
		FullTokens:   fToks,
	}, nil
}

func waitHeight(t *testing.T, node *PeerNode, target uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if node.Height() >= target {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("node %s timed out waiting for height %d (stuck at %d, rejected=%d)",
		node.ID, target, node.Height(), node.RejectedBlocks())
}

// TestThreeNodeTCPSyncAndIndependentReplay runs three independent full nodes
// over real local TCP sockets:
//   - Node A produces Blocks 1..10 spanning a full Epoch 1 (transfer, blind
//     commits, H_exam blockhash exam, .noe brain reveals, canary spam slash,
//     O(log T) bisection fraud challenge, and M0 -> M1 baseline ratchet).
//   - Node B live-syncs every block over TCP and independently replays SPEC-001.
//   - Node C joins late at height 0 after Block 10, dials Node B, catches up via
//     MsgGetBlocks, and independently reaches the exact same StateRoot & TipHash.
func TestThreeNodeTCPSyncAndIndependentReplay(t *testing.T) {
	schedule := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2

	proposer := p2pKey(t, "proposer")
	alice := p2pKey(t, "alice")
	mallory := p2pKey(t, "mallory")
	spammer := p2pKey(t, "spammer")
	bob := p2pKey(t, "verifier-bob")

	genesisBalances := map[ncrypto.Address]uint64{
		alice.Address:   1_000 * protocol.NoetsPerNOE,
		mallory.Address: 1_000 * protocol.NoetsPerNOE,
		spammer.Address: 1_000 * protocol.NoetsPerNOE,
		bob.Address:     1_000 * protocol.NoetsPerNOE,
	}

	newChain := func() *ledger.Chain {
		c, err := ledger.NewChain(schedule, policy, proposer, genesisBalances, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	nodeA := NewPeerNode("node-A", newChain())
	nodeA.BuildExamPayload = makeDeterministicExamPayload
	nodeB := NewPeerNode("node-B", newChain())
	if err := nodeA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeB.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	// Connect Node B -> Node A over real localhost TCP
	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatal(err)
	}

	const fee uint64 = 1_000
	m1 := testfixtures.NewBigramBrain()
	malloryBrain := testfixtures.NewGenesisUniformBrain()
	malloryBrain.Name = "Mallory-P2P-Fraud"
	spamBrain := testfixtures.NewSpamGarbageBrain()

	nAlice := ncrypto.DomainHash("p2p-n", []byte("alice"))
	nMallory := ncrypto.DomainHash("p2p-n", []byte("mallory"))
	nSpam := ncrypto.DomainHash("p2p-n", []byte("spam"))

	cAlice := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: alice.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: m1.ArchHash(), WeightRoot: m1.WeightRoot(), Nonce: nAlice,
	})
	cMallory := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: mallory.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: malloryBrain.ArchHash(), WeightRoot: malloryBrain.WeightRoot(), Nonce: nMallory,
	})
	cSpam := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: spammer.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: spamBrain.ArchHash(), WeightRoot: spamBrain.WeightRoot(), Nonce: nSpam,
	})

	scAlice, _ := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, policy.MinBondNoets, cAlice)
	scMallory, _ := ncrypto.SignCommitment(mallory, policy.Tier.TierID, 1, policy.MinBondNoets, cMallory)
	scSpam, _ := ncrypto.SignCommitment(spammer, policy.Tier.TierID, 1, policy.MinBondNoets, cSpam)

	// Block 1: Fast transfer + 3 blind commits
	txPay, _ := ledger.NewTransferTx(alice, bob.Address, 15*protocol.NoetsPerNOE, fee, 0)
	txC1, _ := ledger.NewCommitTx(alice, scAlice, fee, 1)
	txC2, _ := ledger.NewCommitTx(mallory, scMallory, fee, 0)
	txC3, _ := ledger.NewCommitTx(spammer, scSpam, fee, 0)
	for _, tx := range []*ledger.Tx{txPay, txC1, txC2, txC3} {
		if err := nodeA.Chain.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}

	// Seal & broadcast Blocks 1..6 (H_exam = 5, H_exam+1 = 6 embeds ExamPayload!)
	var examBlockHash ncrypto.Hash
	for h := int64(1); h <= 6; h++ {
		blk, err := nodeA.ProduceAndBroadcast(proposer, 2000+h)
		if err != nil {
			t.Fatalf("nodeA produce block %d: %v", h, err)
		}
		if h == 5 {
			examBlockHash = blk.Hash()
		}
	}

	// Build post-cutoff reveals (travels as canonical .noe binary over TCP!)
	epPayload, _ := makeDeterministicExamPayload(1, 0, examBlockHash)
	canary, full := epPayload.CanaryExam(), epPayload.FullExam()
	aCan, _ := evalvm.Evaluate(m1, canary, policy.Tier)
	aFull, _ := evalvm.Evaluate(m1, full, policy.Tier)
	revAlice, _ := protocol.SignReveal(alice, policy.Tier.TierID, 1, m1, nAlice, aCan.LossInt64, aFull.LossInt64, aFull.TraceRoot, aFull.StepCheckpoints)

	mCan, _ := evalvm.Evaluate(malloryBrain, canary, policy.Tier)
	mFull, _ := evalvm.Evaluate(malloryBrain, full, policy.Tier)
	forged := append([]ncrypto.Hash(nil), mFull.StepCheckpoints...)
	for i := 4; i < len(forged); i++ {
		forged[i][0] ^= 0xFF
	}
	revMallory, _ := protocol.SignReveal(mallory, policy.Tier.TierID, 1, malloryBrain, nMallory, mCan.LossInt64, 1_000, forged[len(forged)-1], forged)

	sCan, _ := evalvm.Evaluate(spamBrain, canary, policy.Tier)
	sFull, _ := evalvm.Evaluate(spamBrain, full, policy.Tier)
	revSpam, _ := protocol.SignReveal(spammer, policy.Tier.TierID, 1, spamBrain, nSpam, sCan.LossInt64, sFull.LossInt64, sFull.TraceRoot, sFull.StepCheckpoints)

	txR1, _ := ledger.NewRevealTx(alice, revAlice, fee, 2)
	txR2, _ := ledger.NewRevealTx(mallory, revMallory, fee, 1)
	txR3, _ := ledger.NewRevealTx(spammer, revSpam, fee, 1)
	for _, tx := range []*ledger.Tx{txR1, txR2, txR3} {
		if err := nodeA.Chain.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}

	// Seal & broadcast Blocks 7..8 (H_reveal = 8 -> Canary + Ranking)
	for h := int64(7); h <= 8; h++ {
		if _, err := nodeA.ProduceAndBroadcast(proposer, 2000+h); err != nil {
			t.Fatalf("nodeA produce block %d: %v", h, err)
		}
	}

	// Block 9: VerifierBob challenges Mallory via TxChallenge
	txCh, _ := ledger.NewChallengeTx(bob, 1, policy.Tier.TierID, fee, 0)
	if err := nodeA.Chain.SubmitTx(txCh); err != nil {
		t.Fatal(err)
	}
	for h := int64(9); h <= 10; h++ {
		if _, err := nodeA.ProduceAndBroadcast(proposer, 2000+h); err != nil {
			t.Fatalf("nodeA produce block %d: %v", h, err)
		}
	}

	// Wait for Node B to live-sync & independently replay through Height 10
	waitHeight(t, nodeB, 10)

	// Late-joining Node C starts at height 0, connects to Node B, catches up all 10 blocks!
	nodeC := NewPeerNode("node-C-late", newChain())
	if err := nodeC.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeC.Close()
	if err := nodeC.Connect(nodeB.Addr()); err != nil {
		t.Fatal(err)
	}
	waitHeight(t, nodeC, 10)

	// Assert bit-identical consensus across Node A, Node B, and Node C
	tipA := nodeA.Chain.Tip()
	for _, peer := range []*PeerNode{nodeB, nodeC} {
		peer.chainMu.RLock()
		tipP := peer.Chain.Tip()
		if tipP.Hash() != tipA.Hash() {
			t.Fatalf("%s tip hash mismatch: %s != %s", peer.ID, tipP.Hash().Short(), tipA.Hash().Short())
		}
		if tipP.Header.StateRoot != tipA.Header.StateRoot {
			t.Fatalf("%s StateRoot mismatch: %s != %s", peer.ID, tipP.Header.StateRoot.Short(), tipA.Header.StateRoot.Short())
		}
		if peer.Chain.ActiveEpochBaseline().ArchHash() != m1.ArchHash() {
			t.Fatalf("%s did not ratchet to M1-Bigram-Linear", peer.ID)
		}
		if peer.Chain.CirculatingSupply() != nodeA.Chain.CirculatingSupply() {
			t.Fatalf("%s circulating supply mismatch", peer.ID)
		}
		if err := peer.Chain.VerifyChain(); err != nil {
			t.Fatalf("%s VerifyChain failed: %v", peer.ID, err)
		}
		peer.chainMu.RUnlock()
	}

	t.Logf("3-NODE TCP CONSENSUS VERIFIED: Height=10 Tip=%s StateRoot=%s Baseline=%s Circulating=%.4f NOE",
		tipA.Hash().Short(), tipA.Header.StateRoot.Short(),
		nodeC.Chain.ActiveEpochBaseline().Name,
		float64(nodeC.Chain.CirculatingSupply())/float64(protocol.NoetsPerNOE))
}

func TestByzantineForgedStateRootRejectedOverTCP(t *testing.T) {
	schedule := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	proposer := p2pKey(t, "byz-proposer")
	alice := p2pKey(t, "byz-alice")
	genesisBalances := map[ncrypto.Address]uint64{
		alice.Address: 1_000 * protocol.NoetsPerNOE,
	}

	cA, _ := ledger.NewChain(schedule, policy, proposer, genesisBalances, testfixtures.NewGenesisUniformBrain())
	cB, _ := ledger.NewChain(schedule, policy, proposer, genesisBalances, testfixtures.NewGenesisUniformBrain())

	nodeA := NewPeerNode("rogue-A", cA)
	nodeB := NewPeerNode("honest-B", cB)
	if err := nodeA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeB.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()
	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	// Rogue Node A crafts a block with a forged StateRoot (signed validly by proposer!)
	forgedHeader := ledger.BlockHeader{
		Height:             1,
		PrevHash:           cA.Tip().Hash(),
		Epoch:              1,
		TimestampUnix:      3001,
		TxRoot:             ledger.ComputeTxRoot(nil),
		StateRoot:          ncrypto.DomainHash("forged", []byte("fake-mint-1-million-noe")),
		BaselineArchHash:   cA.ActiveEpochBaseline().ArchHash(),
		BaselineWeightRoot: cA.ActiveEpochBaseline().WeightRoot(),
		Proposer:           proposer.Address,
	}
	sig, err := proposer.SignDeterministic(ledger.ContextBlock, forgedHeader.Encode())
	if err != nil {
		t.Fatal(err)
	}
	rogueBlk := &ledger.Block{
		Header:         forgedHeader,
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}

	nodeA.BroadcastBlock(rogueBlk, nil)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if nodeB.RejectedBlocks() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if nodeB.RejectedBlocks() == 0 {
		t.Fatalf("expected honest Node B to reject forged StateRoot block")
	}
	if nodeB.Height() != 0 {
		t.Fatalf("honest Node B must remain at height 0 after rejecting Byzantine block, got %d", nodeB.Height())
	}
}

// TestCrossGenerationDeltaChunkSyncOverTCP proves that a peer already holding
// Gen 1 downloads ONLY the newly modified/added delta tensor chunks of Gen 2
// over real TCP, verifying every chunk against the 32-byte on-chain roots.
func TestCrossGenerationDeltaChunkSyncOverTCP(t *testing.T) {
	corpus := []byte("Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence. Proof of Intelligence replaces thermodynamic PoW with verifiable negentropy.\n")
	for len(corpus) < 2048 {
		corpus = append(corpus, corpus...)
	}

	gen1 := miner.TrainByteBigram("DeltaGen1-Bigram", corpus, 1.5)
	cfg := miner.DefaultRecurrentConfig()
	cfg.StateDim = 16
	cfg.Epochs = 1
	cfg.MaxTrainPos = 1024
	gen2 := miner.TrainByteRecurrentResidual("DeltaGen2-Recurrent", corpus, cfg)

	schedule := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	policy.Tier = evalvm.TierDesktop()
	proposer := p2pKey(t, "delta-proposer")
	alice := p2pKey(t, "delta-alice")

	// Seed Node A with Gen 2 active inside its CASStore
	chainA, err := ledger.NewChain(
		schedule, policy, proposer,
		map[ncrypto.Address]uint64{alice.Address: 1_000 * protocol.NoetsPerNOE},
		gen2,
	)
	if err != nil {
		t.Fatal(err)
	}
	storeA := storage.NewCASStore()
	if err := chainA.EnableDAS(storeA, 4); err != nil {
		t.Fatal(err)
	}

	nodeA := NewPeerNode("seeder-A", chainA)
	if err := nodeA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()

	// Peer B already has Gen 1 cached in its local CASStore (256 KiB shared bigram layer)
	storeB := storage.NewCASStore()
	if _, _, err := storeB.PutBrain(gen1); err != nil {
		t.Fatal(err)
	}

	// Zero-trust protection: mismatched on-chain root must be rejected immediately!
	fakeRoot := ncrypto.DomainHash("wrong-root", []byte("evil"))
	if _, _, err := SyncBaselineDelta(nodeA.Addr(), storeB, gen2.ArchHash(), fakeRoot); !errors.Is(err, storage.ErrManifestMismatch) {
		t.Fatalf("expected ErrManifestMismatch for wrong WeightRoot, got %v", err)
	}

	// Honest delta sync against the trusted 32-byte on-chain roots
	synced, stats, err := SyncBaselineDelta(nodeA.Addr(), storeB, gen2.ArchHash(), gen2.WeightRoot())
	if err != nil {
		t.Fatalf("SyncBaselineDelta failed: %v", err)
	}
	if synced.ArchHash() != gen2.ArchHash() || synced.WeightRoot() != gen2.WeightRoot() {
		t.Fatalf("synced brain hashes mismatch expected Gen 2 roots")
	}
	if stats.ReusedLocalChunks < 1 || stats.SavedBytes < 256*1024 {
		t.Fatalf("expected >= 256 KiB saved by reusing Gen 1 base tensor, got %+v", stats)
	}
	if stats.TransferredWeightBytes >= stats.TotalWeightBytes/2 {
		t.Fatalf("expected delta transfer < 50%% of full brain size, got transferred=%d total=%d",
			stats.TransferredWeightBytes, stats.TotalWeightBytes)
	}

	t.Logf("P2P DELTA SYNC VERIFIED: Reused=%d/%d chunks | Transferred=%d KiB vs Full=%d KiB | Bandwidth Saved=%d KiB (%.1f%%)",
		stats.ReusedLocalChunks, stats.TotalChunks,
		stats.TransferredWeightBytes/1024, stats.TotalWeightBytes/1024,
		stats.SavedBytes/1024, 100.0*float64(stats.SavedBytes)/float64(stats.TotalWeightBytes))
}
