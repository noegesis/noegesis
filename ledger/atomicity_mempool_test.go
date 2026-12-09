package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// TestNewbiePoC_RejectedBlockMutatesState is the permanent regression test for
// P0 #1: a block with a bad StateRoot (or any mid-block failure) MUST be
// rejected atomically with ZERO mutation to balances, nonces, StateRoot, or
// height.
func TestNewbiePoC_RejectedBlockMutatesState(t *testing.T) {
	proposer := chainKey(t, "poc1-proposer")
	alice := chainKey(t, "poc1-alice")
	bob := chainKey(t, "poc1-bob")

	balances := map[ncrypto.Address]uint64{
		alice.Address: 100_000_000_000,
	}
	schedule := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())

	producer, err := NewChain(schedule, policy, proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	victim, err := NewChain(schedule, policy, proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	rootBefore := victim.ComputeStateRoot()
	aliceBefore := victim.BalanceOf(alice.Address)
	bobBefore := victim.BalanceOf(bob.Address)
	nonceBefore := victim.NextNonce(alice.Address)

	tx, err := NewTransferTx(alice, bob.Address, 1_000_000_000, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := producer.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	blk, err := producer.ProduceBlock(proposer, 1770000001)
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt StateRoot and re-sign with proposer key so every check BEFORE
	// StateRoot comparison (including applyTx!) executes.
	badBlk := *blk
	badBlk.Header.StateRoot[0] ^= 0xff
	sig, err := proposer.SignDeterministic(ContextBlock, badBlk.Header.Encode())
	if err != nil {
		t.Fatal(err)
	}
	badBlk.ProposerSig = sig

	if err := victim.ApplyBlock(&badBlk); !errors.Is(err, ErrStateRootMismatch) {
		t.Fatalf("expected ErrStateRootMismatch, got %v", err)
	}
	if victim.Height() != 0 {
		t.Fatalf("victim height mutated to %d, want 0", victim.Height())
	}
	if victim.ComputeStateRoot() != rootBefore {
		t.Fatalf("victim StateRoot mutated after rejected block: got %s, want %s", victim.ComputeStateRoot().Short(), rootBefore.Short())
	}
	if victim.BalanceOf(alice.Address) != aliceBefore || victim.BalanceOf(bob.Address) != bobBefore || victim.NextNonce(alice.Address) != nonceBefore {
		t.Fatalf("victim ledger mutated by rejected block: alice=%d bob=%d nonce=%d",
			victim.BalanceOf(alice.Address), victim.BalanceOf(bob.Address), victim.NextNonce(alice.Address))
	}
}

// TestNewbiePoC_AnyoneCanProposeWithoutBFT is the permanent regression test for
// P0 #2: when Validators == nil (non-BFT single-proposer mode), ApplyBlock and
// ProduceBlock MUST reject blocks signed by any key other than the authorized
// genesis proposer.
func TestNewbiePoC_AnyoneCanProposeWithoutBFT(t *testing.T) {
	proposer := chainKey(t, "poc2-genesis-proposer")
	attacker := chainKey(t, "poc2-random-attacker")

	balances := map[ncrypto.Address]uint64{
		proposer.Address: 100 * protocol.NoetsPerNOE,
	}
	victim, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	rootBefore := victim.ComputeStateRoot()

	// Construct a syntactically valid Block #1 signed by an unauthorized random key.
	hdr := BlockHeader{
		Height:             1,
		PrevHash:           victim.Tip().Hash(),
		Epoch:              1,
		TimestampUnix:      1770000001,
		TxRoot:             ComputeTxRoot(nil),
		EvidenceHash:       ComputeEvidenceRoot(nil),
		StateRoot:          victim.ComputeStateRoot(),
		BaselineArchHash:   victim.ActiveEpochBaseline().ArchHash(),
		BaselineWeightRoot: victim.ActiveEpochBaseline().WeightRoot(),
		Proposer:           attacker.Address,
	}
	sig, err := attacker.SignDeterministic(ContextBlock, hdr.Encode())
	if err != nil {
		t.Fatal(err)
	}
	rogueBlk := &Block{
		Header:         hdr,
		ProposerPubKey: attacker.PublicKeyBytes(),
		ProposerSig:    sig,
	}

	if err := victim.ApplyBlock(rogueBlk); !errors.Is(err, ErrUnexpectedProposer) {
		t.Fatalf("expected ErrUnexpectedProposer for rogue non-BFT block, got %v", err)
	}
	if victim.Height() != 0 || victim.ComputeStateRoot() != rootBefore {
		t.Fatalf("rogue non-BFT block mutated chain: height=%d", victim.Height())
	}
	if _, err := victim.ProduceBlock(attacker, 1770000001); !errors.Is(err, ErrUnexpectedProposer) {
		t.Fatalf("expected ProduceBlock with unauthorized key to fail with ErrUnexpectedProposer, got %v", err)
	}
}

// TestNewbiePoC_OutOfOrderNonceDropped is the permanent regression test for
// P1 #4: transactions arriving out-of-order (nonce=1 before nonce=0) MUST be
// sorted deterministically by (sender, nonce) and executed in order, and future
// nonces awaiting an earlier tx MUST stay in the mempool instead of being dropped.
func TestNewbiePoC_OutOfOrderNonceDropped(t *testing.T) {
	proposer := chainKey(t, "poc3-proposer")
	alice := chainKey(t, "poc3-alice")
	bob := chainKey(t, "poc3-bob")

	balances := map[ncrypto.Address]uint64{
		alice.Address: 100 * protocol.NoetsPerNOE,
	}
	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	tx0, err := NewTransferTx(alice, bob.Address, 1*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx1, err := NewTransferTx(alice, bob.Address, 2*protocol.NoetsPerNOE, 1_000, 1)
	if err != nil {
		t.Fatal(err)
	}

	// Case A: nonce=1 arrives BEFORE nonce=0; Block #1 produced while only nonce=1 is in pool.
	// nonce=1 MUST be retained in mempool (not silently dropped).
	if err := chain.SubmitTx(tx1); err != nil {
		t.Fatalf("submit future nonce=1: %v", err)
	}
	blk1, err := chain.ProduceBlock(proposer, 1770000001)
	if err != nil {
		t.Fatalf("produce block 1: %v", err)
	}
	if len(blk1.Txs) != 0 {
		t.Fatalf("block 1 should have 0 txs while waiting for nonce=0, got %d", len(blk1.Txs))
	}
	if mp := chain.MempoolSnapshot(); len(mp) != 1 || mp[0].ID() != tx1.ID() {
		t.Fatalf("expected future nonce=1 to remain in mempool, got %d txs", len(mp))
	}

	// Now nonce=0 arrives after nonce=1; Block #2 MUST sort and include BOTH tx0 then tx1!
	if err := chain.SubmitTx(tx0); err != nil {
		t.Fatalf("submit nonce=0: %v", err)
	}
	blk2, err := chain.ProduceBlock(proposer, 1770000002)
	if err != nil {
		t.Fatalf("produce block 2: %v", err)
	}
	if len(blk2.Txs) != 2 || blk2.Txs[0].Nonce != 0 || blk2.Txs[1].Nonce != 1 {
		t.Fatalf("expected Block #2 to execute [nonce=0, nonce=1], got %d txs", len(blk2.Txs))
	}
	if chain.NextNonce(alice.Address) != 2 || chain.BalanceOf(bob.Address) != 3*protocol.NoetsPerNOE {
		t.Fatalf("unexpected post-block state: nonce=%d bob=%d", chain.NextNonce(alice.Address), chain.BalanceOf(bob.Address))
	}
	if chain.MempoolCount() != 0 {
		t.Fatalf("expected empty mempool after both txs included, got %d", chain.MempoolCount())
	}
}

// TestAdversarialBFTValidQCWithMidBlockFailingTxAtomic verifies that even under
// BFT mode with a valid 2/3+ QuorumCertificate, a block containing a valid tx #0
// followed by an invalid tx #1 is rejected atomically with zero state mutation.
func TestAdversarialBFTValidQCWithMidBlockFailingTxAtomic(t *testing.T) {
	v0 := chainKey(t, "bft-atom-0")
	v1 := chainKey(t, "bft-atom-1")
	v2 := chainKey(t, "bft-atom-2")
	alice := chainKey(t, "bft-atom-alice")
	bob := chainKey(t, "bft-atom-bob")
	kps := []*ncrypto.KeyPair{v0, v1, v2}
	kpByAddr := map[ncrypto.Address]*ncrypto.KeyPair{v0.Address: v0, v1.Address: v1, v2.Address: v2}
	vs, err := NewValidatorSet([]Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100},
		{Address: v1.Address, PubKey: v1.PublicKeyBytes(), VotingPower: 100},
		{Address: v2.Address, PubKey: v2.PublicKeyBytes(), VotingPower: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	balances := map[ncrypto.Address]uint64{
		alice.Address: 10 * protocol.NoetsPerNOE,
	}
	victim, err := NewChainWithCommittee(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), v0, balances, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	rootBefore := victim.ComputeStateRoot()

	// tx0 succeeds (spends 6 NOE); tx1 overspends (tries to spend 6 more NOE when only ~4 remains).
	tx0, _ := NewTransferTx(alice, bob.Address, 6*protocol.NoetsPerNOE, 1_000, 0)
	tx1, _ := NewTransferTx(alice, bob.Address, 6*protocol.NoetsPerNOE, 1_000, 1)
	sched := mustProposerForHeight(t, vs, 1, victim.Tip().Hash())
	prop := kpByAddr[sched.Address]

	hdr := BlockHeader{
		Height:             1,
		PrevHash:           victim.Tip().Hash(),
		Epoch:              1,
		TimestampUnix:      1770000001,
		TxRoot:             ComputeTxRoot([]*Tx{tx0, tx1}),
		TxCount:            2,
		EvidenceHash:       ComputeEvidenceRoot(nil),
		StateRoot:          victim.ComputeStateRoot(),
		BaselineArchHash:   victim.ActiveEpochBaseline().ArchHash(),
		BaselineWeightRoot: victim.ActiveEpochBaseline().WeightRoot(),
		Proposer:           prop.Address,
	}
	sig, _ := prop.SignDeterministic(ContextBlock, hdr.Encode())
	genesisHash := victim.blocks[0].Hash()
	votes := make([]CommitVote, 0, len(kps))
	for _, s := range kps {
		v, _ := SignCommitVote(s, genesisHash, hdr)
		votes = append(votes, v)
	}
	badBFTBlk := &Block{
		Header:         hdr,
		Txs:            []*Tx{tx0, tx1},
		ProposerPubKey: prop.PublicKeyBytes(),
		ProposerSig:    sig,
		QC:             &QuorumCertificate{Height: 1, BlockHash: hdr.Hash(), Votes: votes},
	}

	if err := victim.ApplyBlock(badBFTBlk); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected ErrInsufficientFunds on mid-block tx1, got %v", err)
	}
	if victim.Height() != 0 || victim.ComputeStateRoot() != rootBefore || victim.NextNonce(alice.Address) != 0 || victim.BalanceOf(bob.Address) != 0 {
		t.Fatalf("BFT mid-block failing tx leaked partial state mutation!")
	}
}

// TestMempoolBoundsDedupAndIngressValidation verifies P1 #5: global cap,
// per-sender cap, O(1) dedup, unfunded ingress rejection, and future nonce gap cap.
func TestMempoolBoundsDedupAndIngressValidation(t *testing.T) {
	proposer := chainKey(t, "mp-proposer")
	alice := chainKey(t, "mp-alice")
	bob := chainKey(t, "mp-bob")
	broke := chainKey(t, "mp-broke")

	balances := map[ncrypto.Address]uint64{
		alice.Address: 100 * protocol.NoetsPerNOE,
		bob.Address:   100 * protocol.NoetsPerNOE,
	}
	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chain.MaxMempoolSize = 3
	chain.MaxMempoolPerSender = 2

	// 1. Unfunded account rejected at mempool ingress
	unfundedTx, _ := NewTransferTx(broke, bob.Address, 1*protocol.NoetsPerNOE, 1_000, 0)
	if err := chain.SubmitTx(unfundedTx); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected ErrInsufficientFunds for unfunded tx, got %v", err)
	}

	// 2. Excess future nonce gap rejected at ingress
	farFutureTx, _ := NewTransferTx(alice, bob.Address, 1*protocol.NoetsPerNOE, 1_000, DefaultMaxNonceGap+1)
	if err := chain.SubmitTx(farFutureTx); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce for huge nonce gap, got %v", err)
	}

	// 3. O(1) dedup accepts duplicate tx idempotently without consuming capacity
	a0, _ := NewTransferTx(alice, bob.Address, 1*protocol.NoetsPerNOE, 1_000, 0)
	a1, _ := NewTransferTx(alice, bob.Address, 1*protocol.NoetsPerNOE, 1_000, 1)
	a2, _ := NewTransferTx(alice, bob.Address, 1*protocol.NoetsPerNOE, 1_000, 2)
	if err := chain.SubmitTx(a0); err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(a0); err != nil {
		t.Fatalf("duplicate tx should be idempotent: %v", err)
	}
	if chain.MempoolCount() != 1 {
		t.Fatalf("expected 1 tx after dedup, got %d", chain.MempoolCount())
	}

	// 4. Per-sender cap enforced (max 2 for alice)
	if err := chain.SubmitTx(a1); err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(a2); !errors.Is(err, ErrSenderMempoolFull) {
		t.Fatalf("expected ErrSenderMempoolFull, got %v", err)
	}

	// 5. Global cap enforced (max 3 total: alice has 2, bob adds 1 -> full)
	b0, _ := NewTransferTx(bob, alice.Address, 1*protocol.NoetsPerNOE, 1_000, 0)
	b1, _ := NewTransferTx(bob, alice.Address, 1*protocol.NoetsPerNOE, 1_000, 1)
	if err := chain.SubmitTx(b0); err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(b1); !errors.Is(err, ErrMempoolFull) {
		t.Fatalf("expected ErrMempoolFull, got %v", err)
	}
}

// TestVerifyChainFullReplayDetectsStateTampering verifies P2 #9: VerifyChain
// performs full deterministic Genesis-to-Tip state replay and catches in-memory
// state tampering even when headers, signatures, and total supply conservation hold.
func TestVerifyChainFullReplayDetectsStateTampering(t *testing.T) {
	proposer := chainKey(t, "vc-proposer")
	alice := chainKey(t, "vc-alice")
	bob := chainKey(t, "vc-bob")

	balances := map[ncrypto.Address]uint64{
		alice.Address: 100 * protocol.NoetsPerNOE,
	}
	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	tx, _ := NewTransferTx(alice, bob.Address, 10*protocol.NoetsPerNOE, 1_000, 0)
	if err := chain.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.ProduceBlock(proposer, 1770000001); err != nil {
		t.Fatal(err)
	}
	if err := chain.VerifyChain(); err != nil {
		t.Fatalf("clean VerifyChain failed: %v", err)
	}

	// Secretly move 1 NOE from alice to bob in memory (conservation still holds,
	// block headers & signatures still valid -> VerifyHeaders passes, VerifyChain MUST fail!).
	if err := chain.ledger.Transfer(alice.Address, bob.Address, 1*protocol.NoetsPerNOE); err != nil {
		t.Fatal(err)
	}
	if err := chain.VerifyHeaders(); err != nil {
		t.Fatalf("expected VerifyHeaders to pass on conservation-preserving tamper, got %v", err)
	}
	if err := chain.VerifyChain(); !errors.Is(err, ErrStateRootMismatch) {
		t.Fatalf("expected full-replay VerifyChain to catch state tampering with ErrStateRootMismatch, got %v", err)
	}
}
