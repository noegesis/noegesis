package ledger

import (
	"errors"
	"fmt"
	"math/bits"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// TestP0_4Adversarial64AddressFutureNonceCloggingDefeated verifies that the
// go-ethereum txpool-style split mempool defeats the 64-address future-nonce
// clogging attack:
//  1. Zero-fee regular transfers are rejected immediately with ErrFeeTooLow.
//  2. 64 attacker addresses flooding future-nonce (nonce >= 1) txs can ONLY fill
//     the bounded queued pool (never touching a single slot of the executable
//     pending pool).
//  3. Honest executable (nonce == 0) txs are admitted unimpeded and mined cleanly.
//  4. Unfilled future-nonce txs in the queued pool expire deterministically after
//     QueuedTxLifetimeBlocks blocks (zero wall clock).
func TestP0_4Adversarial64AddressFutureNonceCloggingDefeated(t *testing.T) {
	proposer := chainKey(t, "p04-clog-proposer")
	recipient := chainKey(t, "p04-clog-recipient")

	const numAttackers = 64
	const numHonest = 8
	attackers := make([]*ncrypto.KeyPair, numAttackers)
	honest := make([]*ncrypto.KeyPair, numHonest)
	balances := make(map[ncrypto.Address]uint64, numAttackers+numHonest)
	for i := 0; i < numAttackers; i++ {
		attackers[i] = chainKey(t, fmt.Sprintf("p04-atk-%d", i))
		balances[attackers[i].Address] = 10 * protocol.NoetsPerNOE
	}
	for i := 0; i < numHonest; i++ {
		honest[i] = chainKey(t, fmt.Sprintf("p04-honest-%d", i))
		balances[honest[i].Address] = 10 * protocol.NoetsPerNOE
	}

	sched := DefaultTestnetSchedule()
	sched.MinCommitDurationSec = 0
	sched.MinExamDurationSec = 0
	sched.MinRevealDurationSec = 0
	sched.MinChallengeDurationSec = 0
	chain, err := NewChain(sched, protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	// Use compact caps & TTL so we test full saturation and deterministic expiry quickly.
	chain.MaxMempoolSize = 32
	chain.MaxQueuedMempoolSize = 64
	chain.MaxQueuedPerSender = 4
	chain.QueuedTxLifetimeBlocks = 3

	// 1. Zero-fee spam MUST be rejected with ErrFeeTooLow.
	zeroFeeTx, err := NewTransferTx(attackers[0], recipient.Address, 1_000, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(zeroFeeTx); !errors.Is(err, ErrFeeTooLow) {
		t.Fatalf("expected ErrFeeTooLow for 0-fee transfer, got %v", err)
	}

	// 2. 64 attackers flood future-nonce (nonce 1..4) min-fee txs to saturate queued pool.
	for i := 0; i < numAttackers; i++ {
		for nonce := uint64(1); nonce <= 4; nonce++ {
			tx, err := NewTransferTx(attackers[i], recipient.Address, 1_000, DefaultMinMempoolFeeNoets, nonce)
			if err != nil {
				t.Fatal(err)
			}
			_ = chain.SubmitTx(tx) // Saturates queued pool at 64, remaining rejected with ErrMempoolFull
		}
	}
	if chain.QueuedMempoolCount() != 64 {
		t.Fatalf("expected queued pool capped at 64, got %d", chain.QueuedMempoolCount())
	}
	if chain.PendingMempoolCount() != 0 {
		t.Fatalf("future-nonce attack must consume ZERO pending slots, got %d", chain.PendingMempoolCount())
	}

	// 3. Honest executable txs (nonce 0) MUST all be admitted into pending and mined cleanly!
	for i := 0; i < numHonest; i++ {
		tx, err := NewTransferTx(honest[i], recipient.Address, 5_000, DefaultMinMempoolFeeNoets*2, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatalf("honest executable tx %d blocked by future-nonce clog: %v", i, err)
		}
	}
	if chain.PendingMempoolCount() != numHonest {
		t.Fatalf("expected %d pending honest txs, got %d", numHonest, chain.PendingMempoolCount())
	}

	blk1, err := chain.ProduceBlock(proposer, 1_800_000_001)
	if err != nil {
		t.Fatalf("ProduceBlock #1: %v", err)
	}
	if len(blk1.Txs) != numHonest {
		t.Fatalf("expected all %d honest executable txs mined in block #1, got %d", numHonest, len(blk1.Txs))
	}
	if chain.PendingMempoolCount() != 0 {
		t.Fatalf("expected 0 pending txs after block #1, got %d", chain.PendingMempoolCount())
	}
	// Queued future-nonce txs are still alive at height 1 (age 1 < TTL 3).
	if chain.QueuedMempoolCount() != 64 {
		t.Fatalf("expected 64 queued txs at height 1 (< TTL 3), got %d", chain.QueuedMempoolCount())
	}

	// 4. Advance to height 3 (age 3 >= TTL 3): ALL stale future-nonce queued txs MUST expire!
	if _, err := chain.ProduceBlock(proposer, 1_800_000_002); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.ProduceBlock(proposer, 1_800_000_003); err != nil {
		t.Fatal(err)
	}
	if chain.QueuedMempoolCount() != 0 || chain.MempoolCount() != 0 {
		t.Fatalf("expected stale future-nonce queued txs to expire after TTL=3 blocks, got queued=%d total=%d",
			chain.QueuedMempoolCount(), chain.MempoolCount())
	}
}

// TestP0_4MempoolFeePerByteEvictionRBFAndBlockCaps verifies:
//   - fee/byte eviction when pending pool is full (using exact 128-bit integer math)
//   - same-(Sender, Nonce) RBF requires >= +10% price bump
//   - ApplyBlock enforces MaxBlockTxs cap (ErrBlockTooLarge)
func TestP0_4MempoolFeePerByteEvictionRBFAndBlockCaps(t *testing.T) {
	proposer := chainKey(t, "p04-rbf-proposer")
	recipient := chainKey(t, "p04-rbf-recipient")
	users := make([]*ncrypto.KeyPair, 5)
	balances := make(map[ncrypto.Address]uint64, 5)
	for i := range users {
		users[i] = chainKey(t, fmt.Sprintf("p04-rbf-u%d", i))
		balances[users[i].Address] = 10 * protocol.NoetsPerNOE
	}

	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chain.MaxMempoolSize = 3

	// Fill pending pool (cap = 3) with fees 1000, 2000, 3000.
	txLow, _ := NewTransferTx(users[0], recipient.Address, 1_000, 1_000, 0)
	txMid, _ := NewTransferTx(users[1], recipient.Address, 1_000, 2_000, 0)
	txHigh, _ := NewTransferTx(users[2], recipient.Address, 1_000, 3_000, 0)
	for _, tx := range []*Tx{txLow, txMid, txHigh} {
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatalf("submit initial tx: %v", err)
		}
	}

	// 1. Incoming tx with equal fee/byte (1000) CANNOT evict lowest (1000).
	txTie, _ := NewTransferTx(users[3], recipient.Address, 1_000, 1_000, 0)
	if err := chain.SubmitTx(txTie); !errors.Is(err, ErrMempoolFull) {
		t.Fatalf("expected ErrMempoolFull for equal fee/byte, got %v", err)
	}

	// 2. Incoming tx with higher fee/byte (5000) MUST evict txLow (1000)!
	txWhale, _ := NewTransferTx(users[4], recipient.Address, 1_000, 5_000, 0)
	if err := chain.SubmitTx(txWhale); err != nil {
		t.Fatalf("higher fee/byte tx must evict lowest pending tx, got %v", err)
	}
	if chain.PendingMempoolCount() != 3 {
		t.Fatalf("expected pending count 3 after eviction, got %d", chain.PendingMempoolCount())
	}
	for _, tx := range chain.MempoolSnapshot() {
		if tx.ID() == txLow.ID() {
			t.Fatalf("expected txLow to be evicted by txWhale")
		}
	}

	// 3. Same-(Sender, Nonce) RBF: +5% bump (2100 vs 2000) MUST fail with ErrReplacementUnderpriced!
	rbfTooLow, _ := NewTransferTx(users[1], recipient.Address, 1_500, 2_100, 0)
	if err := chain.SubmitTx(rbfTooLow); !errors.Is(err, ErrReplacementUnderpriced) {
		t.Fatalf("expected ErrReplacementUnderpriced for +5%% RBF bump, got %v", err)
	}
	// +10% bump (2200 vs 2000) MUST succeed and replace txMid in place!
	rbfOK, _ := NewTransferTx(users[1], recipient.Address, 1_500, 2_200, 0)
	if err := chain.SubmitTx(rbfOK); err != nil {
		t.Fatalf("expected +10%% RBF replacement to succeed, got %v", err)
	}
	if chain.PendingMempoolCount() != 3 {
		t.Fatalf("RBF replacement must preserve pending count 3, got %d", chain.PendingMempoolCount())
	}

	// 4. Block packing MUST order by descending fee/byte (txWhale 5000 -> txHigh 3000 -> rbfOK 2200).
	blk, err := chain.ProduceBlock(proposer, 1_800_000_001)
	if err != nil {
		t.Fatal(err)
	}
	if len(blk.Txs) != 3 || blk.Txs[0].ID() != txWhale.ID() || blk.Txs[1].ID() != txHigh.ID() || blk.Txs[2].ID() != rbfOK.ID() {
		t.Fatalf("expected descending fee/byte execution order [whale, high, rbfOK], got fees [%d, %d, %d]",
			blk.Txs[0].Fee, blk.Txs[1].Fee, blk.Txs[2].Fee)
	}

	// 5. Consensus per-block tx count cap: block with MaxBlockTxs+1 txs MUST fail ApplyBlock with ErrBlockTooLarge!
	oversizedTxs := make([]*Tx, MaxBlockTxs+1)
	for i := range oversizedTxs {
		oversizedTxs[i] = txWhale
	}
	hdr := BlockHeader{
		Height:        chain.Height() + 1,
		PrevHash:      chain.Tip().Hash(),
		Epoch:         chain.ActiveEpochNumber(),
		TimestampUnix: blk.Header.TimestampUnix + 1,
		TxRoot:        ComputeTxRoot(oversizedTxs),
		TxCount:       uint32(len(oversizedTxs)),
		EvidenceHash:  ComputeEvidenceRoot(nil),
		Proposer:      proposer.Address,
	}
	sig, _ := proposer.SignDeterministic(ContextBlock, hdr.Encode())
	oversizedBlk := &Block{
		Header:         hdr,
		Txs:            oversizedTxs,
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}
	if err := chain.ApplyBlock(oversizedBlk); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("expected ErrBlockTooLarge for block with %d txs, got %v", len(oversizedTxs), err)
	}
}

// TestP0_4_ZombieTxCumulativeBalanceDemotionAndQueuedRBFTTL verifies:
//  1. Zombie-tx attack blocked: an account with 10 NOE cannot flood mempool with
//     multiple transfers whose cumulative cost exceeds 10 NOE (geth list.Filter).
//  2. Post-block nonce-gap demotion: if an earlier pending tx is dropped (e.g.
//     out-of-window), subsequent pending txs are demoted to queued (geth demoteUnexecutables).
//  3. Queued RBF preserves original queuedAtHeight TTL (cannot extend TTL infinitely).
func TestP0_4_ZombieTxCumulativeBalanceDemotionAndQueuedRBFTTL(t *testing.T) {
	proposer := chainKey(t, "p04-zombie-prop")
	alice := chainKey(t, "p04-zombie-alice")
	bob := chainKey(t, "p04-zombie-bob")

	chain, err := NewChain(
		DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{
			alice.Address: 10 * protocol.NoetsPerNOE,
		},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	chain.QueuedTxLifetimeBlocks = 3

	// 1. Zombie-tx attack: alice has 10 NOE; nonce=0 spends 6 NOE -> admitted;
	//    nonce=1 spending 6 NOE (cumulative 12 > 10) MUST be rejected immediately!
	tx0, _ := NewTransferTx(alice, bob.Address, 6*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err := chain.SubmitTx(tx0); err != nil {
		t.Fatalf("submit tx0: %v", err)
	}
	zombie1, _ := NewTransferTx(alice, bob.Address, 6*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 1)
	if err := chain.SubmitTx(zombie1); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected zombie tx (cumulative 12 > 10 NOE) to fail with ErrInsufficientFunds, got %v", err)
	}
	// Affordable nonce=1 (2 NOE, cumulative ~8 <= 10) succeeds.
	tx1, _ := NewTransferTx(alice, bob.Address, 2*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 1)
	if err := chain.SubmitTx(tx1); err != nil {
		t.Fatalf("submit affordable tx1: %v", err)
	}

	// 2. Post-block demotion (demoteUnexecutables): simulate an empty block being applied
	//    after tx0 was externally evicted/dropped, leaving a nonce gap before tx1 (nonce=1)
	//    when account nonce is still 0 -> tx1 MUST be demoted from pending to queued!
	chain.EvictMempoolTx(tx0.ID())
	emptyBlk, err := chain.CloneForProposal().produceBlockForRoundInPlace(proposer, 0, 1_800_000_001, nil)
	if err != nil {
		t.Fatalf("build empty block: %v", err)
	}
	if err := chain.ApplyBlock(emptyBlk); err != nil {
		t.Fatalf("apply empty block: %v", err)
	}
	if chain.PendingMempoolCount() != 0 || chain.QueuedMempoolCount() != 1 {
		t.Fatalf("expected post-gap tx1 to be demoted from pending to queued, got pending=%d queued=%d",
			chain.PendingMempoolCount(), chain.QueuedMempoolCount())
	}

	// 3. Queued RBF MUST NOT reset queuedAt TTL!
	//    tx1 entered queued at height 1 with TTL=3 -> expires at height 4.
	//    Produce blocks 2 and 3, RBF tx1 at height 3, then produce block 4 -> MUST expire at height 4!
	if _, err := chain.ProduceBlock(proposer, 1_800_000_002); err != nil {
		t.Fatal(err)
	}
	if _, err := chain.ProduceBlock(proposer, 1_800_000_003); err != nil {
		t.Fatal(err)
	}
	tx1RBF, _ := NewTransferTx(alice, bob.Address, 2*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets*2, 1)
	if err := chain.SubmitTx(tx1RBF); err != nil {
		t.Fatalf("queued RBF at height 3 failed: %v", err)
	}
	if _, err := chain.ProduceBlock(proposer, 1_800_000_004); err != nil {
		t.Fatal(err)
	}
	if chain.QueuedMempoolCount() != 0 {
		t.Fatalf("expected queued RBF tx to expire at original TTL (height 4), got queued=%d", chain.QueuedMempoolCount())
	}
}

// TestP0_4_NoSelfEvictionOnFullPool verifies Architect P0 #4: when the pending
// or queued pool is full, eviction MUST exclude transactions belonging to the
// submitting sender (a sender can never self-evict its own lower-fee tx).
func TestP0_4_NoSelfEvictionOnFullPool(t *testing.T) {
	proposer := chainKey(t, "p04-noself-prop")
	alice := chainKey(t, "p04-noself-alice")
	bob := chainKey(t, "p04-noself-bob")

	chain, err := NewChain(
		DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{
			alice.Address: 100 * protocol.NoetsPerNOE,
		},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	chain.MaxMempoolSize = 2
	chain.MaxQueuedMempoolSize = 2

	// Fill pending pool (cap=2) exclusively with alice's txs (nonce 0 and 1).
	a0, _ := NewTransferTx(alice, bob.Address, 1_000, 1_000, 0)
	a1, _ := NewTransferTx(alice, bob.Address, 1_000, 2_000, 1)
	if err := chain.SubmitTx(a0); err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(a1); err != nil {
		t.Fatal(err)
	}
	// Alice submits nonce=2 with huge fee 100_000 -> MUST fail with ErrMempoolFull (never self-evict a1!).
	a2, _ := NewTransferTx(alice, bob.Address, 1_000, 100_000, 2)
	if err := chain.SubmitTx(a2); !errors.Is(err, ErrMempoolFull) {
		t.Fatalf("expected ErrMempoolFull preventing self-eviction in pending pool, got %v", err)
	}
	if chain.PendingMempoolCount() != 2 {
		t.Fatalf("expected pending count 2, got %d", chain.PendingMempoolCount())
	}

	// Fill queued pool (cap=2) exclusively with alice's future-nonce txs (nonce 5, 6).
	q5, _ := NewTransferTx(alice, bob.Address, 1_000, 1_000, 5)
	q6, _ := NewTransferTx(alice, bob.Address, 1_000, 2_000, 6)
	if err := chain.SubmitTx(q5); err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(q6); err != nil {
		t.Fatal(err)
	}
	q7, _ := NewTransferTx(alice, bob.Address, 1_000, 100_000, 7)
	if err := chain.SubmitTx(q7); !errors.Is(err, ErrMempoolFull) {
		t.Fatalf("expected ErrMempoolFull preventing self-eviction in queued pool, got %v", err)
	}
}

func seedSyntheticPendingPool(t testing.TB, poolCap, numSenders, txsPerSender int) (*Chain, *ncrypto.KeyPair, *ncrypto.KeyPair, []ncrypto.Hash) {
	t.Helper()
	proposer := chainKeyTB(t, fmt.Sprintf("p18-prop-%d-%d", poolCap, numSenders))
	recipient := chainKeyTB(t, fmt.Sprintf("p18-rcpt-%d-%d", poolCap, numSenders))
	whale := chainKeyTB(t, fmt.Sprintf("p18-whale-%d-%d", poolCap, numSenders))

	balances := make(map[ncrypto.Address]uint64, numSenders+2)
	balances[proposer.Address] = 100 * protocol.NoetsPerNOE
	balances[whale.Address] = 100 * protocol.NoetsPerNOE

	senderAddrs := make([]ncrypto.Address, numSenders)
	for s := 0; s < numSenders; s++ {
		h := ncrypto.DomainHash("p18-synth-sender", []byte(fmt.Sprintf("%d-%d", poolCap, s)))
		var addr ncrypto.Address
		copy(addr[:], h[:])
		senderAddrs[s] = addr
		balances[addr] = 100 * protocol.NoetsPerNOE
	}

	chain, err := NewChain(
		DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		balances,
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	chain.MaxMempoolSize = poolCap

	// Pre-populate poolCap valid pending entries with synthetic cached entry.id != entry.tx.ID()
	// so any accidental Tx.ID() recomputation on existing entries fails to match mp.byID[victim.id].
	cachedIDs := make([]ncrypto.Hash, 0, poolCap)
	for s := 0; s < numSenders; s++ {
		for n := uint64(0); n < uint64(txsPerSender); n++ {
			fee := DefaultMinMempoolFeeNoets + uint64(s+1)
			tx := &Tx{
				Type:   TxTransfer,
				Sender: senderAddrs[s],
				Nonce:  n,
				Fee:    fee,
				To:     recipient.Address,
				Amount: 1_000,
			}
			id := ncrypto.DomainHash("p18-cached-id", senderAddrs[s][:], []byte(fmt.Sprintf("%d", n)))
			chain.ensureMempool().addPending(&mempoolEntry{
				tx:   tx,
				id:   id,
				size: 3500,
				cost: fee + 1_000,
			})
			cachedIDs = append(cachedIDs, id)
		}
	}
	if chain.PendingMempoolCount() != poolCap {
		t.Fatalf("expected full pending pool %d, got %d", poolCap, chain.PendingMempoolCount())
	}
	return chain, recipient, whale, cachedIDs
}

func chainKeyTB(t testing.TB, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := ncrypto.DomainHash("ledger/test-key", []byte(label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

const (
	// exactTransferSubmitDomainHashCalls is the exact number of DomainHash /
	// DomainHashFields calls executed by a single TxTransfer VerifyTx + tx.ID()
	// admission or post-VerifyTx rejection path:
	//   1. tx.ID() -> tx.signBytes()  (DomainHash)
	//   2. tx.ID() -> DomainHashFields(DomainTx, ...)
	//   3. VerifyTx -> AddressFromPublicKey (DomainHash)
	//   4. VerifyTx -> tx.signBytes() (DomainHash)
	exactTransferSubmitDomainHashCalls uint64 = 4
	// exactDuplicateSubmitDomainHashCalls is the exact number of DomainHash /
	// DomainHashFields calls executed by the duplicate-ID fast-path in SubmitTx
	// (tx.ID() only: tx.signBytes() + DomainHashFields(DomainTx)).
	exactDuplicateSubmitDomainHashCalls uint64 = 2
)

// checkFullPoolTransferSubmitStats enforces the deterministic per-SubmitTx
// work invariant shared across pending eviction, RBF, queued eviction, and
// rejection paths (Round-9 P1 #5 / Round-10 P2 #8 / Round-11 P2 #7: counters
// are captured at real execution points in crypto.Verify, (*Tx).ID,
// crypto.DomainHash*, and indexed min-heap transitions).
func checkFullPoolTransferSubmitStats(stats SubmitTxWorkStats, maxAllowedTouched uint64) error {
	if stats.VerifySigCalls != 1 {
		return fmt.Errorf("expected exactly 1 ML-DSA crypto.Verify execution, got %d", stats.VerifySigCalls)
	}
	if stats.TxIDComputes != 1 {
		return fmt.Errorf("expected exactly 1 (*Tx).ID() execution (incoming tx only, 0 existing recomputations), got %d", stats.TxIDComputes)
	}
	if stats.DomainHashCalls != exactTransferSubmitDomainHashCalls {
		return fmt.Errorf("expected exact DomainHash/DomainHashFields calls == %d, got %d", exactTransferSubmitDomainHashCalls, stats.DomainHashCalls)
	}
	if stats.EvictionTouched > maxAllowedTouched {
		return fmt.Errorf("eviction touched %d entries > bound %d", stats.EvictionTouched, maxAllowedTouched)
	}
	return nil
}

// seedSyntheticQueuedPool pre-populates a Chain's queued mempool to exact
// capacity Q with numSenders x txsPerSender future-nonce entries (nonce >= 1)
// using synthetic cached entry.id != entry.tx.ID().
func seedSyntheticQueuedPool(t testing.TB, poolCap, numSenders, txsPerSender int) (*Chain, *ncrypto.KeyPair, *ncrypto.KeyPair) {
	t.Helper()
	proposer := chainKeyTB(t, "p28-q-proposer")
	recipient := chainKeyTB(t, "p28-q-recipient")
	whale := chainKeyTB(t, "p28-q-whale")

	balances := map[ncrypto.Address]uint64{
		whale.Address:     1_000_000 * protocol.NoetsPerNOE,
		recipient.Address: 10 * protocol.NoetsPerNOE,
	}
	senderAddrs := make([]ncrypto.Address, numSenders)
	for s := 0; s < numSenders; s++ {
		addr := ncrypto.Address(ncrypto.DomainHash("p28-q-sender", []byte(fmt.Sprintf("%d", s))))
		senderAddrs[s] = addr
		balances[addr] = 100 * protocol.NoetsPerNOE
	}
	chain, err := NewChain(
		DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		proposer,
		balances,
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	chain.MaxQueuedMempoolSize = poolCap
	for s := 0; s < numSenders; s++ {
		for n := uint64(1); n <= uint64(txsPerSender); n++ {
			fee := DefaultMinMempoolFeeNoets + uint64(s+1)
			tx := &Tx{
				Type:   TxTransfer,
				Sender: senderAddrs[s],
				Nonce:  n, // future nonce (gap at 0) -> queued pool
				Fee:    fee,
				To:     recipient.Address,
				Amount: 1_000,
			}
			id := ncrypto.DomainHash("p28-q-cached-id", senderAddrs[s][:], []byte(fmt.Sprintf("%d", n)))
			chain.ensureMempool().addQueued(&mempoolEntry{
				tx:   tx,
				id:   id,
				size: 3500,
				cost: fee + 1_000,
			}, 0)
		}
	}
	if chain.QueuedMempoolCount() != poolCap {
		t.Fatalf("expected full queued pool %d, got %d", poolCap, chain.QueuedMempoolCount())
	}
	return chain, recipient, whale
}

// TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds replaces the wall-clock
// 1ms gate with deterministic, hardware-independent work assertions instrumented
// at the real execution points (Round-8 P1 #8 / Round-9 P1 #5 / Round-10 P2 #8):
//  1. Every evicting SubmitTx executes EXACTLY 1 real crypto.Verify ML-DSA-65 call.
//  2. Every evicting SubmitTx executes EXACTLY 1 real (*Tx).ID() hash AND <= 8
//     total crypto.DomainHash/DomainHashFields calls (catching inline O(N) hash
//     loops like mutD that bypass (*Tx).ID()).
//  3. Total work and heap eviction entries scale sublinearly (<= 2x) from N=512
//     to N=4096 across 512/4096 distinct senders AND 64x64 grouped senders.
func TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds(t *testing.T) {
	const samples = 16
	const logFactor = 4 // strict O(log2 N) envelope covering find + remove + siftDown/Up + insert

	measure := func(t *testing.T, poolCap, numSenders, txsPerSender int) (maxTouched, maxTotal uint64) {
		t.Helper()
		chain, recipient, whale, _ := seedSyntheticPendingPool(t, poolCap, numSenders, txsPerSender)
		log2N := uint64(bits.Len(uint(poolCap)))
		maxAllowedTouched := logFactor * log2N

		for i := 0; i < samples; i++ {
			tx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000+uint64(i), uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			verifyBefore := ncrypto.VerifyCallCount()
			idBefore := txIDComputeCount()
			dhBefore := ncrypto.DomainHashCallCount()
			if err := chain.SubmitTx(tx); err != nil {
				t.Fatalf("N=%d SubmitTx #%d failed: %v", poolCap, i, err)
			}
			verifyDelta := ncrypto.VerifyCallCount() - verifyBefore
			idDelta := txIDComputeCount() - idBefore
			dhDelta := ncrypto.DomainHashCallCount() - dhBefore
			stats := chain.LastSubmitTxStats()
			if stats.VerifySigCalls != verifyDelta {
				t.Fatalf("N=%d sample #%d: LastSubmitTxStats.VerifySigCalls=%d != real crypto.Verify delta=%d",
					poolCap, i, stats.VerifySigCalls, verifyDelta)
			}
			if stats.TxIDComputes != idDelta {
				t.Fatalf("N=%d sample #%d: LastSubmitTxStats.TxIDComputes=%d != real (*Tx).ID() delta=%d",
					poolCap, i, stats.TxIDComputes, idDelta)
			}
			if stats.DomainHashCalls != dhDelta {
				t.Fatalf("N=%d sample #%d: LastSubmitTxStats.DomainHashCalls=%d != real crypto.DomainHash* delta=%d",
					poolCap, i, stats.DomainHashCalls, dhDelta)
			}
			if err := checkFullPoolTransferSubmitStats(stats, maxAllowedTouched); err != nil {
				t.Fatalf("N=%d sample #%d: %v", poolCap, i, err)
			}
			if gotByID := chain.ensureMempool().byID.Len(); gotByID != poolCap {
				t.Fatalf("N=%d sample #%d: mp.byID leaked to %d (want %d) — eviction did not use cached entry.id", poolCap, i, gotByID, poolCap)
			}
			if chain.PendingMempoolCount() != poolCap {
				t.Fatalf("N=%d sample #%d: expected pool size %d, got %d", poolCap, i, poolCap, chain.PendingMempoolCount())
			}
			if stats.EvictionTouched > maxTouched {
				maxTouched = stats.EvictionTouched
			}
			if tw := stats.TotalWork(); tw > maxTotal {
				maxTotal = tw
			}
		}
		t.Logf("N=%d (%d senders x %d txs): VerifySig=1, TxID=1, DomainHash=%d (exact), maxEvictionTouched=%d (bound=%d), maxTotalWork=%d",
			poolCap, numSenders, txsPerSender, exactTransferSubmitDomainHashCalls, maxTouched, maxAllowedTouched, maxTotal)
		return maxTouched, maxTotal
	}

	touched512, total512 := measure(t, 512, 512, 1)
	touched4096Distinct, total4096Distinct := measure(t, 4096, 4096, 1)
	touched4096Grouped, total4096Grouped := measure(t, 4096, 64, 64)

	if touched4096Distinct > 2*touched512 || total4096Distinct > 2*total512 {
		t.Fatalf("pending eviction work scaled super-logarithmically from N=512 (touched=%d total=%d) to N=4096 (touched=%d total=%d); want <= 2x",
			touched512, total512, touched4096Distinct, total4096Distinct)
	}
	if touched4096Grouped > 2*touched512 || total4096Grouped > 2*total512 {
		t.Fatalf("grouped 64x64 pending eviction work scaled super-logarithmically from N=512 (touched=%d total=%d) to N=4096 (touched=%d total=%d); want <= 2x",
			touched512, total512, touched4096Grouped, total4096Grouped)
	}
}

// TestR10_P2_8_SubmitTxWorkBoundsRBFQueuedAndRejection extends the real
// execution-point work guards (VerifySigCalls, TxIDComputes, DomainHashCalls,
// EvictionTouched, and TotalWork N=512 vs N=4096 <= 2x ratio) to cover:
//  1. Same-(Sender, Nonce) RBF replacement (replaceEntry) on a full pending pool;
//  2. Full queued-pool eviction (findLowestFeePerByteQueued) on future-nonce txs;
//  3. Rejection paths (ErrMempoolFull underpriced pending tx & ErrReplacementUnderpriced).
//
// Both audit mutations mutD (inline O(N) DomainHashFields) and mutE (O(N) ID
// recompute on replaceEntry / findLowestFeePerByteQueued) fail this test RED.
func TestR10_P2_8_SubmitTxWorkBoundsRBFQueuedAndRejection(t *testing.T) {
	const samples = 8
	const logFactor = 4

	assertStatsMatchReal := func(t *testing.T, label string, stats SubmitTxWorkStats, vDelta, idDelta, dhDelta, maxTouched uint64, expectVerify bool, wantDH uint64) {
		t.Helper()
		if stats.VerifySigCalls != vDelta {
			t.Fatalf("%s: LastSubmitTxStats.VerifySigCalls=%d != real delta=%d", label, stats.VerifySigCalls, vDelta)
		}
		if stats.TxIDComputes != idDelta {
			t.Fatalf("%s: LastSubmitTxStats.TxIDComputes=%d != real delta=%d", label, stats.TxIDComputes, idDelta)
		}
		if stats.DomainHashCalls != dhDelta {
			t.Fatalf("%s: LastSubmitTxStats.DomainHashCalls=%d != real delta=%d", label, stats.DomainHashCalls, dhDelta)
		}
		if expectVerify {
			if err := checkFullPoolTransferSubmitStats(stats, maxTouched); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
		} else {
			if stats.VerifySigCalls != 0 || stats.TxIDComputes != 1 || stats.DomainHashCalls != wantDH || stats.EvictionTouched > maxTouched {
				t.Fatalf("%s: unexpected fast-path work stats %+v (want VerifySig=0 TxID=1 DomainHash=%d maxTouched=%d)", label, stats, wantDH, maxTouched)
			}
		}
	}

	// 1. RBF (replaceEntry) path at N=512 vs N=4096
	measureRBF := func(poolCap int) uint64 {
		chain, recipient, whale, _ := seedSyntheticPendingPool(t, poolCap, poolCap, 1)
		maxAllowed := uint64(logFactor * bits.Len(uint(poolCap)))
		// Admit initial whale tx at nonce 0 (evicting lowest fee) so subsequent RBF calls hit replaceEntry.
		baseFee := uint64(1_000_000)
		initTx, err := NewTransferTx(whale, recipient.Address, 1_000, baseFee, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chain.SubmitTx(initTx); err != nil {
			t.Fatalf("RBF N=%d init SubmitTx: %v", poolCap, err)
		}
		var maxTotal uint64
		fee := baseFee
		for i := 0; i < samples; i++ {
			fee = rbfMinFee(fee) + 100
			rbfTx, err := NewTransferTx(whale, recipient.Address, 1_000, fee, 0)
			if err != nil {
				t.Fatal(err)
			}
			vb, ib, db := ncrypto.VerifyCallCount(), txIDComputeCount(), ncrypto.DomainHashCallCount()
			if err := chain.SubmitTx(rbfTx); err != nil {
				t.Fatalf("RBF N=%d iter %d failed: %v", poolCap, i, err)
			}
			stats := chain.LastSubmitTxStats()
			assertStatsMatchReal(t, fmt.Sprintf("RBF(N=%d,i=%d)", poolCap, i), stats,
				ncrypto.VerifyCallCount()-vb, txIDComputeCount()-ib, ncrypto.DomainHashCallCount()-db, maxAllowed, true, exactTransferSubmitDomainHashCalls)
			if tw := stats.TotalWork(); tw > maxTotal {
				maxTotal = tw
			}
		}
		return maxTotal
	}
	rbf512 := measureRBF(512)
	rbf4096 := measureRBF(4096)
	t.Logf("RBF (replaceEntry) maxTotalWork: N=512 -> %d, N=4096 -> %d (ratio=%.2fx)", rbf512, rbf4096, float64(rbf4096)/float64(rbf512))
	if rbf4096 > 2*rbf512 {
		t.Fatalf("RBF work scaled super-logarithmically from N=512 (%d) to N=4096 (%d); want <= 2x", rbf512, rbf4096)
	}

	// 2. Queued eviction (findLowestFeePerByteQueued) path at Q=512 vs Q=4096
	measureQueued := func(poolCap int) uint64 {
		chain, recipient, whale := seedSyntheticQueuedPool(t, poolCap, poolCap, 1)
		maxAllowed := uint64(logFactor * bits.Len(uint(poolCap)))
		var maxTotal uint64
		for i := 0; i < samples; i++ {
			// Future nonce (1+i, leaving gap at 0) forces queued pool admission + eviction.
			qTx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000+uint64(i), uint64(i+1))
			if err != nil {
				t.Fatal(err)
			}
			vb, ib, db := ncrypto.VerifyCallCount(), txIDComputeCount(), ncrypto.DomainHashCallCount()
			if err := chain.SubmitTx(qTx); err != nil {
				t.Fatalf("Queued N=%d iter %d failed: %v", poolCap, i, err)
			}
			stats := chain.LastSubmitTxStats()
			assertStatsMatchReal(t, fmt.Sprintf("QueuedEvict(Q=%d,i=%d)", poolCap, i), stats,
				ncrypto.VerifyCallCount()-vb, txIDComputeCount()-ib, ncrypto.DomainHashCallCount()-db, maxAllowed, true, exactTransferSubmitDomainHashCalls)
			if chain.QueuedMempoolCount() != poolCap {
				t.Fatalf("Queued N=%d count=%d want=%d", poolCap, chain.QueuedMempoolCount(), poolCap)
			}
			if tw := stats.TotalWork(); tw > maxTotal {
				maxTotal = tw
			}
		}
		return maxTotal
	}
	q512 := measureQueued(512)
	q4096 := measureQueued(4096)
	t.Logf("Queued eviction (findLowestFeePerByteQueued) maxTotalWork: Q=512 -> %d, Q=4096 -> %d (ratio=%.2fx)", q512, q4096, float64(q4096)/float64(q512))
	if q4096 > 2*q512 {
		t.Fatalf("queued eviction work scaled super-logarithmically from Q=512 (%d) to Q=4096 (%d); want <= 2x", q512, q4096)
	}

	// 3. Rejection paths (underpriced ErrMempoolFull + underpriced RBF ErrReplacementUnderpriced) at N=512 vs N=4096
	measureReject := func(poolCap int) uint64 {
		chain, recipient, whale, _ := seedSyntheticPendingPool(t, poolCap, poolCap, 1)
		maxAllowed := uint64(logFactor * bits.Len(uint(poolCap)))
		var maxTotal uint64
		// 3a. Underpriced tx against full pending pool -> ErrMempoolFull.
		lowTx, err := NewTransferTx(whale, recipient.Address, 1_000, DefaultMinMempoolFeeNoets, 0)
		if err != nil {
			t.Fatal(err)
		}
		vb, ib, db := ncrypto.VerifyCallCount(), txIDComputeCount(), ncrypto.DomainHashCallCount()
		err = chain.SubmitTx(lowTx)
		if !errors.Is(err, ErrMempoolFull) {
			t.Fatalf("Reject(N=%d) expected ErrMempoolFull, got %v", poolCap, err)
		}
		stats := chain.LastSubmitTxStats()
		assertStatsMatchReal(t, fmt.Sprintf("RejectFull(N=%d)", poolCap), stats,
			ncrypto.VerifyCallCount()-vb, txIDComputeCount()-ib, ncrypto.DomainHashCallCount()-db, maxAllowed, true, exactTransferSubmitDomainHashCalls)
		if tw := stats.TotalWork(); tw > maxTotal {
			maxTotal = tw
		}

		// 3b. Underpriced RBF against admitted whale tx -> ErrReplacementUnderpriced.
		hiTx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chain.SubmitTx(hiTx); err != nil {
			t.Fatalf("Reject(N=%d) admit hiTx: %v", poolCap, err)
		}
		badRBF, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_001, 0)
		if err != nil {
			t.Fatal(err)
		}
		vb, ib, db = ncrypto.VerifyCallCount(), txIDComputeCount(), ncrypto.DomainHashCallCount()
		err = chain.SubmitTx(badRBF)
		if !errors.Is(err, ErrReplacementUnderpriced) {
			t.Fatalf("RejectRBF(N=%d) expected ErrReplacementUnderpriced, got %v", poolCap, err)
		}
		stats = chain.LastSubmitTxStats()
		assertStatsMatchReal(t, fmt.Sprintf("RejectRBF(N=%d)", poolCap), stats,
			ncrypto.VerifyCallCount()-vb, txIDComputeCount()-ib, ncrypto.DomainHashCallCount()-db, maxAllowed, true, exactTransferSubmitDomainHashCalls)
		if tw := stats.TotalWork(); tw > maxTotal {
			maxTotal = tw
		}

		// 3c. Duplicate-ID resubmit fast-path -> nil (0 sig verifies, 1 TxID, 2 DomainHash, 0 eviction touched; mutI red).
		vb, ib, db = ncrypto.VerifyCallCount(), txIDComputeCount(), ncrypto.DomainHashCallCount()
		if err := chain.SubmitTx(hiTx); err != nil {
			t.Fatalf("DupResubmit(N=%d) unexpected error: %v", poolCap, err)
		}
		stats = chain.LastSubmitTxStats()
		assertStatsMatchReal(t, fmt.Sprintf("DupResubmit(N=%d)", poolCap), stats,
			ncrypto.VerifyCallCount()-vb, txIDComputeCount()-ib, ncrypto.DomainHashCallCount()-db, 0, false, exactDuplicateSubmitDomainHashCalls)
		if tw := stats.TotalWork(); tw > maxTotal {
			maxTotal = tw
		}

		// 3d. Underpriced queued tx against full queued pool -> ErrMempoolFull (mutH red).
		qChain, qRecip, qWhale := seedSyntheticQueuedPool(t, poolCap, poolCap, 1)
		lowQTx, err := NewTransferTx(qWhale, qRecip.Address, 1_000, DefaultMinMempoolFeeNoets, 1)
		if err != nil {
			t.Fatal(err)
		}
		vb, ib, db = ncrypto.VerifyCallCount(), txIDComputeCount(), ncrypto.DomainHashCallCount()
		err = qChain.SubmitTx(lowQTx)
		if !errors.Is(err, ErrMempoolFull) {
			t.Fatalf("RejectQueuedFull(Q=%d) expected ErrMempoolFull, got %v", poolCap, err)
		}
		stats = qChain.LastSubmitTxStats()
		assertStatsMatchReal(t, fmt.Sprintf("RejectQueuedFull(Q=%d)", poolCap), stats,
			ncrypto.VerifyCallCount()-vb, txIDComputeCount()-ib, ncrypto.DomainHashCallCount()-db, maxAllowed, true, exactTransferSubmitDomainHashCalls)
		if tw := stats.TotalWork(); tw > maxTotal {
			maxTotal = tw
		}
		return maxTotal
	}
	rej512 := measureReject(512)
	rej4096 := measureReject(4096)
	t.Logf("Rejection path maxTotalWork: N=512 -> %d, N=4096 -> %d (ratio=%.2fx)", rej512, rej4096, float64(rej4096)/float64(rej512))
	if rej4096 > 2*rej512 {
		t.Fatalf("rejection work scaled super-logarithmically from N=512 (%d) to N=4096 (%d); want <= 2x", rej512, rej4096)
	}
}

// BenchmarkFullPool4096SubmitTx measures wall-clock SubmitTx latency (including
// real ML-DSA-65 signature verification and full-pool heap eviction) for the
// non-blocking CI benchmark job (Round-8 P1 #8).
func BenchmarkFullPool4096SubmitTx(b *testing.B) {
	chain, recipient, whale, _ := seedSyntheticPendingPool(b, DefaultMaxMempoolSize, 64, 64)
	txs := make([]*Tx, b.N)
	for i := 0; i < b.N; i++ {
		tx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000+uint64(i), uint64(i))
		if err != nil {
			b.Fatal(err)
		}
		txs[i] = tx
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Keep whale within per-sender cap across large b.N by rotating nonces via reset if needed.
		if i > 0 && i%DefaultMaxMempoolPerSender == 0 {
			b.StopTimer()
			chain, recipient, whale, _ = seedSyntheticPendingPool(b, DefaultMaxMempoolSize, 64, 64)
			for j := i; j < b.N && j < i+DefaultMaxMempoolPerSender; j++ {
				tx, err := NewTransferTx(whale, recipient.Address, 1_000, 1_000_000+uint64(j), uint64(j-i))
				if err != nil {
					b.Fatal(err)
				}
				txs[j] = tx
			}
			b.StartTimer()
		}
		if err := chain.SubmitTx(txs[i]); err != nil {
			b.Fatalf("BenchmarkFullPool4096SubmitTx iter %d: %v", i, err)
		}
	}
}
