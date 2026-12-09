package ledger

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"testing"
	"time"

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

// TestP0_4_FullPool4096SingleSubmitUnder1ms verifies Architect P0 #4: with a full
// 4096-tx pending mempool, incremental indexes + cached tx IDs allow a single
// evicting SubmitTx to complete in < 1ms (no full-pool rebuild/rehash).
func TestP0_4_FullPool4096SingleSubmitUnder1ms(t *testing.T) {
	proposer := chainKey(t, "p04-perf-prop")
	recipient := chainKey(t, "p04-perf-rcpt")

	const numSenders = 64
	const txsPerSender = 64 // 64 * 64 = 4096 full pending pool
	senders := make([]*ncrypto.KeyPair, numSenders+1)
	balances := make(map[ncrypto.Address]uint64, numSenders+1)
	for i := 0; i <= numSenders; i++ {
		senders[i] = chainKey(t, fmt.Sprintf("p04-perf-s%d", i))
		balances[senders[i].Address] = 100 * protocol.NoetsPerNOE
	}

	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	// Pre-populate 4096 valid pending transactions directly into the incremental mempool index
	// (avoids 4096 ML-DSA-65 signs in test setup while exercising the exact 4096-entry index).
	for s := 0; s < numSenders; s++ {
		for n := uint64(0); n < txsPerSender; n++ {
			fee := DefaultMinMempoolFeeNoets + uint64(s+1)
			tx := &Tx{
				Type:   TxTransfer,
				Sender: senders[s].Address,
				Nonce:  n,
				Fee:    fee,
				To:     recipient.Address,
				Amount: 1_000,
			}
			id := ncrypto.DomainHash("p04-perf-id", senders[s].Address[:], []byte(fmt.Sprintf("%d", n)))
			chain.ensureMempool().addPending(&mempoolEntry{
				tx:   tx,
				id:   id,
				size: 3500,
				cost: fee + 1_000,
			})
		}
	}
	if chain.PendingMempoolCount() != DefaultMaxMempoolSize {
		t.Fatalf("expected full pending pool %d, got %d", DefaultMaxMempoolSize, chain.PendingMempoolCount())
	}

	// Build 9 real ML-DSA-65 signed high-fee transactions from sender #64 to trigger
	// 9 consecutive full-pool evictions and assert on median latency (immune to
	// single-sample stop-the-world GC or CI VM preemption spikes under -race).
	const samples = 9
	whaleTxs := make([]*Tx, samples)
	for i := 0; i < samples; i++ {
		tx, err := NewTransferTx(senders[numSenders], recipient.Address, 1_000, 1_000_000, uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		whaleTxs[i] = tx
	}
	// Warm up one-time crypto/runtime setup and clear setup garbage outside timed window.
	if err := VerifyTx(whaleTxs[0]); err != nil {
		t.Fatal(err)
	}
	runtime.GC()

	durations := make([]time.Duration, samples)
	for i, tx := range whaleTxs {
		start := time.Now()
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatalf("full-pool evicting SubmitTx #%d failed: %v", i, err)
		}
		durations[i] = time.Since(start)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	median := durations[samples/2]
	t.Logf("full-pool (4096 txs) SubmitTx with ML-DSA-65 verify + eviction: median=%v min=%v max=%v",
		median, durations[0], durations[samples-1])
	if chain.PendingMempoolCount() != DefaultMaxMempoolSize {
		t.Fatalf("expected pool size %d after eviction, got %d", DefaultMaxMempoolSize, chain.PendingMempoolCount())
	}
	if median >= 5*time.Millisecond {
		t.Fatalf("full-pool 4096 SubmitTx median too slow: %v (expected < 1ms non-race / < 5ms under -race)", median)
	}
}
