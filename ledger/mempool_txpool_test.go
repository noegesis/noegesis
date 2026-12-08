package ledger

import (
	"errors"
	"fmt"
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
	chain, err := NewChain(sched, protocol.DefaultEdgePolicy(), proposer, balances, testfixtures.NewGenesisUniformBrain())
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
	if chain.QueuedMempoolCount() != 0 || len(chain.mempool) != 0 {
		t.Fatalf("expected stale future-nonce queued txs to expire after TTL=3 blocks, got queued=%d total=%d",
			chain.QueuedMempoolCount(), len(chain.mempool))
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

	chain, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), proposer, balances, testfixtures.NewGenesisUniformBrain())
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
	for _, tx := range chain.mempool {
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
