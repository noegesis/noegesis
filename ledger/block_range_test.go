package ledger

import (
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger/internal/counted"
	"github.com/noegesis/noegesis/protocol"
)

func TestP0_1_BlockAtBlockRangeBoundsAndTxLocationIndex(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p0-1-ledger", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p0-1-ledger", []byte("recipient")))
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	sched.CommitBlocks = 20
	chain, err := NewChain(
		sched,
		protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}

	tx1, err := NewTransferTx(proposer, recipient.Address, 1*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(tx1); err != nil {
		t.Fatalf("SubmitTx tx1: %v", err)
	}
	for i := 1; i <= 10; i++ {
		if _, err := chain.ProduceBlock(proposer, int64(1700000000+i*10)); err != nil {
			t.Fatalf("ProduceBlock %d: %v", i, err)
		}
	}

	// Out-of-bounds checks
	if blk, ok := chain.BlockAt(11); ok || blk != nil {
		t.Fatalf("expected BlockAt(11) out of range, got ok=%v blk=%v", ok, blk)
	}
	if got := chain.BlockRange(11, 20); len(got) != 0 {
		t.Fatalf("expected empty BlockRange(11,20), got %d", len(got))
	}
	if got := chain.BlockRange(5, 3); len(got) != 0 {
		t.Fatalf("expected empty BlockRange(5,3), got %d", len(got))
	}

	// Sub-range and overflow-safe huge `to`
	capped := chain.BlockRange(1, 4)
	if len(capped) != 4 || capped[0].Header.Height != 1 || capped[3].Header.Height != 4 {
		t.Fatalf("expected 4 blocks [1..4], got len=%d", len(capped))
	}
	overflowCapped := chain.BlockRange(2, math.MaxUint64)
	if len(overflowCapped) != 9 || overflowCapped[0].Header.Height != 2 || overflowCapped[8].Header.Height != 10 {
		t.Fatalf("expected overflow-safe clamp [2..10], got len=%d", len(overflowCapped))
	}

	// Clamping to tip
	clamped := chain.BlockRange(8, 99)
	if len(clamped) != 3 || clamped[0].Header.Height != 8 || clamped[2].Header.Height != 10 {
		t.Fatalf("unexpected clamped range: len=%d", len(clamped))
	}

	// Deep-copy isolation (Consensus Invariant #5)
	origHash := clamped[1].Hash()
	clamped[1].Header.TimestampUnix = 999999999
	clamped[1].Header.PrevHash[0] ^= 0xff

	fresh, ok := chain.BlockAt(9)
	if !ok {
		t.Fatal("BlockAt(9) unexpectedly missing")
	}
	if fresh.Hash() != origHash {
		t.Fatalf("mutating BlockRange output corrupted Chain internal block 9: got %s want %s", fresh.Hash().Short(), origHash.Short())
	}
	fresh.Header.TimestampUnix = 12345
	fresh2, ok := chain.BlockAt(9)
	if !ok || fresh2.Hash() != origHash {
		t.Fatal("mutating BlockAt output corrupted Chain internal block 9")
	}

	// O(1) commit-maintained txID -> height index
	loc, ok := chain.TxLocation(tx1.ID())
	if !ok {
		t.Fatalf("expected TxLocation to find included tx1 %s", tx1.ID().Short())
	}
	blk1, _ := chain.BlockAt(1)
	if loc.Height != 1 || loc.TxIndex != 0 || loc.BlockHash != blk1.Hash() || loc.Sender != proposer.Address || loc.Nonce != 0 {
		t.Fatalf("unexpected TxLocation: %+v", loc)
	}
	if _, ok := chain.TxLocation(ncrypto.DomainHash("missing", []byte("tx"))); ok {
		t.Fatal("expected missing txID not found in TxLocation")
	}

	// ApplyBlock on a fresh follower chain must also populate TxLocation
	follower, err := NewChain(
		sched,
		protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 100 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	for h := uint64(1); h <= 10; h++ {
		b, _ := chain.BlockAt(h)
		if err := follower.ApplyBlock(b); err != nil {
			t.Fatalf("follower ApplyBlock %d: %v", h, err)
		}
	}
	fLoc, ok := follower.TxLocation(tx1.ID())
	if !ok || fLoc.Height != 1 || fLoc.BlockHash != blk1.Hash() {
		t.Fatalf("expected follower ApplyBlock to populate TxLocation, got ok=%v loc=%+v", ok, fLoc)
	}
}

func TestR8_P0_3_BlockRangeLibraryCapAndTxLookupLimit(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r8-p0-3-cap", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r8-p0-3-cap", []byte("recipient")))
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	sched.CommitBlocks = 200
	chain, err := NewChain(
		sched,
		protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{proposer.Address: 1000 * protocol.NoetsPerNOE},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}
	chain.SetTxLookupLimit(20)

	txEarly, err := NewTransferTx(proposer, recipient.Address, 1*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.SubmitTx(txEarly); err != nil {
		t.Fatal(err)
	}
	var txLate *Tx
	for h := 1; h <= 160; h++ {
		if h == 150 {
			txLate, err = NewTransferTx(proposer, recipient.Address, 1*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := chain.SubmitTx(txLate); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := chain.ProduceBlock(proposer, int64(1700000000+h*10)); err != nil {
			t.Fatalf("ProduceBlock %d: %v", h, err)
		}
	}

	// Library enforces DefaultMaxBlockRange (128) unconditionally regardless of requested range.
	r1 := chain.BlockRange(0, 160)
	if uint64(len(r1)) != DefaultMaxBlockRange || r1[0].Header.Height != 0 || r1[len(r1)-1].Header.Height != DefaultMaxBlockRange-1 {
		t.Fatalf("BlockRange(0, 160) returned %d blocks, want library cap %d", len(r1), DefaultMaxBlockRange)
	}
	r2 := chain.BlockRange(1, math.MaxUint64)
	if uint64(len(r2)) != DefaultMaxBlockRange || r2[0].Header.Height != 1 || r2[len(r2)-1].Header.Height != DefaultMaxBlockRange {
		t.Fatalf("BlockRange(1, MaxUint64) returned %d blocks, want library cap %d", len(r2), DefaultMaxBlockRange)
	}

	// TxLookupLimit=20 keeps heights (140, 160] and evicts height 1.
	if _, ok := chain.TxLocation(txEarly.ID()); ok {
		t.Fatalf("expected height-1 tx evicted past TxLookupLimit=20 at tip=160")
	}
	loc, ok := chain.TxLocation(txLate.ID())
	if !ok || loc.Height != 150 {
		t.Fatalf("expected height-150 tx retained within TxLookupLimit=20, got ok=%v loc=%+v", ok, loc)
	}
}

func TestR8_P0_3_CoWStateRootCacheBitExactAgainstFullTraversal(t *testing.T) {
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r8-cow-sr", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	alice, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r8-cow-sr", []byte("alice")))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r8-cow-sr", []byte("bob")))
	if err != nil {
		t.Fatal(err)
	}
	sched := DefaultTestnetSchedule()
	sched.CommitBlocks = 30
	chain, err := NewChain(
		sched,
		protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations()),
		proposer,
		map[ncrypto.Address]uint64{
			proposer.Address: 500 * protocol.NoetsPerNOE,
			alice.Address:    500 * protocol.NoetsPerNOE,
		},
		testfixtures.NewGenesisUniformBrain(),
	)
	if err != nil {
		t.Fatal(err)
	}

	assertBitExact := func(step string) {
		t.Helper()
		cached := chain.ComputeStateRoot()
		probe := chain.CloneForProposal()
		probe.stateRootCacheReady = false
		probe.stateRootBuckets = counted.StateRootBuckets{}
		uncached := probe.ComputeStateRoot()
		if cached != uncached {
			t.Fatalf("%s: CoW cached StateRoot %s != fresh uncached %s", step, cached.Hex(), uncached.Hex())
		}
	}

	assertBitExact("genesis")

	// Normal transfer + self-transfer + validator stake across blocks + rejected dry-run block
	tx1, _ := NewTransferTx(alice, bob.Address, 10*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	tx2, _ := NewTransferTx(alice, alice.Address, 5*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 1)
	tx3, _ := NewValidatorStakeTx(alice, MinValidatorStakeNoets, DefaultMinMempoolFeeNoets, 2)
	for _, tx := range []*Tx{tx1, tx2, tx3} {
		if err := chain.SubmitTx(tx); err != nil {
			t.Fatalf("SubmitTx: %v", err)
		}
	}
	blk1, err := chain.ProduceBlock(proposer, 1700000010)
	if err != nil {
		t.Fatal(err)
	}
	assertBitExact("after-block-1")

	// Attempt to apply a bad block with corrupted StateRoot: dry-run clone must NOT pollute parent cache.
	badBlk := blk1.Clone()
	badBlk.Header.Height = 2
	badBlk.Header.PrevHash = blk1.Hash()
	badBlk.Header.TimestampUnix = 1700000020
	badBlk.Header.StateRoot[0] ^= 0xff
	if err := chain.ApplyBlock(badBlk); err == nil {
		t.Fatal("expected bad block rejected")
	}
	assertBitExact("after-rejected-dry-run")

	if err := chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
}
