package ledger

import (
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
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

	// Out-of-bounds and zero-cap checks
	if blk, ok := chain.BlockAt(11); ok || blk != nil {
		t.Fatalf("expected BlockAt(11) out of range, got ok=%v blk=%v", ok, blk)
	}
	if got := chain.BlockRange(11, 20, 10); len(got) != 0 {
		t.Fatalf("expected empty BlockRange(11,20,10), got %d", len(got))
	}
	if got := chain.BlockRange(5, 3, 10); len(got) != 0 {
		t.Fatalf("expected empty BlockRange(5,3,10), got %d", len(got))
	}
	if got := chain.BlockRange(0, 10, 0); len(got) != 0 {
		t.Fatalf("expected empty BlockRange with maxBlocks=0, got %d", len(got))
	}

	// Explicit maxBlocks clamping (including overflow-safe huge `to`)
	capped := chain.BlockRange(1, 10, 4)
	if len(capped) != 4 || capped[0].Header.Height != 1 || capped[3].Header.Height != 4 {
		t.Fatalf("expected 4 blocks [1..4], got len=%d", len(capped))
	}
	overflowCapped := chain.BlockRange(2, math.MaxUint64, 3)
	if len(overflowCapped) != 3 || overflowCapped[0].Header.Height != 2 || overflowCapped[2].Header.Height != 4 {
		t.Fatalf("expected overflow-safe clamp [2..4], got len=%d", len(overflowCapped))
	}

	// Clamping to tip
	clamped := chain.BlockRange(8, 99, DefaultMaxBlockRange)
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
