package ledger

import (
	"runtime"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// Round-14 audit C: the counted containers must expose no uncounted bulk
// access other than Len. These tests measure real work (bytes copied / keys
// sorted) against what the counters report.
//
// Note: The 3rd Round-14 audit test (TestAuditR14C_TailHeapPlusPerAccountIterIsUncountedFullScan)
// directly indexed/appended raw mp.pendingTailHeap and now fails to compile because
// pendingTailHeap is encapsulated inside *counted.IndexedHeap[*mempoolEntry]; its
// exact compile error is documented in PR #36 and its per-account iterator check is
// additionally covered by TestR14_P0_3_PerAccountIterChargesSteps below.

func newAuditR14CChain(t *testing.T) *Chain {
	t.Helper()
	proposer := chainKey(t, "r14c-proposer")
	balances := map[ncrypto.Address]uint64{proposer.Address: 10 * protocol.NoetsPerNOE}
	c, err := NewChain(DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, balances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func auditR14CAllocBytes(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// CloneForProposal (called by ProduceBlockWithExam / ApplyBlock dry-runs)
// copies the whole block history through BlockLog.Clone, which charges ZERO
// BlockIterSteps. History is inflated synthetically (same *Block pointer).
func TestAuditR14C_CloneForProposalCopiesHistoryUncounted(t *testing.T) {
	type res struct{ steps, bytes uint64 }
	measure := func(hist int) res {
		c := newAuditR14CChain(t)
		tip, _ := c.blocks.Last()
		for i := 0; i < hist; i++ {
			c.blocks.Append(tip)
		}
		before := ncrypto.BlockIterStepCount()
		var dry *Chain
		by := auditR14CAllocBytes(func() { dry = c.CloneForProposal() })
		if dry.blocks.Len() != c.blocks.Len() {
			t.Fatalf("clone len %d != %d", dry.blocks.Len(), c.blocks.Len())
		}
		return res{ncrypto.BlockIterStepCount() - before, by}
	}
	small, large := measure(1_000), measure(1_000_000)
	t.Logf("CloneForProposal: hist=1k steps=%d bytes=%d | hist=1M steps=%d bytes=%d (%.0fx bytes)",
		small.steps, small.bytes, large.steps, large.bytes, float64(large.bytes)/float64(small.bytes))
	if large.bytes > 50*small.bytes && large.steps <= small.steps {
		t.Errorf("BlockLog.Clone is an uncounted O(history) bulk copy on the produce/apply path: bytes grew %.0fx while BlockIterSteps stayed %d -> %d",
			float64(large.bytes)/float64(small.bytes), small.steps, large.steps)
	}
}

// HashMap.ForEachSorted sorts ALL keys before visiting; an early break charges
// 1 MempoolIterStep for O(N log N) work + O(N) allocation.
func TestAuditR14C_ForEachSortedEarlyBreakUndercounts(t *testing.T) {
	measure := func(n int) (uint64, uint64) {
		mp := newMempoolIndex()
		for i := 0; i < n; i++ {
			var h ncrypto.Hash
			h[0], h[1], h[2] = byte(i), byte(i>>8), byte(i>>16)
			mp.byID.Set(h, &mempoolEntry{})
		}
		before := ncrypto.MempoolIterStepCount()
		by := auditR14CAllocBytes(func() {
			mp.byID.ForEachSorted(func(ncrypto.Hash, *mempoolEntry) bool { return false })
		})
		return ncrypto.MempoolIterStepCount() - before, by
	}
	s1, b1 := measure(64)
	s2, b2 := measure(65_536)
	t.Logf("ForEachSorted early-break: N=64 steps=%d bytes=%d | N=65536 steps=%d bytes=%d", s1, b1, s2, b2)
	if s1 == s2 && b2 > 100*b1 {
		t.Errorf("early-break ForEachSorted charges %d step(s) at both N=64 and N=65536 while allocating %.0fx more (full key sort)", s2, float64(b2)/float64(b1))
	}
}

// TestR14_P0_3_PerAccountIterChargesSteps verifies that ForEachAccountEntrySorted
// and SortedAccountNonces charge real MempoolAcctSteps up-front even on early break.
func TestR14_P0_3_PerAccountIterChargesSteps(t *testing.T) {
	mp := newMempoolIndex()
	const senders, perSender = 64, 8
	addrs := make([]ncrypto.Address, senders)
	for s := 0; s < senders; s++ {
		var a ncrypto.Address
		a[0], a[1] = byte(s), byte(s>>8)
		addrs[s] = a
		for n := uint64(0); n < perSender; n++ {
			mp.pendingByAcct.Set(a, n, &mempoolEntry{tx: &Tx{Sender: a, Nonce: n}, cost: 1})
		}
	}
	before := ncrypto.MempoolAcctStepCount()
	for _, a := range addrs {
		mp.pendingByAcct.ForEachAccountEntrySorted(a, func(uint64, *mempoolEntry) bool { return false })
	}
	if delta := ncrypto.MempoolAcctStepCount() - before; delta != senders*perSender {
		t.Fatalf("ForEachAccountEntrySorted charged %d steps, want %d", delta, senders*perSender)
	}
	before2 := ncrypto.MempoolAcctStepCount()
	_ = mp.pendingByAcct.SortedAccountNonces(addrs[0])
	if delta := ncrypto.MempoolAcctStepCount() - before2; delta != perSender {
		t.Fatalf("SortedAccountNonces charged %d steps, want %d", delta, perSender)
	}
}
