package ledger

import (
	"encoding/binary"
	"runtime"
	"sort"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// Isolates the pending eviction victim search + swap (no ML-DSA verify noise):
// P distinct senders, 1 pending tail each; each iteration evicts the cheapest tail
// (excluding a fresh sender) and inserts a higher-fee tail for the fresh sender.
func auditR11CEvictLoop(P, iters int) (time.Duration, uint64) {
	m := newMempoolIndex()
	mk := func(i int, fee uint64) *mempoolEntry {
		var a ncrypto.Address
		binary.BigEndian.PutUint64(a[:8], uint64(i)+1)
		var id ncrypto.Hash
		binary.BigEndian.PutUint64(id[:8], uint64(i)+1)
		binary.BigEndian.PutUint64(id[8:16], fee)
		return &mempoolEntry{tx: &Tx{Sender: a, Nonce: 0, Fee: fee}, id: id, size: 200, cost: fee, pendingHeapIdx: -1, queuedHeapIdx: -1}
	}
	for i := 0; i < P; i++ {
		m.addPending(mk(i, 1000+uint64(i%997)))
	}
	runtime.GC()
	var touched uint64
	durs := make([]time.Duration, 0, 9)
	next := P
	fee := uint64(5000)
	for r := 0; r < 9; r++ {
		t0 := time.Now()
		for k := 0; k < iters; k++ {
			e := mk(next, fee)
			next++
			fee++
			m.evictionTouched = 0
			v := m.findLowestFeePerBytePendingTail(e.tx.Sender)
			m.removePending(v)
			m.addPending(e)
			touched += m.evictionTouched
		}
		durs = append(durs, time.Since(t0)/time.Duration(iters))
	}
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	return durs[len(durs)/2], touched / uint64(9*iters)
}

func TestAuditR11CPendingEvictionHeapScaling(t *testing.T) {
	d64, w64 := auditR11CEvictLoop(64, 20000)
	d4k, w4k := auditR11CEvictLoop(4096, 20000)
	d256k, w256k := auditR11CEvictLoop(262144, 20000)
	if w64 == 0 || w4k == 0 || w256k == 0 {
		t.Fatalf("deterministic evictionTouched counter must be positive: w64=%d w4k=%d w256k=%d", w64, w4k, w256k)
	}
	workRatio4k := float64(w4k) / float64(w64)
	workRatio256k := float64(w256k) / float64(w64)
	// Wall-clock timings are logged for diagnostic reporting only (Round-11 Discipline #2);
	// pass/fail gating uses the deterministic heap touched-entry counts.
	var wall4k, wall256k float64
	if d64 > 0 {
		wall4k = float64(d4k) / float64(d64)
		wall256k = float64(d256k) / float64(d64)
	}
	t.Logf("evict+insert per op: P=64 touched=%d (wall %v) | P=4096 touched=%d (%.2fx, wall %v %.2fx) | P=262144 touched=%d (%.2fx, wall %v %.2fx)",
		w64, d64, w4k, workRatio4k, d4k, wall4k, w256k, workRatio256k, d256k, wall256k)
	// O(log n): log2(64)=6 -> log2(4096)=12 (2x) -> log2(262144)=18 (3x). Linear would be 64x / 4096x.
	if workRatio4k > 2.5 {
		t.Errorf("pending eviction work (P=4096/64) not O(log n): touched ratio %.2fx > 2.5 (%d vs %d)", workRatio4k, w4k, w64)
	}
	if workRatio256k > 4.0 {
		t.Errorf("pending eviction work (P=262144/64) not O(log n): touched ratio %.2fx > 4.0 (%d vs %d)", workRatio256k, w256k, w64)
	}
}
