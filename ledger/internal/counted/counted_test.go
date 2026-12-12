package counted_test

import (
	"runtime"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger/internal/counted"
)

func TestBlockLogO1CloneAndCommitFromOverlay(t *testing.T) {
	base := counted.NewBlockLog[int](1024)
	for i := 0; i < 100_000; i++ {
		base.Append(i)
	}

	// O(1) Clone must allocate constant bytes regardless of history length.
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	ov := base.Clone()
	runtime.ReadMemStats(&b)
	cloneBytes := b.TotalAlloc - a.TotalAlloc
	if cloneBytes > 4096 {
		t.Fatalf("BlockLog.Clone allocated %d bytes for 100k items (expected O(1) overlay <= 4096B)", cloneBytes)
	}

	// Mutate overlay via SetLast and Append without affecting base.
	ov.SetLast(999_999)
	ov.Append(100_000)
	if base.Len() != 100_000 || ov.Len() != 100_001 {
		t.Fatalf("unexpected lens: base=%d ov=%d", base.Len(), ov.Len())
	}
	if lastBase, _ := base.Last(); lastBase != 99_999 {
		t.Fatalf("base tip mutated by overlay: got %d, want 99999", lastBase)
	}
	if lastOv, _ := ov.Last(); lastOv != 100_000 {
		t.Fatalf("ov tip = %d, want 100000", lastOv)
	}
	if genOv, ok := ov.Genesis(); !ok || genOv != 0 {
		t.Fatalf("ov genesis = (%d, %v), want (0, true)", genOv, ok)
	}

	// CommitFromOverlay folds back in O(1) and keeps base flat.
	if !base.CommitFromOverlay(ov) {
		t.Fatal("CommitFromOverlay returned false for direct overlay")
	}
	if base.Len() != 100_001 {
		t.Fatalf("base len after commit = %d, want 100001", base.Len())
	}
	step0 := ncrypto.BlockIterStepCount()
	if got := base.At(99_999); got != 999_999 {
		t.Fatalf("base.At(99999) = %d, want 999999", got)
	}
	if got := base.At(100_000); got != 100_000 {
		t.Fatalf("base.At(100000) = %d, want 100000", got)
	}
	if delta := ncrypto.BlockIterStepCount() - step0; delta != 2 {
		t.Fatalf("BlockIterStepCount delta = %d, want 2", delta)
	}

	// ForEach early break still charges visited steps.
	step1 := ncrypto.BlockIterStepCount()
	visited := 0
	base.ForEach(10, func(i int, v int) bool {
		visited++
		return visited < 5
	})
	if delta := ncrypto.BlockIterStepCount() - step1; delta != 5 {
		t.Fatalf("ForEach early-break BlockIterStepCount delta = %d, want 5", delta)
	}
}

func TestHashMapForEachSortedChargesFullNOnEarlyBreak(t *testing.T) {
	hm := counted.NewMempoolHashMap[int](256)
	for i := 0; i < 256; i++ {
		var h ncrypto.Hash
		h[0], h[1] = byte(i), byte(i>>8)
		hm.Set(h, i)
	}
	before := ncrypto.MempoolIterStepCount()
	hm.ForEachSorted(func(ncrypto.Hash, int) bool { return false })
	if delta := ncrypto.MempoolIterStepCount() - before; delta != 256 {
		t.Fatalf("early-break HashMap.ForEachSorted charged %d steps, want full N=256", delta)
	}
}

func TestAddressMapPointOpsAndForEachSorted(t *testing.T) {
	am := counted.NewMempoolAddressMap[uint64](16)
	var a1, a2 ncrypto.Address
	a1[0], a2[0] = 2, 1
	am.Set(a1, 20)
	am.Set(a2, 10)
	if v, ok := am.Get(a1); !ok || v != 20 {
		t.Fatalf("Get(a1) = (%d, %v), want (20, true)", v, ok)
	}
	before := ncrypto.MempoolIterStepCount()
	var seen []uint64
	am.ForEachSorted(func(_ ncrypto.Address, v uint64) bool {
		seen = append(seen, v)
		return false
	})
	if len(seen) != 1 || seen[0] != 10 {
		t.Fatalf("expected sorted first value 10, got %v", seen)
	}
	if delta := ncrypto.MempoolIterStepCount() - before; delta != 2 {
		t.Fatalf("early-break AddressMap.ForEachSorted charged %d, want 2", delta)
	}
}

func TestAccountNonceMapChargesAllIterators(t *testing.T) {
	m := counted.NewAccountNonceMap[int]()
	var a1, a2 ncrypto.Address
	a1[0], a2[0] = 1, 2
	for n := uint64(0); n < 8; n++ {
		m.Set(a1, n, int(n))
		m.Set(a2, n, int(n+100))
	}

	b0 := ncrypto.MempoolAcctStepCount()
	nonces := m.SortedAccountNonces(a1)
	if len(nonces) != 8 || ncrypto.MempoolAcctStepCount()-b0 != 8 {
		t.Fatalf("SortedAccountNonces steps = %d, want 8", ncrypto.MempoolAcctStepCount()-b0)
	}

	b1 := ncrypto.MempoolAcctStepCount()
	m.ForEachAccountEntrySorted(a1, func(uint64, int) bool { return false })
	if ncrypto.MempoolAcctStepCount()-b1 != 8 {
		t.Fatalf("early-break ForEachAccountEntrySorted steps = %d, want 8", ncrypto.MempoolAcctStepCount()-b1)
	}

	b2 := ncrypto.MempoolAcctStepCount()
	addrs := m.SortedAccounts()
	if len(addrs) != 2 || ncrypto.MempoolAcctStepCount()-b2 != 2 {
		t.Fatalf("SortedAccounts steps = %d, want 2", ncrypto.MempoolAcctStepCount()-b2)
	}

	b3 := ncrypto.MempoolAcctStepCount()
	m.ForEachAllAccountsSorted(func(ncrypto.Address, uint64, int) bool { return false })
	// Sorted 2 accounts + first account's 8 nonces = 10 steps even on immediate break.
	if delta := ncrypto.MempoolAcctStepCount() - b3; delta != 10 {
		t.Fatalf("early-break ForEachAllAccountsSorted steps = %d, want 10", delta)
	}
}

func TestIndexedHeapAndFIFOQueue(t *testing.T) {
	type item struct {
		key int
		idx int
	}
	steps := 0
	h := counted.NewIndexedHeap[*item](
		func(a, b *item) bool { return a.key < b.key },
		func(v *item) int { return v.idx },
		func(v *item, idx int) { v.idx = idx },
		func() { steps++ },
	)
	entries := []*item{{key: 30, idx: -1}, {key: 10, idx: -1}, {key: 20, idx: -1}, {key: 5, idx: -1}}
	for _, e := range entries {
		h.Push(e)
	}
	if top, ok := h.Peek(); !ok || top.key != 5 {
		t.Fatalf("Peek = (%v, %v), want key=5", top, ok)
	}
	if ex, ok := h.PeekMinExcludingRoot(func(v *item) bool { return v.key == 5 }); !ok || ex.key != 10 {
		t.Fatalf("PeekMinExcludingRoot = (%v, %v), want key=10", ex, ok)
	}
	if !h.Remove(entries[3]) || entries[3].idx != -1 {
		t.Fatal("Remove root failed")
	}
	if top, ok := h.Peek(); !ok || top.key != 10 {
		t.Fatalf("Peek after Remove = (%v, %v), want key=10", top, ok)
	}
	if steps == 0 {
		t.Fatal("IndexedHeap onStep hook was never invoked")
	}

	q := counted.NewFIFOQueue[int]()
	for i := 0; i < 200; i++ {
		q.Enqueue(i)
	}
	for i := 0; i < 200; i++ {
		if p, ok := q.Peek(); !ok || p != i {
			t.Fatalf("Peek at %d = (%d, %v)", i, p, ok)
		}
		if d, ok := q.Dequeue(); !ok || d != i {
			t.Fatalf("Dequeue at %d = (%d, %v)", i, d, ok)
		}
	}
	if q.Len() != 0 {
		t.Fatalf("queue len = %d, want 0", q.Len())
	}
}

func TestStateRootBucketsCharging(t *testing.T) {
	var sb counted.StateRootBuckets
	sb.Set(0, make([]byte, 56*3))
	b0 := ncrypto.AccountTableStepCount()
	_ = sb.Get(0)
	if delta := ncrypto.AccountTableStepCount() - b0; delta != 4 {
		t.Fatalf("StateRootBuckets.Get charged %d, want 4 (1 + 3 records)", delta)
	}
}
