package crypto

import (
	"bytes"
	"encoding/binary"
	"sort"
	"sync"
	"testing"
)

func TestTrie32PersistenceOrderAndDelete(t *testing.T) {
	var empty *Trie32[uint64]
	if empty.Len() != 0 {
		t.Fatalf("nil trie len=%d want 0", empty.Len())
	}
	if _, ok := empty.Get([32]byte{1}); ok {
		t.Fatal("nil trie Get returned ok=true")
	}
	if empty.Delete([32]byte{1}) != nil {
		t.Fatal("nil trie Delete should return nil")
	}

	const n = 2000
	keys := make([][32]byte, n)
	var cur *Trie32[uint64]
	var snapMid *Trie32[uint64]
	for i := 0; i < n; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		keys[i] = DomainHash("trie32-test", buf[:])
		cur = cur.Set(keys[i], uint64(i+1))
		if i == 999 {
			snapMid = cur
		}
	}
	if cur.Len() != n {
		t.Fatalf("cur.Len()=%d want %d", cur.Len(), n)
	}
	if snapMid.Len() != 1000 {
		t.Fatalf("snapMid.Len()=%d want 1000 (immutability violated)", snapMid.Len())
	}

	// Shared-prefix stress: two keys identical in first 63 nibbles, differing at nibble 63.
	var kA, kB [32]byte
	for i := 0; i < 31; i++ {
		kA[i] = 0xab
		kB[i] = 0xab
	}
	kA[31] = 0xcd
	kB[31] = 0xce
	withCollision := cur.Set(kA, 777).Set(kB, 888)
	if v, ok := withCollision.Get(kA); !ok || v != 777 {
		t.Fatalf("kA lookup failed: v=%d ok=%v", v, ok)
	}
	if v, ok := withCollision.Get(kB); !ok || v != 888 {
		t.Fatalf("kB lookup failed: v=%d ok=%v", v, ok)
	}
	if _, ok := cur.Get(kA); ok {
		t.Fatal("updating withCollision mutated cur")
	}

	// Update existing key should preserve Len and old snapshot value.
	updated := withCollision.Set(kA, 999)
	if updated.Len() != withCollision.Len() {
		t.Fatalf("update changed len: %d vs %d", updated.Len(), withCollision.Len())
	}
	if v, _ := withCollision.Get(kA); v != 777 {
		t.Fatalf("old snapshot mutated: got %d want 777", v)
	}
	if v, _ := updated.Get(kA); v != 999 {
		t.Fatalf("updated snapshot got %d want 999", v)
	}

	// Verify ForEachSorted AND Iter match exact bytes.Compare ascending order.
	sortedExpected := make([][32]byte, 0, n+2)
	sortedExpected = append(sortedExpected, keys...)
	sortedExpected = append(sortedExpected, kA, kB)
	sort.Slice(sortedExpected, func(i, j int) bool {
		return bytes.Compare(sortedExpected[i][:], sortedExpected[j][:]) < 0
	})

	var gotForEach [][32]byte
	updated.ForEachSorted(func(k [32]byte, _ uint64) bool {
		gotForEach = append(gotForEach, k)
		return true
	})
	if len(gotForEach) != len(sortedExpected) {
		t.Fatalf("ForEachSorted len=%d want %d", len(gotForEach), len(sortedExpected))
	}
	for i := range sortedExpected {
		if gotForEach[i] != sortedExpected[i] {
			t.Fatalf("ForEachSorted mismatch at %d", i)
		}
	}

	it := updated.Iter()
	var gotIter [][32]byte
	for it.Next() {
		gotIter = append(gotIter, it.Key())
	}
	if len(gotIter) != len(sortedExpected) {
		t.Fatalf("Iter len=%d want %d", len(gotIter), len(sortedExpected))
	}
	for i := range sortedExpected {
		if gotIter[i] != sortedExpected[i] {
			t.Fatalf("Iter mismatch at %d", i)
		}
	}

	// Verify IterPrefixByte partitions all keys identically to full sorted Iter.
	var gotByPrefix [][32]byte
	for p := 0; p < 256; p++ {
		pit := updated.IterPrefixByte(byte(p))
		for pit.Next() {
			if pit.Key()[0] != byte(p) {
				t.Fatalf("IterPrefixByte(%d) yielded wrong prefix byte %d", p, pit.Key()[0])
			}
			gotByPrefix = append(gotByPrefix, pit.Key())
		}
	}
	if len(gotByPrefix) != len(sortedExpected) {
		t.Fatalf("IterPrefixByte total len=%d want %d", len(gotByPrefix), len(sortedExpected))
	}
	for i := range sortedExpected {
		if gotByPrefix[i] != sortedExpected[i] {
			t.Fatalf("IterPrefixByte mismatch at %d", i)
		}
	}

	// Delete half the keys + one collision key, confirm old snapshot untouched and collapse works.
	pruned := updated.Delete(kA)
	if _, ok := pruned.Get(kA); ok {
		t.Fatal("deleted kA still present")
	}
	if v, ok := pruned.Get(kB); !ok || v != 888 {
		t.Fatalf("sibling kB lost after deleting kA: v=%d ok=%v", v, ok)
	}
	for i := 0; i < n; i += 2 {
		pruned = pruned.Delete(keys[i])
	}
	if pruned.Len() != n/2+1 {
		t.Fatalf("pruned.Len()=%d want %d", pruned.Len(), n/2+1)
	}
	if updated.Len() != n+2 {
		t.Fatalf("updated snapshot mutated by Delete: len=%d want %d", updated.Len(), n+2)
	}

	// Concurrent lock-free readers on snapMid + updated while writer mutates pruned.
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				k := keys[(id*131+j)%1000]
				if v, ok := snapMid.Get(k); !ok || v == 0 {
					t.Errorf("concurrent read failed on snapMid")
					return
				}
				if v, ok := updated.Get(kB); !ok || v != 888 {
					t.Errorf("concurrent read failed on updated")
					return
				}
			}
		}(r)
	}
	tmp := pruned
	for i := 0; i < 500; i++ {
		tmp = tmp.Set(keys[i], uint64(i+9999))
	}
	wg.Wait()
	if tmp.Len() < pruned.Len() {
		t.Fatalf("unexpected tmp len %d < %d", tmp.Len(), pruned.Len())
	}
}

// TestR13_P0_3_Trie32IterEarlyExitFlushesVisits verifies Round-13 P0 #3:
// breaking out of Trie32Iter after fewer than 256 nodes immediately flushes
// every visited node into Trie32NodeVisitCount (zero lost visits on early exit).
func TestR13_P0_3_Trie32IterEarlyExitFlushesVisits(t *testing.T) {
	bld := &Trie32Builder[uint64]{}
	for i := 0; i < 64; i++ {
		var k [32]byte
		k[0] = byte(i)
		k[1] = byte(i * 7)
		bld.Set(k, uint64(i))
	}
	tr := bld.Build()

	before := Trie32NodeVisitCount()
	it := tr.Iter()
	seen := 0
	for it.Next() {
		seen++
		if seen == 5 {
			break // early exit well below old 256-node batch threshold
		}
	}
	delta := Trie32NodeVisitCount() - before
	if seen != 5 {
		t.Fatalf("seen=%d want 5", seen)
	}
	if delta < 5 {
		t.Fatalf("early-exit Trie32Iter dropped visit counts: delta=%d want >= 5", delta)
	}
}
