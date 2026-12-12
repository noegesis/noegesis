package crypto

import (
	"encoding/binary"
	"testing"
)

// Round-13 audit C: every Trie32.Get now takes the process-global
// trie32WorkMetrics mutex. Lock-free snapshot readers (HTTP) therefore
// serialize on one lock. Compare -cpu=1 vs -cpu=N ns/op.
func BenchmarkAuditR13CTrie32GetParallel(b *testing.B) {
	var t *Trie32[uint64]
	bld := &Trie32Builder[uint64]{}
	var keys [][32]byte
	for i := 0; i < 200_000; i++ {
		var k [32]byte
		binary.BigEndian.PutUint64(k[:8], uint64(i)*0x9E3779B97F4A7C15)
		bld.Set(k, uint64(i))
		keys = append(keys, k)
	}
	t = bld.Build()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			t.Get(keys[i%len(keys)])
			i++
		}
	})
}
