package crypto

import (
	"crypto/sha256"
	"testing"
)

func auditR11FDomainHashNoCounter(domain string, parts ...[]byte) Hash {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	for _, p := range parts {
		h.Write(p)
	}
	var out Hash
	h.Sum(out[:0])
	return out
}

var auditR11FSink Hash

func BenchmarkAuditR11FDomainHashCounted(b *testing.B) {
	p := make([]byte, 64)
	for i := 0; i < b.N; i++ {
		auditR11FSink = DomainHash("noegesis/merkle", p)
	}
}
func BenchmarkAuditR11FDomainHashBare(b *testing.B) {
	p := make([]byte, 64)
	for i := 0; i < b.N; i++ {
		auditR11FSink = auditR11FDomainHashNoCounter("noegesis/merkle", p)
	}
}
func BenchmarkAuditR11FDomainHashCountedParallel(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		p := make([]byte, 64)
		var s Hash
		for pb.Next() {
			s = DomainHash("noegesis/merkle", p)
		}
		_ = s
	})
}
func BenchmarkAuditR11FDomainHashBareParallel(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		p := make([]byte, 64)
		var s Hash
		for pb.Next() {
			s = auditR11FDomainHashNoCounter("noegesis/merkle", p)
		}
		_ = s
	})
}
