package crypto

import "sync/atomic"

// Non-consensus diagnostic execution counters for deterministic mempool and
// cryptographic work assertions (Round-9 P1 #5, Round-10 P2 #8, Round-11 P2 #7).
// Kept in a dedicated file exempted strictly for sync/atomic in the consensus
// AST gate so parallel DomainHash/Verify execution avoids global mutex contention.
var (
	mldsaVerifyCalls atomic.Uint64
	domainHashCalls  atomic.Uint64
)

func incVerifyCallCount() {
	mldsaVerifyCalls.Add(1)
}

func incDomainHashCallCount() {
	domainHashCalls.Add(1)
}

// VerifyCallCount returns the cumulative number of ML-DSA-65 cryptographic
// verifications executed via Verify in this process.
func VerifyCallCount() uint64 {
	return mldsaVerifyCalls.Load()
}

// DomainHashCallCount returns the cumulative number of DomainHash and
// DomainHashFields executions in this process.
func DomainHashCallCount() uint64 {
	return domainHashCalls.Load()
}
