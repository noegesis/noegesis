package crypto

import "sync/atomic"

// Non-consensus diagnostic execution counters for deterministic mempool and
// cryptographic work assertions (Round-9 P1 #5, Round-10 P2 #8, Round-11 P2 #7).
// Kept in a dedicated file exempted strictly for sync/atomic in the consensus
// AST gate so parallel DomainHash/Verify execution avoids global mutex contention.
var (
	mldsaVerifyCalls  atomic.Uint64
	domainHashCalls   atomic.Uint64
	trie32NodeVisits  atomic.Uint64
	blockIterSteps    atomic.Uint64
	mempoolIterSteps  atomic.Uint64
	mempoolAcctSteps  atomic.Uint64
	accountTableSteps atomic.Uint64
	txIndexIterSteps  atomic.Uint64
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

// AddTrie32NodeVisits records n lock-free Trie32 node visits at real execution points.
func AddTrie32NodeVisits(n uint64) {
	if n > 0 {
		trie32NodeVisits.Add(n)
	}
}

// Trie32NodeVisitCount returns the cumulative number of Trie32 nodes visited
// across all Trie32 operations in this process.
func Trie32NodeVisitCount() uint64 {
	return trie32NodeVisits.Load()
}

// AddBlockIterSteps records n lock-free block-log element visits.
func AddBlockIterSteps(n uint64) {
	if n > 0 {
		blockIterSteps.Add(n)
	}
}

// BlockIterStepCount returns cumulative block-log element visits.
func BlockIterStepCount() uint64 {
	return blockIterSteps.Load()
}

// AddMempoolIterSteps records n lock-free mempool container iteration steps.
func AddMempoolIterSteps(n uint64) {
	if n > 0 {
		mempoolIterSteps.Add(n)
	}
}

// MempoolIterStepCount returns cumulative mempool byID/address-map iteration steps.
func MempoolIterStepCount() uint64 {
	return mempoolIterSteps.Load()
}

// AddMempoolAcctSteps records n lock-free mempool AccountNonceMap iteration steps.
func AddMempoolAcctSteps(n uint64) {
	if n > 0 {
		mempoolAcctSteps.Add(n)
	}
}

// MempoolAcctStepCount returns cumulative mempool AccountNonceMap iteration steps.
func MempoolAcctStepCount() uint64 {
	return mempoolAcctSteps.Load()
}

// AddAccountTableSteps records n lock-free account-table / state-root bucket steps.
func AddAccountTableSteps(n uint64) {
	if n > 0 {
		accountTableSteps.Add(n)
	}
}

// AccountTableStepCount returns cumulative account-table / state-root bucket steps.
func AccountTableStepCount() uint64 {
	return accountTableSteps.Load()
}

// AddTxIndexIterSteps records n lock-free txID-index iteration steps.
func AddTxIndexIterSteps(n uint64) {
	if n > 0 {
		txIndexIterSteps.Add(n)
	}
}

// TxIndexIterStepCount returns cumulative txID-index iteration steps.
func TxIndexIterStepCount() uint64 {
	return txIndexIterSteps.Load()
}
