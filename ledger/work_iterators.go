package ledger

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
)

// WorkCounters captures cumulative real execution-point work counters across
// encapsulated ledger containers (counted.BlockLog, counted.HashMap,
// counted.AccountNonceMap, counted.StateRootBuckets), cryptographic
// verifications, Tx.ID() hashes, and lock-free Trie32 node visits
// (Round-12/13 P0 #3).
type WorkCounters struct {
	BlockIterSteps    uint64
	MempoolByIDSteps  uint64
	MempoolAcctSteps  uint64
	AccountTableSteps uint64
	TxIndexIterSteps  uint64
	VerifySigCalls    uint64
	TxIDComputes      uint64
	Trie32NodeVisits  uint64
}

// SnapshotWorkCounters returns the current cumulative lock-free execution-point counters.
func SnapshotWorkCounters() WorkCounters {
	return WorkCounters{
		BlockIterSteps:    ncrypto.BlockIterStepCount(),
		MempoolByIDSteps:  ncrypto.MempoolIterStepCount(),
		MempoolAcctSteps:  ncrypto.MempoolAcctStepCount(),
		AccountTableSteps: ncrypto.AccountTableStepCount(),
		TxIndexIterSteps:  ncrypto.TxIndexIterStepCount(),
		VerifySigCalls:    ncrypto.VerifyCallCount(),
		TxIDComputes:      txIDComputeCount(),
		Trie32NodeVisits:  ncrypto.Trie32NodeVisitCount(),
	}
}

// Delta returns w - before component-wise.
func (w WorkCounters) Delta(before WorkCounters) WorkCounters {
	return WorkCounters{
		BlockIterSteps:    w.BlockIterSteps - before.BlockIterSteps,
		MempoolByIDSteps:  w.MempoolByIDSteps - before.MempoolByIDSteps,
		MempoolAcctSteps:  w.MempoolAcctSteps - before.MempoolAcctSteps,
		AccountTableSteps: w.AccountTableSteps - before.AccountTableSteps,
		TxIndexIterSteps:  w.TxIndexIterSteps - before.TxIndexIterSteps,
		VerifySigCalls:    w.VerifySigCalls - before.VerifySigCalls,
		TxIDComputes:      w.TxIDComputes - before.TxIDComputes,
		Trie32NodeVisits:  w.Trie32NodeVisits - before.Trie32NodeVisits,
	}
}

// forEachBlock iterates c.blocks via counted.BlockLog.ForEach so every visited
// block increments BlockIterStepCount at the real execution point.
func (c *Chain) forEachBlock(fromIdx int, fn func(i int, blk *Block) bool) {
	c.blocks.ForEach(fromIdx, fn)
}

// forEachByID iterates m.byID via counted.HashMap.ForEachSorted in canonical
// sorted order, charging MempoolIterStepCount per visited entry.
func (m *mempoolIndex) forEachByID(fn func(id ncrypto.Hash, e *mempoolEntry) bool) {
	if m == nil {
		return
	}
	m.byID.ForEachSorted(fn)
}

// forEachStateRootBucket iterates c.stateRootBuckets via counted.StateRootBuckets.ForEach,
// charging AccountTableStepCount (1 + records/bucket) at the real execution point.
func (c *Chain) forEachStateRootBucket(fn func(bucket int, data []byte) bool) {
	c.stateRootBuckets.ForEach(fn)
}
