package ledger

import (
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// ledgerWorkMetrics tracks real execution-point iteration counts across
// blocks, mempool byID, and serialized state-root account buckets (strictly
// non-consensus diagnostic telemetry for deterministic complexity gates,
// Round-12 P0 #3).
var ledgerWorkMetrics struct {
	mu                sync.Mutex
	blockIterSteps    uint64
	mempoolByIDSteps  uint64
	accountTableSteps uint64
}

func addBlockIterSteps(n uint64) {
	if n == 0 {
		return
	}
	ledgerWorkMetrics.mu.Lock()
	ledgerWorkMetrics.blockIterSteps += n
	ledgerWorkMetrics.mu.Unlock()
}

func addMempoolByIDSteps(n uint64) {
	if n == 0 {
		return
	}
	ledgerWorkMetrics.mu.Lock()
	ledgerWorkMetrics.mempoolByIDSteps += n
	ledgerWorkMetrics.mu.Unlock()
}

func addAccountTableSteps(n uint64) {
	if n == 0 {
		return
	}
	ledgerWorkMetrics.mu.Lock()
	ledgerWorkMetrics.accountTableSteps += n
	ledgerWorkMetrics.mu.Unlock()
}

// WorkCounters captures cumulative real execution-point work counters across
// ledger iterators, cryptographic verifications, Tx.ID() hashes, and Trie32
// node visits (Round-12 P0 #3).
type WorkCounters struct {
	BlockIterSteps    uint64
	MempoolByIDSteps  uint64
	AccountTableSteps uint64
	VerifySigCalls    uint64
	TxIDComputes      uint64
	Trie32NodeVisits  uint64
}

// SnapshotWorkCounters returns the current cumulative execution-point counters.
func SnapshotWorkCounters() WorkCounters {
	ledgerWorkMetrics.mu.Lock()
	b := ledgerWorkMetrics.blockIterSteps
	m := ledgerWorkMetrics.mempoolByIDSteps
	a := ledgerWorkMetrics.accountTableSteps
	ledgerWorkMetrics.mu.Unlock()
	return WorkCounters{
		BlockIterSteps:    b,
		MempoolByIDSteps:  m,
		AccountTableSteps: a,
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
		AccountTableSteps: w.AccountTableSteps - before.AccountTableSteps,
		VerifySigCalls:    w.VerifySigCalls - before.VerifySigCalls,
		TxIDComputes:      w.TxIDComputes - before.TxIDComputes,
		Trie32NodeVisits:  w.Trie32NodeVisits - before.Trie32NodeVisits,
	}
}

// forEachBlock is the sole sanctioned counted iterator over c.blocks (enforced
// by TestR12_P0_3_NoDirectRangeOverBlocksMempoolOrAccountTables). Every visited
// block increments ledgerWorkMetrics.blockIterSteps at the real execution point.
func (c *Chain) forEachBlock(fromIdx int, fn func(i int, blk *Block) bool) {
	if fromIdx < 0 {
		fromIdx = 0
	}
	var steps uint64
	for i := fromIdx; i < len(c.blocks); i++ {
		steps++
		if !fn(i, c.blocks[i]) {
			break
		}
	}
	addBlockIterSteps(steps)
}

// forEachByID is the sole sanctioned counted iterator over m.byID (enforced by
// TestR12_P0_3_NoDirectRangeOverBlocksMempoolOrAccountTables). Iterates keys in
// canonical sorted order (Consensus Invariant #4) and counts every visited entry.
func (m *mempoolIndex) forEachByID(fn func(id ncrypto.Hash, e *mempoolEntry) bool) {
	if m == nil || len(m.byID) == 0 {
		return
	}
	var steps uint64
	for _, id := range ncrypto.SortedHashKeys(m.byID) {
		steps++
		if !fn(id, m.byID[id]) {
			break
		}
	}
	addMempoolByIDSteps(steps)
}

// forEachStateRootBucket is the sole sanctioned counted iterator over
// c.stateRootBuckets (enforced by TestR12_P0_3_NoDirectRangeOverBlocksMempoolOrAccountTables).
// Counts 1 bucket step plus the number of serialized 56-byte account records in
// each bucket so any O(accounts) full-table scan is immediately visible.
func (c *Chain) forEachStateRootBucket(fn func(bucket int, data []byte) bool) {
	var steps uint64
	for b := 0; b < len(c.stateRootBuckets); b++ {
		data := c.stateRootBuckets[b]
		steps += 1 + uint64(len(data)/56)
		if !fn(b, data) {
			break
		}
	}
	addAccountTableSteps(steps)
}
