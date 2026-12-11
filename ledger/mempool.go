package ledger

import (
	"bytes"
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// Mempool & block DoS-protection bounds (P0 #4: go-ethereum txpool semantics).
// All limits use pure integer math and block-height TTLs (zero floats, zero wall clock).
const (
	DefaultMaxMempoolSize                = 4096            // Max total executable (pending) transactions
	DefaultMaxQueuedMempoolSize          = 1024            // Separate cap for non-executable (future-nonce) queued txs
	DefaultMaxMempoolPerSender           = 64              // Per-sender executable (pending) cap
	DefaultMaxQueuedPerSender            = 16              // Per-sender non-executable (queued) cap
	DefaultMaxNonceGap                   = 64              // Max nonce distance ahead of account head nonce
	DefaultMinMempoolFeeNoets     uint64 = 1_000           // 0.00001 NOE floor (free-slot bootstrap/reveal/equivocation exempt)
	DefaultQueuedTxLifetimeBlocks uint64 = 64              // Block-height TTL for future-nonce queued txs
	DefaultRBFPriceBumpBps        uint64 = 1_000           // +10% minimum fee bump for same-(Sender, Nonce) RBF
	MaxBlockTxs                          = 2_048           // Consensus per-block tx count cap
	MaxBlockTxBytes               uint64 = 8 * 1024 * 1024 // Consensus per-block tx byte cap (<= MaxFrameBytes/2 = 8 MiB)
	MaxBlockEvidenceCount                = 16              // CometBFT-style per-block equivocation evidence tx cap
	MaxBlockEvidenceBytes         uint64 = 256 * 1024      // CometBFT-style per-block equivocation evidence byte cap (256 KiB)
)

// SubmitTxWorkStats records deterministic, wall-clock-free work counters
// captured at the real execution points (crypto.Verify, (*Tx).ID, and heap
// index transitions) for the most recent Chain.SubmitTx invocation (Round-9 P1 #5).
type SubmitTxWorkStats struct {
	VerifySigCalls  uint64 // Real delta of crypto.Verify() ML-DSA-65 executions during SubmitTx
	TxIDComputes    uint64 // Real delta of (*Tx).ID() hash executions during SubmitTx (incoming + any existing)
	DomainHashCalls uint64 // Real delta of crypto.DomainHash/DomainHashFields executions during SubmitTx
	EvictionTouched uint64 // Heap/index entries inspected or moved during eviction/admission
}

// TotalWork returns the aggregate deterministic work count for SubmitTx.
func (s SubmitTxWorkStats) TotalWork() uint64 {
	return s.VerifySigCalls + s.TxIDComputes + s.DomainHashCalls + s.EvictionTouched
}

// mempoolEntry caches immutable per-transaction metadata (ID, encoded byte size,
// worst-case liquid balance cost, and queued admission height) so hot-path
// SubmitTx, RBF, eviction, and block packing never re-hash or rebuild the pool.
type mempoolEntry struct {
	tx             *Tx
	id             ncrypto.Hash
	size           uint64
	cost           uint64
	queuedAt       uint64
	pending        bool
	pendingHeapIdx int // index in mempoolIndex.pendingTailHeap, or -1 if not present
	queuedHeapIdx  int // index in mempoolIndex.queuedHeap, or -1 if not present
}

// MempoolEventKind classifies a single mempool membership transition emitted on
// Chain's incremental mempool event stream (modeled after go-ethereum txpool
// event feeds, Round-10 P0 #4).
type MempoolEventKind uint8

const (
	MempoolEventAdded MempoolEventKind = iota + 1
	MempoolEventRemoved
)

// MempoolEventReason classifies why a MempoolEvent transition occurred so
// downstream snapshot consumers distinguish internal queue moves (promotion or
// demotion of a still-live tx) from actual pool removals (included, evicted,
// or RBF-replaced) (Round-11 P0 #3).
type MempoolEventReason uint8

const (
	MempoolEventReasonNone MempoolEventReason = iota
	MempoolEventReasonIncluded
	MempoolEventReasonEvicted
	MempoolEventReasonReplaced
	MempoolEventReasonMoved
)

// MempoolEvent records one transaction entering or leaving Chain's mempool so
// node-layer snapshots stay synchronized across HTTP submission, P2P gossip
// admission, RBF replacement, capacity eviction, queue promotion/demotion, and
// post-block pruning without full-pool scans.
type MempoolEvent struct {
	Kind   MempoolEventKind
	Reason MempoolEventReason
	TxID   ncrypto.Hash
	Type   TxType
	Sender ncrypto.Address
	Nonce  uint64
}

// mempoolIndex maintains incremental O(1)/O(log N) indexes over pending
// (executable) and queued (future-nonce) transactions using indexed binary
// min-heaps for O(log N) eviction (zero linear sender scans, zero unsorted map
// iteration, Round-8 P1 #8).
type mempoolIndex struct {
	byID            map[ncrypto.Hash]*mempoolEntry
	pendingByAcct   map[ncrypto.Address]map[uint64]*mempoolEntry
	queuedByAcct    map[ncrypto.Address]map[uint64]*mempoolEntry
	pendingTails    map[ncrypto.Address]*mempoolEntry
	acctTotalCost   map[ncrypto.Address]uint64
	pendingTailHeap []*mempoolEntry
	queuedHeap      []*mempoolEntry
	pendingCount    int
	queuedCount     int
	evictionTouched uint64
	lastSubmitStats SubmitTxWorkStats
	trackEvents     bool
	events          []MempoolEvent
}

func (m *mempoolIndex) recordEvent(kind MempoolEventKind, reason MempoolEventReason, e *mempoolEntry) {
	if m == nil || !m.trackEvents || e == nil || e.tx == nil {
		return
	}
	m.events = append(m.events, MempoolEvent{
		Kind:   kind,
		Reason: reason,
		TxID:   e.id,
		Type:   e.tx.Type,
		Sender: e.tx.Sender,
		Nonce:  e.tx.Nonce,
	})
}

func newMempoolIndex() *mempoolIndex {
	return &mempoolIndex{
		byID:          make(map[ncrypto.Hash]*mempoolEntry),
		pendingByAcct: make(map[ncrypto.Address]map[uint64]*mempoolEntry),
		queuedByAcct:  make(map[ncrypto.Address]map[uint64]*mempoolEntry),
		pendingTails:  make(map[ncrypto.Address]*mempoolEntry),
		acctTotalCost: make(map[ncrypto.Address]uint64),
	}
}

func pendingTailLess(a, b *mempoolEntry) bool {
	if higherFeePerByte(b.tx.Fee, b.size, a.tx.Fee, a.size) {
		return true
	}
	if higherFeePerByte(a.tx.Fee, a.size, b.tx.Fee, b.size) {
		return false
	}
	return bytes.Compare(a.id[:], b.id[:]) < 0
}

func queuedLess(a, b *mempoolEntry) bool {
	if higherFeePerByte(b.tx.Fee, b.size, a.tx.Fee, a.size) {
		return true
	}
	if higherFeePerByte(a.tx.Fee, a.size, b.tx.Fee, b.size) {
		return false
	}
	if a.queuedAt != b.queuedAt {
		return a.queuedAt < b.queuedAt
	}
	return bytes.Compare(a.id[:], b.id[:]) < 0
}

func (m *mempoolIndex) pendingHeapSwap(i, j int) {
	m.pendingTailHeap[i], m.pendingTailHeap[j] = m.pendingTailHeap[j], m.pendingTailHeap[i]
	m.pendingTailHeap[i].pendingHeapIdx = i
	m.pendingTailHeap[j].pendingHeapIdx = j
	m.evictionTouched++
}

func (m *mempoolIndex) pendingHeapSiftUp(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		m.evictionTouched++
		if !pendingTailLess(m.pendingTailHeap[i], m.pendingTailHeap[parent]) {
			break
		}
		m.pendingHeapSwap(i, parent)
		i = parent
	}
}

func (m *mempoolIndex) pendingHeapSiftDown(i int) {
	n := len(m.pendingTailHeap)
	for {
		left := 2*i + 1
		if left >= n {
			break
		}
		smallest := left
		right := left + 1
		if right < n {
			m.evictionTouched++
			if pendingTailLess(m.pendingTailHeap[right], m.pendingTailHeap[left]) {
				smallest = right
			}
		}
		m.evictionTouched++
		if !pendingTailLess(m.pendingTailHeap[smallest], m.pendingTailHeap[i]) {
			break
		}
		m.pendingHeapSwap(i, smallest)
		i = smallest
	}
}

func (m *mempoolIndex) pendingHeapPush(e *mempoolEntry) {
	if e == nil {
		return
	}
	idx := len(m.pendingTailHeap)
	m.pendingTailHeap = append(m.pendingTailHeap, e)
	e.pendingHeapIdx = idx
	m.evictionTouched++
	m.pendingHeapSiftUp(idx)
}

func (m *mempoolIndex) pendingHeapRemove(e *mempoolEntry) {
	if e == nil {
		return
	}
	idx := e.pendingHeapIdx
	n := len(m.pendingTailHeap)
	if idx < 0 || idx >= n || m.pendingTailHeap[idx] != e {
		return
	}
	last := n - 1
	if idx != last {
		m.pendingHeapSwap(idx, last)
	}
	m.pendingTailHeap[last] = nil
	m.pendingTailHeap = m.pendingTailHeap[:last]
	e.pendingHeapIdx = -1
	if idx < len(m.pendingTailHeap) {
		m.pendingHeapSiftDown(idx)
		m.pendingHeapSiftUp(idx)
	}
}

func (m *mempoolIndex) setPendingTail(sender ncrypto.Address, newTail *mempoolEntry) {
	oldTail := m.pendingTails[sender]
	if oldTail == newTail {
		return
	}
	if oldTail != nil {
		m.pendingHeapRemove(oldTail)
	}
	if newTail != nil {
		m.pendingTails[sender] = newTail
		m.pendingHeapPush(newTail)
	} else {
		delete(m.pendingTails, sender)
	}
}

func (m *mempoolIndex) queuedHeapSwap(i, j int) {
	m.queuedHeap[i], m.queuedHeap[j] = m.queuedHeap[j], m.queuedHeap[i]
	m.queuedHeap[i].queuedHeapIdx = i
	m.queuedHeap[j].queuedHeapIdx = j
	m.evictionTouched++
}

func (m *mempoolIndex) queuedHeapSiftUp(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		m.evictionTouched++
		if !queuedLess(m.queuedHeap[i], m.queuedHeap[parent]) {
			break
		}
		m.queuedHeapSwap(i, parent)
		i = parent
	}
}

func (m *mempoolIndex) queuedHeapSiftDown(i int) {
	n := len(m.queuedHeap)
	for {
		left := 2*i + 1
		if left >= n {
			break
		}
		smallest := left
		right := left + 1
		if right < n {
			m.evictionTouched++
			if queuedLess(m.queuedHeap[right], m.queuedHeap[left]) {
				smallest = right
			}
		}
		m.evictionTouched++
		if !queuedLess(m.queuedHeap[smallest], m.queuedHeap[i]) {
			break
		}
		m.queuedHeapSwap(i, smallest)
		i = smallest
	}
}

func (m *mempoolIndex) queuedHeapPush(e *mempoolEntry) {
	if e == nil {
		return
	}
	idx := len(m.queuedHeap)
	m.queuedHeap = append(m.queuedHeap, e)
	e.queuedHeapIdx = idx
	m.evictionTouched++
	m.queuedHeapSiftUp(idx)
}

func (m *mempoolIndex) queuedHeapRemove(e *mempoolEntry) {
	if e == nil {
		return
	}
	idx := e.queuedHeapIdx
	n := len(m.queuedHeap)
	if idx < 0 || idx >= n || m.queuedHeap[idx] != e {
		return
	}
	last := n - 1
	if idx != last {
		m.queuedHeapSwap(idx, last)
	}
	m.queuedHeap[last] = nil
	m.queuedHeap = m.queuedHeap[:last]
	e.queuedHeapIdx = -1
	if idx < len(m.queuedHeap) {
		m.queuedHeapSiftDown(idx)
		m.queuedHeapSiftUp(idx)
	}
}

func (m *mempoolIndex) clone() *mempoolIndex {
	if m == nil {
		return newMempoolIndex()
	}
	out := &mempoolIndex{
		byID:          make(map[ncrypto.Hash]*mempoolEntry, len(m.byID)),
		pendingByAcct: make(map[ncrypto.Address]map[uint64]*mempoolEntry, len(m.pendingByAcct)),
		queuedByAcct:  make(map[ncrypto.Address]map[uint64]*mempoolEntry, len(m.queuedByAcct)),
		pendingTails:  make(map[ncrypto.Address]*mempoolEntry, len(m.pendingTails)),
		acctTotalCost: make(map[ncrypto.Address]uint64, len(m.acctTotalCost)),
		pendingCount:  m.pendingCount,
		queuedCount:   m.queuedCount,
		trackEvents:   m.trackEvents,
	}
	for _, s := range ncrypto.SortedAddressKeys(m.pendingByAcct) {
		src := m.pendingByAcct[s]
		dst := make(map[uint64]*mempoolEntry, len(src))
		var tail *mempoolEntry
		for _, e := range sortedNonceEntries(src) {
			cp := *e
			cp.pendingHeapIdx = -1
			cp.queuedHeapIdx = -1
			dst[cp.tx.Nonce] = &cp
			out.byID[cp.id] = &cp
			tail = &cp
		}
		out.pendingByAcct[s] = dst
		if tail != nil {
			out.setPendingTail(s, tail)
		}
		out.acctTotalCost[s] = m.acctTotalCost[s]
	}
	for _, s := range ncrypto.SortedAddressKeys(m.queuedByAcct) {
		src := m.queuedByAcct[s]
		dst := make(map[uint64]*mempoolEntry, len(src))
		for _, e := range sortedNonceEntries(src) {
			cp := *e
			cp.pendingHeapIdx = -1
			cp.queuedHeapIdx = -1
			dst[cp.tx.Nonce] = &cp
			out.byID[cp.id] = &cp
			out.queuedHeapPush(&cp)
		}
		out.queuedByAcct[s] = dst
		out.acctTotalCost[s] = m.acctTotalCost[s]
	}
	out.evictionTouched = 0
	return out
}

func sortedNonceEntries(acct map[uint64]*mempoolEntry) []*mempoolEntry {
	if len(acct) == 0 {
		return nil
	}
	nonces := ncrypto.SortedKeys(acct)
	out := make([]*mempoolEntry, len(nonces))
	for i, n := range nonces {
		out[i] = acct[n]
	}
	return out
}

func (m *mempoolIndex) recomputePendingTailAfterTailRemoval(sender ncrypto.Address, removedNonce uint64) {
	acct := m.pendingByAcct[sender]
	if len(acct) == 0 {
		m.setPendingTail(sender, nil)
		return
	}
	// Fast O(1) path: pending nonces are contiguous, so when the maximum nonce
	// (tail) is evicted, removedNonce-1 is guaranteed to be the new maximum!
	if removedNonce > 0 {
		if prev, ok := acct[removedNonce-1]; ok {
			m.setPendingTail(sender, prev)
			return
		}
	}
	entries := sortedNonceEntries(acct)
	m.setPendingTail(sender, entries[len(entries)-1])
}

func (m *mempoolIndex) addPending(e *mempoolEntry) {
	m.addPendingWithReason(e, MempoolEventReasonNone)
}

func (m *mempoolIndex) addPendingWithReason(e *mempoolEntry, reason MempoolEventReason) {
	e.pending = true
	e.queuedAt = 0
	e.pendingHeapIdx = -1
	e.queuedHeapIdx = -1
	acct := m.pendingByAcct[e.tx.Sender]
	if acct == nil {
		acct = make(map[uint64]*mempoolEntry)
		m.pendingByAcct[e.tx.Sender] = acct
	}
	acct[e.tx.Nonce] = e
	m.byID[e.id] = e
	m.pendingCount++
	m.acctTotalCost[e.tx.Sender] += e.cost
	if curTail := m.pendingTails[e.tx.Sender]; curTail == nil || e.tx.Nonce >= curTail.tx.Nonce {
		m.setPendingTail(e.tx.Sender, e)
	}
	m.recordEvent(MempoolEventAdded, reason, e)
}

func (m *mempoolIndex) removePending(e *mempoolEntry) {
	m.removePendingWithReason(e, MempoolEventReasonEvicted)
}

func (m *mempoolIndex) removePendingWithReason(e *mempoolEntry, reason MempoolEventReason) {
	sender := e.tx.Sender
	acct := m.pendingByAcct[sender]
	if acct == nil {
		return
	}
	if cur, ok := acct[e.tx.Nonce]; !ok || cur != e {
		return
	}
	delete(acct, e.tx.Nonce)
	delete(m.byID, e.id)
	m.pendingCount--
	m.recordEvent(MempoolEventRemoved, reason, e)
	if m.acctTotalCost[sender] >= e.cost {
		m.acctTotalCost[sender] -= e.cost
	} else {
		m.acctTotalCost[sender] = 0
	}
	if len(acct) == 0 {
		delete(m.pendingByAcct, sender)
		m.setPendingTail(sender, nil)
		if len(m.queuedByAcct[sender]) == 0 {
			delete(m.acctTotalCost, sender)
		}
		return
	}
	if m.pendingTails[sender] == e {
		m.recomputePendingTailAfterTailRemoval(sender, e.tx.Nonce)
	}
}

func (m *mempoolIndex) addQueued(e *mempoolEntry, queuedAt uint64) {
	m.addQueuedWithReason(e, queuedAt, MempoolEventReasonNone)
}

func (m *mempoolIndex) addQueuedWithReason(e *mempoolEntry, queuedAt uint64, reason MempoolEventReason) {
	e.pending = false
	e.queuedAt = queuedAt
	e.pendingHeapIdx = -1
	e.queuedHeapIdx = -1
	acct := m.queuedByAcct[e.tx.Sender]
	if acct == nil {
		acct = make(map[uint64]*mempoolEntry)
		m.queuedByAcct[e.tx.Sender] = acct
	}
	acct[e.tx.Nonce] = e
	m.byID[e.id] = e
	m.queuedCount++
	m.acctTotalCost[e.tx.Sender] += e.cost
	m.queuedHeapPush(e)
	m.recordEvent(MempoolEventAdded, reason, e)
}

func (m *mempoolIndex) removeQueued(e *mempoolEntry) {
	m.removeQueuedWithReason(e, MempoolEventReasonEvicted)
}

func (m *mempoolIndex) removeQueuedWithReason(e *mempoolEntry, reason MempoolEventReason) {
	sender := e.tx.Sender
	acct := m.queuedByAcct[sender]
	if acct == nil {
		return
	}
	if cur, ok := acct[e.tx.Nonce]; !ok || cur != e {
		return
	}
	delete(acct, e.tx.Nonce)
	delete(m.byID, e.id)
	m.queuedHeapRemove(e)
	m.queuedCount--
	m.recordEvent(MempoolEventRemoved, reason, e)
	if m.acctTotalCost[sender] >= e.cost {
		m.acctTotalCost[sender] -= e.cost
	} else {
		m.acctTotalCost[sender] = 0
	}
	if len(acct) == 0 {
		delete(m.queuedByAcct, sender)
		if len(m.pendingByAcct[sender]) == 0 {
			delete(m.acctTotalCost, sender)
		}
	}
}

func (m *mempoolIndex) replaceEntry(oldE, newE *mempoolEntry) {
	sender := oldE.tx.Sender
	newE.pendingHeapIdx = -1
	newE.queuedHeapIdx = -1
	delete(m.byID, oldE.id)
	m.byID[newE.id] = newE
	m.recordEvent(MempoolEventRemoved, MempoolEventReasonReplaced, oldE)
	m.recordEvent(MempoolEventAdded, MempoolEventReasonNone, newE)
	if m.acctTotalCost[sender] >= oldE.cost {
		m.acctTotalCost[sender] = m.acctTotalCost[sender] - oldE.cost + newE.cost
	} else {
		m.acctTotalCost[sender] = newE.cost
	}
	if oldE.pending {
		newE.pending = true
		newE.queuedAt = 0
		m.pendingByAcct[sender][newE.tx.Nonce] = newE
		if m.pendingTails[sender] == oldE {
			m.setPendingTail(sender, newE)
		}
	} else {
		// P0 #4: Queued RBF MUST NOT reset queuedAt TTL!
		m.queuedHeapRemove(oldE)
		newE.pending = false
		newE.queuedAt = oldE.queuedAt
		m.queuedByAcct[sender][newE.tx.Nonce] = newE
		m.queuedHeapPush(newE)
	}
}

func (m *mempoolIndex) snapshotTxs() []*Tx {
	total := m.pendingCount + m.queuedCount
	if total == 0 {
		return nil
	}
	out := make([]*Tx, 0, total)
	for _, s := range ncrypto.SortedAddressKeys(m.pendingByAcct) {
		for _, e := range sortedNonceEntries(m.pendingByAcct[s]) {
			out = append(out, e.tx)
		}
	}
	for _, s := range ncrypto.SortedAddressKeys(m.queuedByAcct) {
		for _, e := range sortedNonceEntries(m.queuedByAcct[s]) {
			out = append(out, e.tx)
		}
	}
	return out
}

func (m *mempoolIndex) snapshotSummaries() []MempoolTxSummary {
	total := m.pendingCount + m.queuedCount
	if total == 0 {
		return nil
	}
	out := make([]MempoolTxSummary, 0, total)
	for _, s := range ncrypto.SortedAddressKeys(m.pendingByAcct) {
		for _, e := range sortedNonceEntries(m.pendingByAcct[s]) {
			out = append(out, MempoolTxSummary{
				ID:     e.id,
				Type:   e.tx.Type,
				Sender: e.tx.Sender,
				Nonce:  e.tx.Nonce,
			})
		}
	}
	for _, s := range ncrypto.SortedAddressKeys(m.queuedByAcct) {
		for _, e := range sortedNonceEntries(m.queuedByAcct[s]) {
			out = append(out, MempoolTxSummary{
				ID:     e.id,
				Type:   e.tx.Type,
				Sender: e.tx.Sender,
				Nonce:  e.tx.Nonce,
			})
		}
	}
	return out
}

// EstimateTxBytes returns a deterministic integer byte-size estimate for tx used
// by fee/byte mempool prioritization and consensus MaxBlockTxBytes enforcement.
// Pure function of tx contents (zero I/O, zero floats, zero wall clock).
func EstimateTxBytes(tx *Tx) uint64 {
	if tx == nil {
		return 0
	}
	// Fixed envelope: Type(1) + Sender(32) + Nonce(8) + Fee(8) + To(32) + Amount(8) + overhead(39) = 128 B
	size := uint64(128) + uint64(len(tx.SenderPubKey)) + uint64(len(tx.Signature))
	if tx.Commitment != nil {
		size += 96 + uint64(len(tx.Commitment.MinerPubKey)) + uint64(len(tx.Commitment.Signature))
	}
	if tx.GenesisTicket != nil {
		size += 128
	}
	if tx.Reveal != nil {
		size += 128 + uint64(len(tx.Reveal.MinerPubKey)) + uint64(len(tx.Reveal.Signature)) + uint64(len(tx.Reveal.ClaimedSteps))*32
		if tx.Reveal.Brain != nil {
			size += uint64(len(tx.Reveal.Brain.Name))
			if tx.Reveal.Brain.Program != nil {
				size += uint64(len(tx.Reveal.Brain.Program.RegisterDims))*4 + uint64(len(tx.Reveal.Brain.Program.Instructions))*16
			}
			if tx.Reveal.Brain.Weights != nil {
				for _, t := range tx.Reveal.Brain.Weights.Tensors {
					size += 32 + t.ByteSize()
				}
			}
		}
	}
	return size
}

// txMaxCost returns the worst-case liquid balance required by tx (fee + value/bond)
// using overflow-checked uint64 arithmetic.
func (c *Chain) txMaxCost(tx *Tx) (uint64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	var extra uint64
	switch tx.Type {
	case TxTransfer, TxValidatorStake:
		extra = tx.Amount
	case TxCommit, TxBootstrapCommit:
		if tx.Commitment != nil {
			extra = tx.Commitment.Bond
		}
	case TxChallenge:
		extra = c.policy.ChallengeBondNoets
	}
	total := tx.Fee + extra
	if total < tx.Fee {
		return 0, ErrInsufficientFunds
	}
	return total, nil
}

// higherFeePerByte compares feeA/sizeA > feeB/sizeB using exact 128-bit integer
// cross-multiplication (feeA * sizeB > feeB * sizeA), zero floats.
func higherFeePerByte(feeA, sizeA, feeB, sizeB uint64) bool {
	if sizeA == 0 {
		sizeA = 1
	}
	if sizeB == 0 {
		sizeB = 1
	}
	hiA, loA := bits.Mul64(feeA, sizeB)
	hiB, loB := bits.Mul64(feeB, sizeA)
	return hiA > hiB || (hiA == hiB && loA > loB)
}

func (c *Chain) ensureMempool() *mempoolIndex {
	if c.mp == nil {
		c.mp = newMempoolIndex()
	}
	return c.mp
}

func (c *Chain) maxPendingSize() int {
	if c.MaxMempoolSize > 0 {
		return c.MaxMempoolSize
	}
	return DefaultMaxMempoolSize
}

func (c *Chain) maxQueuedSize() int {
	if c.MaxQueuedMempoolSize > 0 {
		return c.MaxQueuedMempoolSize
	}
	return DefaultMaxQueuedMempoolSize
}

func (c *Chain) maxPendingPerSender() int {
	if c.MaxMempoolPerSender > 0 {
		return c.MaxMempoolPerSender
	}
	return DefaultMaxMempoolPerSender
}

func (c *Chain) maxQueuedPerSender() int {
	if c.MaxQueuedPerSender > 0 {
		return c.MaxQueuedPerSender
	}
	return DefaultMaxQueuedPerSender
}

func (c *Chain) minMempoolFee() uint64 {
	if c.MinMempoolFeeNoets > 0 {
		return c.MinMempoolFeeNoets
	}
	return DefaultMinMempoolFeeNoets
}

func (c *Chain) queuedTxLifetimeBlocks() uint64 {
	if c.QueuedTxLifetimeBlocks > 0 {
		return c.QueuedTxLifetimeBlocks
	}
	return DefaultQueuedTxLifetimeBlocks
}

func (c *Chain) isZeroFeeExempt(tx *Tx) bool {
	if tx == nil {
		return false
	}
	if tx.Type == TxBootstrapCommit {
		return true
	}
	if tx.Type == TxReveal && c.activeEpoch != nil {
		if bond, ok := c.activeEpoch.CandidateBond(tx.Sender); ok && bond == 0 {
			return true
		}
	}
	return false
}

// PendingMempoolCount returns the number of executable (contiguous-nonce) txs in the mempool.
func (c *Chain) PendingMempoolCount() int {
	if c.mp == nil {
		return 0
	}
	return c.mp.pendingCount
}

// EnableMempoolEvents enables lossless incremental MempoolEvent recording on
// this chain and resets any unconsumed backlog (called once when a node seeds
// its incremental mempool snapshot, Round-10 P0 #4).
func (c *Chain) EnableMempoolEvents() {
	mp := c.ensureMempool()
	mp.trackEvents = true
	mp.events = nil
}

// DrainMempoolEvents atomically returns and clears all mempool membership
// events recorded since the previous drain (across HTTP submit, P2P gossip,
// RBF replacement, capacity eviction, queue promotion/demotion, and post-block
// pruning).
func (c *Chain) DrainMempoolEvents() []MempoolEvent {
	if c.mp == nil || len(c.mp.events) == 0 {
		return nil
	}
	out := c.mp.events
	c.mp.events = nil
	return out
}

// QueuedMempoolCount returns the number of non-executable (future-nonce) txs in the mempool.
func (c *Chain) QueuedMempoolCount() int {
	if c.mp == nil {
		return 0
	}
	return c.mp.queuedCount
}

func (c *Chain) nextContiguousPendingNonce(sender ncrypto.Address) uint64 {
	next := c.NextNonce(sender)
	mp := c.ensureMempool()
	acct := mp.pendingByAcct[sender]
	if len(acct) == 0 {
		return next
	}
	for {
		if _, ok := acct[next]; !ok {
			return next
		}
		next++
	}
}

func rbfMinFee(oldFee uint64) uint64 {
	// Ceiling integer arithmetic for +10% RBF bump (zero floats), strictly > oldFee.
	bump := (oldFee*DefaultRBFPriceBumpBps + protocol.BasisPoints - 1) / protocol.BasisPoints
	if bump == 0 {
		bump = 1
	}
	if oldFee+bump < oldFee {
		return ^uint64(0)
	}
	return oldFee + bump
}

// LastSubmitTxStats returns deterministic work counters from the most recent
// Chain.SubmitTx call (Round-8 P1 #8).
func (c *Chain) LastSubmitTxStats() SubmitTxWorkStats {
	if c.mp == nil {
		return SubmitTxWorkStats{}
	}
	return c.mp.lastSubmitStats
}

// findLowestFeePerBytePendingTail selects the lowest fee/byte tail-nonce entry
// across all senders EXCEPT excludeSender in O(1) using the indexed binary
// min-heap pendingTailHeap (each sender has at most 1 tail entry in the heap,
// so if root belongs to excludeSender, the global non-self minimum is strictly
// min(heap[1], heap[2]); zero linear scan, zero SHA-256 recomputation).
func (m *mempoolIndex) findLowestFeePerBytePendingTail(excludeSender ncrypto.Address) *mempoolEntry {
	n := len(m.pendingTailHeap)
	if n == 0 {
		return nil
	}
	m.evictionTouched++
	root := m.pendingTailHeap[0]
	if root.tx.Sender != excludeSender {
		return root
	}
	var victim *mempoolEntry
	if n > 1 {
		m.evictionTouched++
		victim = m.pendingTailHeap[1]
	}
	if n > 2 {
		m.evictionTouched++
		right := m.pendingTailHeap[2]
		if victim == nil || pendingTailLess(right, victim) {
			victim = right
		}
	}
	return victim
}

// findLowestFeePerByteQueued selects the lowest fee/byte queued entry across
// all senders EXCEPT excludeSender in O(log Q) using queuedHeap (skipping at
// most per-sender queued cap entries if root belongs to excludeSender).
func (m *mempoolIndex) findLowestFeePerByteQueued(excludeSender ncrypto.Address) *mempoolEntry {
	if len(m.queuedHeap) == 0 {
		return nil
	}
	m.evictionTouched++
	if m.queuedHeap[0].tx.Sender != excludeSender {
		return m.queuedHeap[0]
	}
	var skipped []*mempoolEntry
	var victim *mempoolEntry
	for len(m.queuedHeap) > 0 {
		m.evictionTouched++
		top := m.queuedHeap[0]
		if top.tx.Sender != excludeSender {
			victim = top
			break
		}
		m.queuedHeapRemove(top)
		skipped = append(skipped, top)
	}
	for _, s := range skipped {
		m.queuedHeapPush(s)
	}
	return victim
}

// promoteQueuedForSender moves contiguous executable transactions for sender
// from queuedByAcct into pendingByAcct whenever gaps close.
func (c *Chain) promoteQueuedForSender(sender ncrypto.Address) {
	mp := c.ensureMempool()
	maxPending := c.maxPendingSize()
	maxPerSender := c.maxPendingPerSender()
	for {
		qAcct := mp.queuedByAcct[sender]
		if len(qAcct) == 0 {
			return
		}
		next := c.nextContiguousPendingNonce(sender)
		cand, ok := qAcct[next]
		if !ok {
			return
		}
		if len(mp.pendingByAcct[sender]) >= maxPerSender {
			return
		}
		if mp.pendingCount >= maxPending {
			victim := mp.findLowestFeePerBytePendingTail(sender)
			if victim == nil || !higherFeePerByte(cand.tx.Fee, cand.size, victim.tx.Fee, victim.size) {
				return
			}
			mp.removePending(victim)
		}
		mp.removeQueuedWithReason(cand, MempoolEventReasonMoved)
		mp.addPendingWithReason(cand, MempoolEventReasonMoved)
	}
}

// promoteAllQueued scans queued senders in canonical sorted order and promotes
// any now-contiguous executable txs into pending.
func (c *Chain) promoteAllQueued() {
	mp := c.ensureMempool()
	if len(mp.queuedByAcct) == 0 {
		return
	}
	for _, s := range ncrypto.SortedAddressKeys(mp.queuedByAcct) {
		c.promoteQueuedForSender(s)
	}
}

// selectPendingForBlock returns executable pending transactions ordered by
// descending fee/byte while strictly respecting per-sender nonce ordering
// (go-ethereum TransactionsByPriceAndNonce semantics, 100% deterministic).
func (c *Chain) selectPendingForBlock() []*Tx {
	mp := c.ensureMempool()
	if mp.pendingCount == 0 {
		return nil
	}
	senders := ncrypto.SortedAddressKeys(mp.pendingByAcct)
	lists := make([][]*mempoolEntry, len(senders))
	for i, s := range senders {
		lists[i] = sortedNonceEntries(mp.pendingByAcct[s])
	}
	heads := make([]int, len(senders))
	ordered := make([]*Tx, 0, mp.pendingCount)
	for {
		bestSenderIdx := -1
		var bestEntry *mempoolEntry
		for i := range senders {
			if heads[i] >= len(lists[i]) {
				continue
			}
			cand := lists[i][heads[i]]
			if bestSenderIdx < 0 || higherFeePerByte(cand.tx.Fee, cand.size, bestEntry.tx.Fee, bestEntry.size) {
				bestSenderIdx = i
				bestEntry = cand
			}
		}
		if bestSenderIdx < 0 {
			break
		}
		ordered = append(ordered, bestEntry.tx)
		heads[bestSenderIdx]++
	}
	return ordered
}

// SubmitTx verifies ML-DSA-65 authentication, minimum fee, cumulative account
// balance (go-ethereum list.Filter semantics), nonce/window eligibility,
// same-nonce RBF price bump (without resetting queued TTL), separate pending
// vs queued capacity bounds, and non-self fee/byte eviction in incremental O(log N).
func (c *Chain) SubmitTx(tx *Tx) error {
	if tx == nil {
		return ErrNilTx
	}
	// Clone on entry so caller mutations after SubmitTx cannot corrupt mempool
	// entries, produced blocks, or state roots (Consensus Invariant #5, Round-8 P1 #7).
	tx = tx.Clone()
	mp := c.ensureMempool()
	verifyBefore := ncrypto.VerifyCallCount()
	txIDBefore := txIDComputeCount()
	dhBefore := ncrypto.DomainHashCallCount()
	mp.evictionTouched = 0
	mp.lastSubmitStats = SubmitTxWorkStats{}
	defer func() {
		mp.lastSubmitStats.VerifySigCalls = ncrypto.VerifyCallCount() - verifyBefore
		mp.lastSubmitStats.TxIDComputes = txIDComputeCount() - txIDBefore
		mp.lastSubmitStats.DomainHashCalls = ncrypto.DomainHashCallCount() - dhBefore
		mp.lastSubmitStats.EvictionTouched = mp.evictionTouched
	}()

	id := tx.ID()
	if _, exists := mp.byID[id]; exists {
		return nil
	}
	if err := c.CheckTxMempoolEligibility(tx); err != nil {
		return err
	}
	cost, err := c.txMaxCost(tx)
	if err != nil {
		return err
	}
	txSize := EstimateTxBytes(tx)

	// Locate any existing same-(Sender, Nonce) tx for RBF replacement.
	var existing *mempoolEntry
	if acct := mp.pendingByAcct[tx.Sender]; acct != nil {
		existing = acct[tx.Nonce]
	}
	if existing == nil {
		if acct := mp.queuedByAcct[tx.Sender]; acct != nil {
			existing = acct[tx.Nonce]
		}
	}

	// Cumulative per-account balance check across ALL pending + queued txs
	// (defends against zombie-tx balance-draining spam, geth list.Filter).
	curTotal := mp.acctTotalCost[tx.Sender]
	var oldCost uint64
	if existing != nil {
		oldCost = existing.cost
	}
	baseTotal := curTotal - oldCost
	newTotal := baseTotal + cost
	if newTotal < baseTotal || newTotal > c.ledger.BalanceOf(tx.Sender) {
		return fmt.Errorf("%w: cumulative mempool cost %d exceeds balance %d", ErrInsufficientFunds, newTotal, c.ledger.BalanceOf(tx.Sender))
	}

	entry := &mempoolEntry{
		tx:             tx,
		id:             id,
		size:           txSize,
		cost:           cost,
		pendingHeapIdx: -1,
		queuedHeapIdx:  -1,
	}

	// Same-(Sender, Nonce) Replace-By-Fee (RBF) requires +10% price bump and
	// preserves queuedAt TTL for queued entries.
	if existing != nil {
		minFee := rbfMinFee(existing.tx.Fee)
		if tx.Fee < minFee {
			return fmt.Errorf("%w: got %d < required %d (old %d)", ErrReplacementUnderpriced, tx.Fee, minFee, existing.tx.Fee)
		}
		mp.replaceEntry(existing, entry)
		return nil
	}

	nextContig := c.nextContiguousPendingNonce(tx.Sender)
	if tx.Nonce == nextContig {
		maxPerSender := c.maxPendingPerSender()
		if sc := len(mp.pendingByAcct[tx.Sender]); sc >= maxPerSender {
			return fmt.Errorf("%w: sender %s has %d/%d pending txs", ErrSenderMempoolFull, tx.Sender.Short(), sc, maxPerSender)
		}
		maxPending := c.maxPendingSize()
		if mp.pendingCount >= maxPending {
			victim := mp.findLowestFeePerBytePendingTail(tx.Sender)
			if victim == nil {
				return fmt.Errorf("%w: %d/%d (cannot self-evict sender txs)", ErrMempoolFull, mp.pendingCount, maxPending)
			}
			if !higherFeePerByte(tx.Fee, txSize, victim.tx.Fee, victim.size) {
				return fmt.Errorf("%w: %d/%d (fee/byte too low to evict lowest pending tx)", ErrMempoolFull, mp.pendingCount, maxPending)
			}
			mp.removePending(victim)
		}
		mp.addPending(entry)
		c.promoteQueuedForSender(tx.Sender)
		return nil
	}

	// Non-executable future-nonce (queued) pool admission
	maxQueuedSender := c.maxQueuedPerSender()
	if sc := len(mp.queuedByAcct[tx.Sender]); sc >= maxQueuedSender {
		return fmt.Errorf("%w: sender %s has %d/%d queued future-nonce txs", ErrSenderMempoolFull, tx.Sender.Short(), sc, maxQueuedSender)
	}
	maxQueued := c.maxQueuedSize()
	if mp.queuedCount >= maxQueued {
		victim := mp.findLowestFeePerByteQueued(tx.Sender)
		if victim == nil {
			return fmt.Errorf("%w: queued %d/%d (cannot self-evict sender txs)", ErrMempoolFull, mp.queuedCount, maxQueued)
		}
		if !higherFeePerByte(tx.Fee, txSize, victim.tx.Fee, victim.size) {
			return fmt.Errorf("%w: queued %d/%d (fee/byte too low to evict lowest queued tx)", ErrMempoolFull, mp.queuedCount, maxQueued)
		}
		mp.removeQueued(victim)
	}
	mp.addQueued(entry, c.Height())
	return nil
}

// EvictMempoolTx removes a specific transaction ID from pending or queued mempool in O(1).
func (c *Chain) EvictMempoolTx(txID ncrypto.Hash) bool {
	mp := c.ensureMempool()
	e, ok := mp.byID[txID]
	if !ok {
		return false
	}
	if e.pending {
		mp.removePending(e)
	} else {
		mp.removeQueued(e)
	}
	return true
}

// pruneMempoolAfterBlock removes included, superseded, expired, or TTL-aged
// transactions, enforces post-block cumulative balance limits (geth list.Filter),
// demotes any post-gap pending transactions to queued (geth demoteUnexecutables),
// and promotes newly contiguous affordable queued transactions.
func (c *Chain) pruneMempoolAfterBlock(includedIDs map[ncrypto.Hash]struct{}, blockHeight uint64) {
	mp := c.ensureMempool()
	if mp.pendingCount == 0 && mp.queuedCount == 0 {
		return
	}
	nextH := blockHeight + 1
	activeEp := c.activeEpoch.Epoch()
	_, hC, _, hR, hF := c.schedule.Bounds(activeEp)
	ttl := c.queuedTxLifetimeBlocks()

	// Collect all affected senders in canonical sorted order.
	senderSet := make(map[ncrypto.Address]struct{}, len(mp.pendingByAcct)+len(mp.queuedByAcct))
	for _, s := range ncrypto.SortedAddressKeys(mp.pendingByAcct) {
		senderSet[s] = struct{}{}
	}
	for _, s := range ncrypto.SortedAddressKeys(mp.queuedByAcct) {
		senderSet[s] = struct{}{}
	}
	senders := ncrypto.SortedAddressKeys(senderSet)

	recordDrop := func(e *mempoolEntry, reason string) {
		c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
			TxID:   e.id,
			Type:   e.tx.Type,
			Sender: e.tx.Sender,
			Nonce:  e.tx.Nonce,
			Height: blockHeight,
			Epoch:  activeEp,
			Reason: reason,
		})
	}

	maxQueued := c.maxQueuedSize()
	maxQueuedPerSender := c.maxQueuedPerSender()

	for _, sender := range senders {
		bal := c.ledger.BalanceOf(sender)
		expectedNonce := c.NextNonce(sender)
		var runningCost uint64

		// 1. Prune, balance-filter, and demote unexecutables in pending.
		pendingList := sortedNonceEntries(mp.pendingByAcct[sender])
		for _, e := range pendingList {
			if _, done := includedIDs[e.id]; done {
				mp.removePendingWithReason(e, MempoolEventReasonIncluded)
				continue
			}
			if reason := c.mempoolEvictionReason(e.tx, nextH, activeEp, hC, hR, hF); reason != "" {
				mp.removePendingWithReason(e, MempoolEventReasonEvicted)
				recordDrop(e, reason)
				continue
			}
			// Cumulative balance filter (geth list.Filter(costLimit)).
			if runningCost+e.cost < runningCost || runningCost+e.cost > bal {
				mp.removePendingWithReason(e, MempoolEventReasonEvicted)
				recordDrop(e, fmt.Sprintf("%s: cumulative cost exceeds post-block balance %d", ErrInsufficientFunds.Error(), bal))
				continue
			}
			if e.tx.Nonce == expectedNonce {
				// Remains executable and contiguous.
				expectedNonce++
				runningCost += e.cost
				continue
			}
			// Nonce gap opened in pending -> demote to queued (geth demoteUnexecutables)!
			if len(mp.queuedByAcct[sender]) < maxQueuedPerSender && mp.queuedCount < maxQueued {
				mp.removePendingWithReason(e, MempoolEventReasonMoved)
				mp.addQueuedWithReason(e, blockHeight, MempoolEventReasonMoved)
				runningCost += e.cost
			} else {
				mp.removePendingWithReason(e, MempoolEventReasonEvicted)
				recordDrop(e, "demoted after nonce gap and queued pool full")
			}
		}

		// 2. Prune, TTL-expire, and balance-filter queued entries.
		queuedList := sortedNonceEntries(mp.queuedByAcct[sender])
		for _, e := range queuedList {
			if _, done := includedIDs[e.id]; done {
				mp.removeQueuedWithReason(e, MempoolEventReasonIncluded)
				continue
			}
			if reason := c.mempoolEvictionReason(e.tx, nextH, activeEp, hC, hR, hF); reason != "" {
				mp.removeQueuedWithReason(e, MempoolEventReasonEvicted)
				recordDrop(e, reason)
				continue
			}
			if blockHeight >= e.queuedAt && blockHeight-e.queuedAt >= ttl {
				mp.removeQueuedWithReason(e, MempoolEventReasonEvicted)
				recordDrop(e, fmt.Sprintf("queued future-nonce tx expired after %d blocks (TTL %d)", blockHeight-e.queuedAt, ttl))
				continue
			}
			// Include already-counted demoted entries without double counting; for pre-existing queued entries check balance.
			if e.queuedAt != blockHeight {
				if runningCost+e.cost < runningCost || runningCost+e.cost > bal {
					mp.removeQueuedWithReason(e, MempoolEventReasonEvicted)
					recordDrop(e, fmt.Sprintf("%s: cumulative queued cost exceeds post-block balance %d", ErrInsufficientFunds.Error(), bal))
					continue
				}
				runningCost += e.cost
			}
		}
	}

	c.promoteAllQueued()
}
