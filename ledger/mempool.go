package ledger

import (
	"bytes"
	"fmt"
	"math/bits"
	"sort"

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

// mempoolEntry caches immutable per-transaction metadata (ID, encoded byte size,
// worst-case liquid balance cost, and queued admission height) so hot-path
// SubmitTx, RBF, eviction, and block packing never re-hash or rebuild the pool.
type mempoolEntry struct {
	tx       *Tx
	id       ncrypto.Hash
	size     uint64
	cost     uint64
	queuedAt uint64
	pending  bool
}

// mempoolIndex maintains incremental O(1)/O(log S) indexes over pending
// (executable) and queued (future-nonce) transactions with canonically sorted
// sender slices (zero unsorted map iteration).
type mempoolIndex struct {
	byID           map[ncrypto.Hash]*mempoolEntry
	pendingByAcct  map[ncrypto.Address]map[uint64]*mempoolEntry
	queuedByAcct   map[ncrypto.Address]map[uint64]*mempoolEntry
	pendingTails   map[ncrypto.Address]*mempoolEntry
	acctTotalCost  map[ncrypto.Address]uint64
	pendingSenders []ncrypto.Address
	queuedSenders  []ncrypto.Address
	pendingCount   int
	queuedCount    int
	lastRemoved    []ncrypto.Hash // Non-consensus delta of tx IDs evicted/replaced by the latest SubmitTx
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

func (m *mempoolIndex) clone() *mempoolIndex {
	if m == nil {
		return newMempoolIndex()
	}
	out := &mempoolIndex{
		byID:           make(map[ncrypto.Hash]*mempoolEntry, len(m.byID)),
		pendingByAcct:  make(map[ncrypto.Address]map[uint64]*mempoolEntry, len(m.pendingByAcct)),
		queuedByAcct:   make(map[ncrypto.Address]map[uint64]*mempoolEntry, len(m.queuedByAcct)),
		pendingTails:   make(map[ncrypto.Address]*mempoolEntry, len(m.pendingTails)),
		acctTotalCost:  make(map[ncrypto.Address]uint64, len(m.acctTotalCost)),
		pendingSenders: append([]ncrypto.Address(nil), m.pendingSenders...),
		queuedSenders:  append([]ncrypto.Address(nil), m.queuedSenders...),
		pendingCount:   m.pendingCount,
		queuedCount:    m.queuedCount,
	}
	for _, s := range m.pendingSenders {
		src := m.pendingByAcct[s]
		dst := make(map[uint64]*mempoolEntry, len(src))
		var tail *mempoolEntry
		for _, e := range sortedNonceEntries(src) {
			cp := *e
			dst[cp.tx.Nonce] = &cp
			out.byID[cp.id] = &cp
			tail = &cp
		}
		out.pendingByAcct[s] = dst
		if tail != nil {
			out.pendingTails[s] = tail
		}
		out.acctTotalCost[s] = m.acctTotalCost[s]
	}
	for _, s := range m.queuedSenders {
		src := m.queuedByAcct[s]
		dst := make(map[uint64]*mempoolEntry, len(src))
		for _, e := range sortedNonceEntries(src) {
			cp := *e
			dst[cp.tx.Nonce] = &cp
			out.byID[cp.id] = &cp
		}
		out.queuedByAcct[s] = dst
		out.acctTotalCost[s] = m.acctTotalCost[s]
	}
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

func insertSortedAddr(slice []ncrypto.Address, addr ncrypto.Address) []ncrypto.Address {
	idx := sort.Search(len(slice), func(i int) bool {
		return bytes.Compare(slice[i][:], addr[:]) >= 0
	})
	if idx < len(slice) && slice[idx] == addr {
		return slice
	}
	slice = append(slice, ncrypto.Address{})
	copy(slice[idx+1:], slice[idx:])
	slice[idx] = addr
	return slice
}

func removeSortedAddr(slice []ncrypto.Address, addr ncrypto.Address) []ncrypto.Address {
	idx := sort.Search(len(slice), func(i int) bool {
		return bytes.Compare(slice[i][:], addr[:]) >= 0
	})
	if idx < len(slice) && slice[idx] == addr {
		return append(slice[:idx], slice[idx+1:]...)
	}
	return slice
}

func (m *mempoolIndex) recomputePendingTail(sender ncrypto.Address) {
	acct := m.pendingByAcct[sender]
	if len(acct) == 0 {
		delete(m.pendingTails, sender)
		return
	}
	entries := sortedNonceEntries(acct)
	m.pendingTails[sender] = entries[len(entries)-1]
}

func (m *mempoolIndex) addPending(e *mempoolEntry) {
	e.pending = true
	e.queuedAt = 0
	acct := m.pendingByAcct[e.tx.Sender]
	if acct == nil {
		acct = make(map[uint64]*mempoolEntry)
		m.pendingByAcct[e.tx.Sender] = acct
		m.pendingSenders = insertSortedAddr(m.pendingSenders, e.tx.Sender)
	}
	acct[e.tx.Nonce] = e
	m.byID[e.id] = e
	m.pendingCount++
	m.acctTotalCost[e.tx.Sender] += e.cost
	if curTail := m.pendingTails[e.tx.Sender]; curTail == nil || e.tx.Nonce >= curTail.tx.Nonce {
		m.pendingTails[e.tx.Sender] = e
	}
}

func (m *mempoolIndex) removePending(e *mempoolEntry) {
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
	if m.acctTotalCost[sender] >= e.cost {
		m.acctTotalCost[sender] -= e.cost
	} else {
		m.acctTotalCost[sender] = 0
	}
	if len(acct) == 0 {
		delete(m.pendingByAcct, sender)
		delete(m.pendingTails, sender)
		m.pendingSenders = removeSortedAddr(m.pendingSenders, sender)
		if len(m.queuedByAcct[sender]) == 0 {
			delete(m.acctTotalCost, sender)
		}
		return
	}
	if m.pendingTails[sender] == e {
		m.recomputePendingTail(sender)
	}
}

func (m *mempoolIndex) addQueued(e *mempoolEntry, queuedAt uint64) {
	e.pending = false
	e.queuedAt = queuedAt
	acct := m.queuedByAcct[e.tx.Sender]
	if acct == nil {
		acct = make(map[uint64]*mempoolEntry)
		m.queuedByAcct[e.tx.Sender] = acct
		m.queuedSenders = insertSortedAddr(m.queuedSenders, e.tx.Sender)
	}
	acct[e.tx.Nonce] = e
	m.byID[e.id] = e
	m.queuedCount++
	m.acctTotalCost[e.tx.Sender] += e.cost
}

func (m *mempoolIndex) removeQueued(e *mempoolEntry) {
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
	m.queuedCount--
	if m.acctTotalCost[sender] >= e.cost {
		m.acctTotalCost[sender] -= e.cost
	} else {
		m.acctTotalCost[sender] = 0
	}
	if len(acct) == 0 {
		delete(m.queuedByAcct, sender)
		m.queuedSenders = removeSortedAddr(m.queuedSenders, sender)
		if len(m.pendingByAcct[sender]) == 0 {
			delete(m.acctTotalCost, sender)
		}
	}
}

func (m *mempoolIndex) replaceEntry(oldE, newE *mempoolEntry) {
	sender := oldE.tx.Sender
	delete(m.byID, oldE.id)
	m.byID[newE.id] = newE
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
			m.pendingTails[sender] = newE
		}
	} else {
		// P0 #4: Queued RBF MUST NOT reset queuedAt TTL!
		newE.pending = false
		newE.queuedAt = oldE.queuedAt
		m.queuedByAcct[sender][newE.tx.Nonce] = newE
	}
}

func (m *mempoolIndex) snapshotSummaries() []MempoolTxSummary {
	total := m.pendingCount + m.queuedCount
	if total == 0 {
		return nil
	}
	out := make([]MempoolTxSummary, 0, total)
	for _, s := range m.pendingSenders {
		for _, e := range sortedNonceEntries(m.pendingByAcct[s]) {
			out = append(out, MempoolTxSummary{
				ID:     e.id, // cached ID: zero SHA-256 recomputation
				Type:   e.tx.Type,
				Sender: e.tx.Sender,
				Nonce:  e.tx.Nonce,
			})
		}
	}
	for _, s := range m.queuedSenders {
		for _, e := range sortedNonceEntries(m.queuedByAcct[s]) {
			out = append(out, MempoolTxSummary{
				ID:     e.id, // cached ID: zero SHA-256 recomputation
				Type:   e.tx.Type,
				Sender: e.tx.Sender,
				Nonce:  e.tx.Nonce,
			})
		}
	}
	return out
}

func (m *mempoolIndex) snapshotTxs() []*Tx {
	total := m.pendingCount + m.queuedCount
	if total == 0 {
		return nil
	}
	out := make([]*Tx, 0, total)
	for _, s := range m.pendingSenders {
		for _, e := range sortedNonceEntries(m.pendingByAcct[s]) {
			out = append(out, e.tx)
		}
	}
	for _, s := range m.queuedSenders {
		for _, e := range sortedNonceEntries(m.queuedByAcct[s]) {
			out = append(out, e.tx)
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

// findLowestFeePerBytePendingTail selects the lowest fee/byte tail-nonce entry
// across all senders EXCEPT excludeSender (preventing self-eviction and preserving
// nonce contiguity for every remaining sender). Uses cached entry sizes and IDs
// in O(numSenders) with zero SHA-256 recomputation.
func (m *mempoolIndex) findLowestFeePerBytePendingTail(excludeSender ncrypto.Address) *mempoolEntry {
	var victim *mempoolEntry
	for _, s := range m.pendingSenders {
		if s == excludeSender {
			continue
		}
		cand := m.pendingTails[s]
		if cand == nil {
			continue
		}
		if victim == nil ||
			higherFeePerByte(victim.tx.Fee, victim.size, cand.tx.Fee, cand.size) ||
			(!higherFeePerByte(cand.tx.Fee, cand.size, victim.tx.Fee, victim.size) && bytes.Compare(cand.id[:], victim.id[:]) < 0) {
			victim = cand
		}
	}
	return victim
}

// findLowestFeePerByteQueued selects the lowest fee/byte queued entry across
// all senders EXCEPT excludeSender (preventing self-eviction).
func (m *mempoolIndex) findLowestFeePerByteQueued(excludeSender ncrypto.Address) *mempoolEntry {
	var victim *mempoolEntry
	for _, s := range m.queuedSenders {
		if s == excludeSender {
			continue
		}
		for _, cand := range sortedNonceEntries(m.queuedByAcct[s]) {
			if victim == nil ||
				higherFeePerByte(victim.tx.Fee, victim.size, cand.tx.Fee, cand.size) ||
				(!higherFeePerByte(cand.tx.Fee, cand.size, victim.tx.Fee, victim.size) &&
					(cand.queuedAt < victim.queuedAt || (cand.queuedAt == victim.queuedAt && bytes.Compare(cand.id[:], victim.id[:]) < 0))) {
				victim = cand
			}
		}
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
			mp.lastRemoved = append(mp.lastRemoved, victim.id)
		}
		mp.removeQueued(cand)
		mp.addPending(cand)
	}
}

// promoteAllQueued scans queuedSenders in canonical sorted order and promotes
// any now-contiguous executable txs into pending.
func (c *Chain) promoteAllQueued() {
	mp := c.ensureMempool()
	if len(mp.queuedSenders) == 0 {
		return
	}
	senders := append([]ncrypto.Address(nil), mp.queuedSenders...)
	for _, s := range senders {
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
	senders := mp.pendingSenders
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
// vs queued capacity bounds, and non-self fee/byte eviction in incremental O(1)/O(S).
func (c *Chain) SubmitTx(tx *Tx) error {
	if tx == nil {
		return ErrNilTx
	}
	mp := c.ensureMempool()
	mp.lastRemoved = mp.lastRemoved[:0]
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

	// Store a deep clone so callers cannot mutate an already-verified mempool
	// transaction after SubmitTx admission (Consensus Invariant #5).
	entry := &mempoolEntry{
		tx:   tx.Clone(),
		id:   id,
		size: txSize,
		cost: cost,
	}

	// Same-(Sender, Nonce) Replace-By-Fee (RBF) requires +10% price bump and
	// preserves queuedAt TTL for queued entries.
	if existing != nil {
		minFee := rbfMinFee(existing.tx.Fee)
		if tx.Fee < minFee {
			return fmt.Errorf("%w: got %d < required %d (old %d)", ErrReplacementUnderpriced, tx.Fee, minFee, existing.tx.Fee)
		}
		mp.replaceEntry(existing, entry)
		mp.lastRemoved = append(mp.lastRemoved, existing.id)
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
			mp.lastRemoved = append(mp.lastRemoved, victim.id)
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
		mp.lastRemoved = append(mp.lastRemoved, victim.id)
	}
	mp.addQueued(entry, c.Height())
	return nil
}

// DrainLastMempoolRemoved returns and clears the tx IDs evicted or replaced
// during the most recent SubmitTx call so callers can update incremental
// HTTP mempool snapshots in O(1) without scanning the pool (Round-9 P0 #2).
func (c *Chain) DrainLastMempoolRemoved() []ncrypto.Hash {
	if c.mp == nil || len(c.mp.lastRemoved) == 0 {
		return nil
	}
	out := append([]ncrypto.Hash(nil), c.mp.lastRemoved...)
	c.mp.lastRemoved = c.mp.lastRemoved[:0]
	return out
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
	senderSet := make(map[ncrypto.Address]struct{}, len(mp.pendingSenders)+len(mp.queuedSenders))
	senders := make([]ncrypto.Address, 0, len(mp.pendingSenders)+len(mp.queuedSenders))
	for _, s := range mp.pendingSenders {
		senderSet[s] = struct{}{}
		senders = append(senders, s)
	}
	for _, s := range mp.queuedSenders {
		if _, ok := senderSet[s]; !ok {
			senderSet[s] = struct{}{}
			senders = append(senders, s)
		}
	}
	sort.Slice(senders, func(i, j int) bool {
		return bytes.Compare(senders[i][:], senders[j][:]) < 0
	})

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
				mp.removePending(e)
				continue
			}
			if reason := c.mempoolEvictionReason(e.tx, nextH, activeEp, hC, hR, hF); reason != "" {
				mp.removePending(e)
				recordDrop(e, reason)
				continue
			}
			// Cumulative balance filter (geth list.Filter(costLimit)).
			if runningCost+e.cost < runningCost || runningCost+e.cost > bal {
				mp.removePending(e)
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
			mp.removePending(e)
			if len(mp.queuedByAcct[sender]) < maxQueuedPerSender && mp.queuedCount < maxQueued {
				mp.addQueued(e, blockHeight)
				runningCost += e.cost
			} else {
				recordDrop(e, "demoted after nonce gap and queued pool full")
			}
		}

		// 2. Prune, TTL-expire, and balance-filter queued entries.
		queuedList := sortedNonceEntries(mp.queuedByAcct[sender])
		for _, e := range queuedList {
			if _, done := includedIDs[e.id]; done {
				mp.removeQueued(e)
				continue
			}
			if reason := c.mempoolEvictionReason(e.tx, nextH, activeEp, hC, hR, hF); reason != "" {
				mp.removeQueued(e)
				recordDrop(e, reason)
				continue
			}
			if blockHeight >= e.queuedAt && blockHeight-e.queuedAt >= ttl {
				mp.removeQueued(e)
				recordDrop(e, fmt.Sprintf("queued future-nonce tx expired after %d blocks (TTL %d)", blockHeight-e.queuedAt, ttl))
				continue
			}
			// Include already-counted demoted entries without double counting; for pre-existing queued entries check balance.
			if e.queuedAt != blockHeight {
				if runningCost+e.cost < runningCost || runningCost+e.cost > bal {
					mp.removeQueued(e)
					recordDrop(e, fmt.Sprintf("%s: cumulative queued cost exceeds post-block balance %d", ErrInsufficientFunds.Error(), bal))
					continue
				}
				runningCost += e.cost
			}
		}
	}

	c.promoteAllQueued()
}
