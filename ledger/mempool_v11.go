package ledger

import ncrypto "github.com/noegesis/noegesis/crypto"

// MempoolV11 shares the existing nonce queues, replacement and fee ordering.
// It holds a read-only view of the last certified state, never a v10 history.
// The peer serializes admission and publication under its chain lock.
type MempoolV11 struct {
	pool   Chain
	height uint64
	solo   bool
}

func NewMempoolV11(state *ExecutionStateV11) *MempoolV11 {
	m := &MempoolV11{}
	m.bind(state)
	return m
}

// PendingNonce returns the first gap without creating an index on a read.
func (m *MempoolV11) PendingNonce(addr ncrypto.Address) uint64 {
	if m.pool.mp == nil {
		return m.pool.NextNonce(addr)
	}
	return m.pool.nextContiguousPendingNonce(addr)
}

func (m *MempoolV11) bind(state *ExecutionStateV11) {
	m.height = state.Height()
	m.solo = state.State.Committee.SoloProposer != (ncrypto.Address{})
	m.pool.ledger = state.State.Bonding.Ledger
	m.pool.policy = state.State.Bonding.Policy
	m.pool.schedule = state.Schedule()
	m.pool.nonces = state.State.Nonces
	m.pool.activeEpoch = state.Epoch
}

// Cap both queues together by canonical bytes. Count limits alone allow
// thousands of independently valid, multi-megabyte reveals.
const maxMempoolBytesV11 = 8 * MaxBlockTxBytes

func (m *MempoolV11) Submit(tx *Tx) (ncrypto.Hash, bool, error) {
	var zero ncrypto.Hash
	if tx != nil && (tx.Type == TxReveal || tx.Type == TxChallenge) && m.pool.activeEpoch.NoExamV11() {
		return zero, false, ErrInvalidTxPayload
	}
	if m.solo && tx != nil && (tx.Type == TxValidatorStake || tx.Type == TxValidatorUnstake) {
		return zero, false, ErrInvalidTxPayload
	}
	size, err := EstimateTxBytesV11(tx)
	if err != nil {
		return zero, false, err
	}
	if size > MaxBlockTxBytes {
		return zero, false, ErrBlockTooLarge
	}
	if err := VerifyTxV11(tx); err != nil {
		return zero, false, err
	}
	id, err := tx.WTxID()
	if err != nil {
		return zero, false, err
	}
	mp := m.pool.ensureMempool()
	if mp.byID.Has(id) {
		return id, false, nil
	}
	if tx.Nonce == ^uint64(0) {
		return zero, false, ErrInvalidNonce
	}
	if err := m.pool.checkMempoolWindow(tx, m.height+1); err != nil {
		return zero, false, err
	}
	existing, _ := mp.pendingByAcct.Get(tx.Sender, tx.Nonce)
	if existing == nil {
		existing, _ = mp.queuedByAcct.Get(tx.Sender, tx.Nonce)
	}
	used := mp.totalBytes
	if existing != nil {
		used -= existing.size
	}
	if size > maxMempoolBytesV11-used {
		return zero, false, ErrMempoolFull
	}
	if err := m.pool.insertVerifiedTx(tx.Clone(), id, size, m.height); err != nil {
		return zero, false, err
	}
	return id, true, nil
}

// PendingCount excludes transactions waiting for a missing nonce.
func (m *MempoolV11) PendingCount() int { return m.pool.PendingMempoolCount() }

// PendingForRelay returns a bounded copy in sender and nonce order. Unlike
// block selection, it does not run fee ordering or include queued nonce gaps.
func (m *MempoolV11) PendingForRelay(limit int) []*Tx {
	mp := m.pool.mp
	if mp == nil || mp.pendingCount == 0 || limit <= 0 {
		return nil
	}
	var txs []*Tx
	var used uint64
	mp.pendingByAcct.ForEachAllAccountsSorted(func(_ ncrypto.Address, _ uint64, e *mempoolEntry) bool {
		if e.size > MaxBlockTxBytes-used {
			return false
		}
		txs = append(txs, e.tx.Clone())
		used += e.size
		return len(txs) < limit
	})
	return txs
}

// Candidates returns an ordered immutable snapshot. Pending entries are
// replaced whole, so later admissions cannot change the selected transactions.
func (m *MempoolV11) Candidates() []*Tx {
	entries := m.pool.selectPendingForBlock()
	txs := make([]*Tx, len(entries))
	for i, e := range entries {
		txs[i] = e.tx.Clone()
	}
	return txs
}

func (m *MempoolV11) Advance(state *ExecutionStateV11) {
	m.bind(state)
	m.pool.LastDroppedTxs = nil
	// A certified transaction advances the sender nonce even if an alternative
	// witness or a replacement occupied that nonce in the local pool.
	m.pool.pruneMempoolAfterBlock(nil, m.height)
}
