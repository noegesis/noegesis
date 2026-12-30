package ledger

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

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

// PreparedMempoolTxV11 owns the verified witness. No caller-supplied
// transaction, size or ID can be substituted between verification and admission.
type PreparedMempoolTxV11 struct {
	tx   *Tx
	id   ncrypto.Hash
	size uint64
}

// PrepareMempoolTxV11 performs only state-independent work. In particular,
// preparation does not reserve a nonce, a queue slot or a place in an epoch.
func PrepareMempoolTxV11(tx *Tx) (*PreparedMempoolTxV11, error) {
	size, err := EstimateTxBytesV11(tx)
	if err != nil {
		return nil, err
	}
	if size > MaxBlockTxBytes {
		return nil, ErrBlockTooLarge
	}
	tx = tx.Clone()
	if err := VerifyTxV11(tx); err != nil {
		return nil, err
	}
	id, err := tx.WTxID()
	if err != nil {
		return nil, err
	}
	return &PreparedMempoolTxV11{tx: tx, id: id, size: size}, nil
}

// CheckTxType preserves the early rejection of transactions forbidden by
// the epoch or committee. The caller must hold a read lock on live state.
func (m *MempoolV11) CheckTxType(kind TxType) error {
	switch kind {
	case TxReveal, TxChallenge:
		if m.pool.activeEpoch.NoExamV11() {
			return ErrInvalidTxPayload
		}
	case TxValidatorStake, TxValidatorUnstake:
		if m.solo {
			return ErrInvalidTxPayload
		}
	}
	return nil
}

func (m *MempoolV11) Submit(tx *Tx) (ncrypto.Hash, bool, error) {
	if tx != nil {
		if err := m.CheckTxType(tx.Type); err != nil {
			return ncrypto.Hash{}, false, err
		}
	}
	prepared, err := PrepareMempoolTxV11(tx)
	if err != nil {
		return ncrypto.Hash{}, false, err
	}
	return m.SubmitPrepared(prepared)
}

// SubmitPrepared runs every state-dependent check against the current tip
// under the same lock as insertion. Pending entries are immutable.
func (m *MempoolV11) SubmitPrepared(prepared *PreparedMempoolTxV11) (ncrypto.Hash, bool, error) {
	var zero ncrypto.Hash
	if prepared == nil || prepared.tx == nil {
		return zero, false, ErrNilTx
	}
	tx, id, size := prepared.tx, prepared.id, prepared.size
	// A certificate may have arrived during signature verification.
	if err := m.CheckTxType(tx.Type); err != nil {
		return zero, false, err
	}
	// The witness is valid in isolation, but its signed tier must also
	// match this chain. A wrong-tier free commit would otherwise reserve
	// a nonce that a zero-balance sender cannot replace for a higher fee.
	tier := m.pool.policy.Tier.TierID
	switch tx.Type {
	case TxCommit, TxBootstrapCommit:
		if tx.Commitment.Tier != tier {
			return zero, false, protocol.ErrTierMismatch
		}
	case TxReveal:
		if tx.Reveal.Tier != tier {
			return zero, false, protocol.ErrTierMismatch
		}
	case TxChallenge:
		if tx.ChallengeTier != tier {
			return zero, false, protocol.ErrTierMismatch
		}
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
	if err := m.pool.insertVerifiedTx(tx, id, size, m.height); err != nil {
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
