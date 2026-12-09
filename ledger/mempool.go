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
	DefaultMaxMempoolSize         = 4096 // Max total executable (pending) transactions
	DefaultMaxQueuedMempoolSize   = 1024 // Separate cap for non-executable (future-nonce) queued txs
	DefaultMaxMempoolPerSender    = 64   // Per-sender executable (pending) cap
	DefaultMaxQueuedPerSender     = 16   // Per-sender non-executable (queued) cap
	DefaultMaxNonceGap            = 64   // Max nonce distance ahead of account head nonce
	DefaultMinMempoolFeeNoets     uint64 = 1_000           // 0.00001 NOE floor (free-slot bootstrap/reveal exempt)
	DefaultQueuedTxLifetimeBlocks uint64 = 64              // Block-height TTL for future-nonce queued txs
	DefaultRBFPriceBumpBps        uint64 = 1_000           // +10% minimum fee bump for same-(Sender, Nonce) RBF
	MaxBlockTxs                          = 2_048           // Consensus per-block tx count cap
	MaxBlockTxBytes               uint64 = 8 * 1024 * 1024 // Consensus per-block tx byte cap (<= MaxFrameBytes/2 = 8 MiB)
)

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
	if tx.Evidence != nil {
		size += 128 + uint64(len(tx.Evidence.OffenderPubKey)) + uint64(len(tx.Evidence.VoteA.Signature)) + uint64(len(tx.Evidence.VoteB.Signature))
	}
	return size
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
	if tx.Type == TxBootstrapCommit || tx.Type == TxEquivocationEvidence {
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
	return len(c.pendingMempool)
}

// QueuedMempoolCount returns the number of non-executable (future-nonce) txs in the mempool.
func (c *Chain) QueuedMempoolCount() int {
	return len(c.queuedMempool)
}

func (c *Chain) syncMempoolView() {
	total := len(c.pendingMempool) + len(c.queuedMempool)
	c.mempool = make([]*Tx, 0, total)
	c.mempool = append(c.mempool, c.pendingMempool...)
	c.mempool = append(c.mempool, c.queuedMempool...)
	c.mempoolIDs = make(map[ncrypto.Hash]struct{}, total)
	for _, tx := range c.mempool {
		c.mempoolIDs[tx.ID()] = struct{}{}
	}
}

func (c *Chain) rebuildMempoolIndex() {
	c.syncMempoolView()
}

func (c *Chain) nextContiguousPendingNonce(sender ncrypto.Address) uint64 {
	next := c.nonces[sender]
	for {
		found := false
		for _, tx := range c.pendingMempool {
			if tx.Sender == sender && tx.Nonce == next {
				next++
				found = true
				break
			}
		}
		if !found {
			return next
		}
	}
}

func (c *Chain) countSenderIn(pool []*Tx, sender ncrypto.Address) int {
	n := 0
	for _, tx := range pool {
		if tx.Sender == sender {
			n++
		}
	}
	return n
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

func (c *Chain) tryReplaceSameNonce(tx *Tx) (replaced bool, err error) {
	// Check pending queue first
	for i, existing := range c.pendingMempool {
		if existing.Sender == tx.Sender && existing.Nonce == tx.Nonce {
			minFee := rbfMinFee(existing.Fee)
			if tx.Fee < minFee {
				return false, fmt.Errorf("%w: got %d < required %d (old %d)", ErrReplacementUnderpriced, tx.Fee, minFee, existing.Fee)
			}
			c.pendingMempool[i] = tx
			c.syncMempoolView()
			return true, nil
		}
	}
	// Check queued pool
	for i, existing := range c.queuedMempool {
		if existing.Sender == tx.Sender && existing.Nonce == tx.Nonce {
			minFee := rbfMinFee(existing.Fee)
			if tx.Fee < minFee {
				return false, fmt.Errorf("%w: got %d < required %d (old %d)", ErrReplacementUnderpriced, tx.Fee, minFee, existing.Fee)
			}
			delete(c.mempoolQueuedAt, existing.ID())
			c.queuedMempool[i] = tx
			if c.mempoolQueuedAt == nil {
				c.mempoolQueuedAt = make(map[ncrypto.Hash]uint64)
			}
			c.mempoolQueuedAt[tx.ID()] = c.Height()
			c.syncMempoolView()
			return true, nil
		}
	}
	return false, nil
}

// findLowestFeePerBytePendingTail finds the lowest fee/byte transaction among
// tail-nonce entries of each sender in pendingMempool so evicting it never
// introduces a nonce gap for any remaining pending sender.
func (c *Chain) findLowestFeePerBytePendingTail() int {
	if len(c.pendingMempool) == 0 {
		return -1
	}
	maxNonceBySender := make(map[ncrypto.Address]uint64)
	for _, tx := range c.pendingMempool {
		if cur, ok := maxNonceBySender[tx.Sender]; !ok || tx.Nonce > cur {
			maxNonceBySender[tx.Sender] = tx.Nonce
		}
	}
	victimIdx := -1
	var victimFee, victimSize uint64
	var victimID ncrypto.Hash
	for i, tx := range c.pendingMempool {
		if tx.Nonce != maxNonceBySender[tx.Sender] {
			continue
		}
		sz := EstimateTxBytes(tx)
		id := tx.ID()
		if victimIdx < 0 ||
			higherFeePerByte(victimFee, victimSize, tx.Fee, sz) ||
			(!higherFeePerByte(tx.Fee, sz, victimFee, victimSize) && bytes.Compare(id[:], victimID[:]) < 0) {
			victimIdx = i
			victimFee = tx.Fee
			victimSize = sz
			victimID = id
		}
	}
	return victimIdx
}

func (c *Chain) findLowestFeePerByteQueued() int {
	if len(c.queuedMempool) == 0 {
		return -1
	}
	victimIdx := -1
	var victimFee, victimSize, victimQueuedAt uint64
	var victimID ncrypto.Hash
	for i, tx := range c.queuedMempool {
		sz := EstimateTxBytes(tx)
		id := tx.ID()
		qAt := c.mempoolQueuedAt[id]
		if victimIdx < 0 ||
			higherFeePerByte(victimFee, victimSize, tx.Fee, sz) ||
			(!higherFeePerByte(tx.Fee, sz, victimFee, victimSize) && (qAt < victimQueuedAt || (qAt == victimQueuedAt && bytes.Compare(id[:], victimID[:]) < 0))) {
			victimIdx = i
			victimFee = tx.Fee
			victimSize = sz
			victimQueuedAt = qAt
			victimID = id
		}
	}
	return victimIdx
}

// promoteQueuedForSender moves contiguous executable transactions for sender
// from queuedMempool into pendingMempool whenever gaps close.
func (c *Chain) promoteQueuedForSender(sender ncrypto.Address) {
	maxPending := c.maxPendingSize()
	maxPerSender := c.maxPendingPerSender()
	for {
		next := c.nextContiguousPendingNonce(sender)
		foundIdx := -1
		for i, qtx := range c.queuedMempool {
			if qtx.Sender == sender && qtx.Nonce == next {
				foundIdx = i
				break
			}
		}
		if foundIdx < 0 {
			return
		}
		if c.countSenderIn(c.pendingMempool, sender) >= maxPerSender {
			return
		}
		cand := c.queuedMempool[foundIdx]
		if len(c.pendingMempool) >= maxPending {
			victimIdx := c.findLowestFeePerBytePendingTail()
			if victimIdx < 0 {
				return
			}
			victim := c.pendingMempool[victimIdx]
			if !higherFeePerByte(cand.Fee, EstimateTxBytes(cand), victim.Fee, EstimateTxBytes(victim)) {
				return
			}
			c.pendingMempool = append(c.pendingMempool[:victimIdx], c.pendingMempool[victimIdx+1:]...)
		}
		c.queuedMempool = append(c.queuedMempool[:foundIdx], c.queuedMempool[foundIdx+1:]...)
		delete(c.mempoolQueuedAt, cand.ID())
		c.pendingMempool = append(c.pendingMempool, cand)
	}
}

// promoteAllQueued scans queuedMempool in deterministic sender order and promotes
// any now-contiguous executable txs into pendingMempool.
func (c *Chain) promoteAllQueued() {
	if len(c.queuedMempool) == 0 {
		return
	}
	seen := make(map[ncrypto.Address]bool)
	var senders []ncrypto.Address
	for _, tx := range c.queuedMempool {
		if !seen[tx.Sender] {
			seen[tx.Sender] = true
			senders = append(senders, tx.Sender)
		}
	}
	sort.Slice(senders, func(i, j int) bool {
		return bytes.Compare(senders[i][:], senders[j][:]) < 0
	})
	for _, s := range senders {
		c.promoteQueuedForSender(s)
	}
}

// selectPendingForBlock returns executable pending transactions ordered by
// descending fee/byte while strictly respecting per-sender nonce ordering
// (go-ethereum TransactionsByPriceAndNonce semantics, 100% deterministic).
func (c *Chain) selectPendingForBlock() []*Tx {
	if len(c.pendingMempool) == 0 {
		return nil
	}
	bySender := make(map[ncrypto.Address][]*Tx)
	var senders []ncrypto.Address
	for _, tx := range c.pendingMempool {
		if _, ok := bySender[tx.Sender]; !ok {
			senders = append(senders, tx.Sender)
		}
		bySender[tx.Sender] = append(bySender[tx.Sender], tx)
	}
	sort.Slice(senders, func(i, j int) bool {
		return bytes.Compare(senders[i][:], senders[j][:]) < 0
	})
	for _, s := range senders {
		list := bySender[s]
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].Nonce < list[j].Nonce
		})
		bySender[s] = list
	}

	heads := make([]int, len(senders))
	ordered := make([]*Tx, 0, len(c.pendingMempool))
	for {
		bestSenderIdx := -1
		var bestTx *Tx
		var bestSize uint64
		for i, s := range senders {
			list := bySender[s]
			if heads[i] >= len(list) {
				continue
			}
			cand := list[heads[i]]
			candSize := EstimateTxBytes(cand)
			if bestSenderIdx < 0 || higherFeePerByte(cand.Fee, candSize, bestTx.Fee, bestSize) {
				bestSenderIdx = i
				bestTx = cand
				bestSize = candSize
			}
		}
		if bestSenderIdx < 0 {
			break
		}
		ordered = append(ordered, bestTx)
		heads[bestSenderIdx]++
	}
	return ordered
}

// SubmitTx verifies ML-DSA-65 authentication, minimum fee, nonce/balance/window
// eligibility, same-nonce RBF price bump, separate pending vs queued capacity
// bounds, and fee/byte eviction before admitting tx.
func (c *Chain) SubmitTx(tx *Tx) error {
	if err := c.CheckTxMempoolEligibility(tx); err != nil {
		return err
	}
	if c.mempoolIDs == nil {
		c.syncMempoolView()
	}
	id := tx.ID()
	if _, exists := c.mempoolIDs[id]; exists {
		return nil
	}

	// Same-(Sender, Nonce) Replace-By-Fee (RBF) requires +10% price bump.
	replaced, err := c.tryReplaceSameNonce(tx)
	if err != nil {
		return err
	}
	if replaced {
		return nil
	}

	nextContig := c.nextContiguousPendingNonce(tx.Sender)
	txSize := EstimateTxBytes(tx)

	if tx.Nonce == nextContig {
		// Executable (pending) queue admission
		maxPerSender := c.maxPendingPerSender()
		if sc := c.countSenderIn(c.pendingMempool, tx.Sender); sc >= maxPerSender {
			return fmt.Errorf("%w: sender %s has %d/%d pending txs", ErrSenderMempoolFull, tx.Sender.Short(), sc, maxPerSender)
		}
		maxPending := c.maxPendingSize()
		if len(c.pendingMempool) >= maxPending {
			victimIdx := c.findLowestFeePerBytePendingTail()
			if victimIdx < 0 {
				return fmt.Errorf("%w: %d/%d", ErrMempoolFull, len(c.pendingMempool), maxPending)
			}
			victim := c.pendingMempool[victimIdx]
			if !higherFeePerByte(tx.Fee, txSize, victim.Fee, EstimateTxBytes(victim)) {
				return fmt.Errorf("%w: %d/%d (fee/byte too low to evict lowest pending tx)", ErrMempoolFull, len(c.pendingMempool), maxPending)
			}
			c.pendingMempool = append(c.pendingMempool[:victimIdx], c.pendingMempool[victimIdx+1:]...)
		}
		c.pendingMempool = append(c.pendingMempool, tx)
		c.promoteQueuedForSender(tx.Sender)
		c.syncMempoolView()
		return nil
	}

	// Non-executable future-nonce (queued) pool admission
	maxQueuedSender := c.maxQueuedPerSender()
	if sc := c.countSenderIn(c.queuedMempool, tx.Sender); sc >= maxQueuedSender {
		return fmt.Errorf("%w: sender %s has %d/%d queued future-nonce txs", ErrSenderMempoolFull, tx.Sender.Short(), sc, maxQueuedSender)
	}
	maxQueued := c.maxQueuedSize()
	if len(c.queuedMempool) >= maxQueued {
		victimIdx := c.findLowestFeePerByteQueued()
		if victimIdx < 0 {
			return fmt.Errorf("%w: queued %d/%d", ErrMempoolFull, len(c.queuedMempool), maxQueued)
		}
		victim := c.queuedMempool[victimIdx]
		if !higherFeePerByte(tx.Fee, txSize, victim.Fee, EstimateTxBytes(victim)) {
			return fmt.Errorf("%w: queued %d/%d (fee/byte too low to evict lowest queued tx)", ErrMempoolFull, len(c.queuedMempool), maxQueued)
		}
		delete(c.mempoolQueuedAt, victim.ID())
		c.queuedMempool = append(c.queuedMempool[:victimIdx], c.queuedMempool[victimIdx+1:]...)
	}
	c.queuedMempool = append(c.queuedMempool, tx)
	if c.mempoolQueuedAt == nil {
		c.mempoolQueuedAt = make(map[ncrypto.Hash]uint64)
	}
	c.mempoolQueuedAt[id] = c.Height()
	c.syncMempoolView()
	return nil
}

// EvictMempoolTx removes a specific transaction ID from pending or queued mempool.
func (c *Chain) EvictMempoolTx(txID ncrypto.Hash) bool {
	for i, tx := range c.pendingMempool {
		if tx.ID() == txID {
			c.pendingMempool = append(c.pendingMempool[:i], c.pendingMempool[i+1:]...)
			c.syncMempoolView()
			return true
		}
	}
	for i, tx := range c.queuedMempool {
		if tx.ID() == txID {
			c.queuedMempool = append(c.queuedMempool[:i], c.queuedMempool[i+1:]...)
			delete(c.mempoolQueuedAt, txID)
			c.syncMempoolView()
			return true
		}
	}
	return false
}

// pruneMempoolAfterBlock removes included, superseded, expired, or TTL-aged
// transactions from pendingMempool and queuedMempool, re-promotes newly
// contiguous queued txs, and updates the synchronized Mempool view.
func (c *Chain) pruneMempoolAfterBlock(includedIDs map[ncrypto.Hash]struct{}, blockHeight uint64) {
	nextH := blockHeight + 1
	activeEp := c.activeEpoch.Epoch()
	_, hC, _, hR, hF := c.schedule.Bounds(activeEp)
	ttl := c.queuedTxLifetimeBlocks()

	keptPending := make([]*Tx, 0, len(c.pendingMempool))
	for _, tx := range c.pendingMempool {
		id := tx.ID()
		if _, done := includedIDs[id]; done {
			continue
		}
		if reason := c.mempoolEvictionReason(tx, nextH, activeEp, hC, hR, hF); reason != "" {
			c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
				TxID:   id,
				Type:   tx.Type,
				Sender: tx.Sender,
				Nonce:  tx.Nonce,
				Height: blockHeight,
				Epoch:  activeEp,
				Reason: reason,
			})
			continue
		}
		keptPending = append(keptPending, tx)
	}
	c.pendingMempool = keptPending

	keptQueued := make([]*Tx, 0, len(c.queuedMempool))
	for _, tx := range c.queuedMempool {
		id := tx.ID()
		if _, done := includedIDs[id]; done {
			delete(c.mempoolQueuedAt, id)
			continue
		}
		if reason := c.mempoolEvictionReason(tx, nextH, activeEp, hC, hR, hF); reason != "" {
			delete(c.mempoolQueuedAt, id)
			c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
				TxID:   id,
				Type:   tx.Type,
				Sender: tx.Sender,
				Nonce:  tx.Nonce,
				Height: blockHeight,
				Epoch:  activeEp,
				Reason: reason,
			})
			continue
		}
		if qAt, ok := c.mempoolQueuedAt[id]; ok && blockHeight >= qAt && blockHeight-qAt >= ttl {
			delete(c.mempoolQueuedAt, id)
			c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
				TxID:   id,
				Type:   tx.Type,
				Sender: tx.Sender,
				Nonce:  tx.Nonce,
				Height: blockHeight,
				Epoch:  activeEp,
				Reason: fmt.Sprintf("queued future-nonce tx expired after %d blocks (TTL %d)", blockHeight-qAt, ttl),
			})
			continue
		}
		keptQueued = append(keptQueued, tx)
	}
	c.queuedMempool = keptQueued

	c.promoteAllQueued()
	c.syncMempoolView()
}
