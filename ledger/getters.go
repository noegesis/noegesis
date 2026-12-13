package ledger

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/counted"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// Read-only getters on Chain (Consensus Invariant #5):
// Every mutable consensus-state field on Chain is unexported so external
// packages (node/, p2p/, cmd/, sim/) cannot mutate balances, nonces, blocks,
// epoch state, validator sets, or slashing state outside ApplyBlock/ProduceBlock*.

func (c *Chain) Schedule() EpochSchedule      { return c.schedule }
func (c *Chain) Policy() protocol.NichePolicy { return c.policy }
func (c *Chain) HasValidators() bool          { return c.validators != nil }
func (c *Chain) ValidatorsHash() ncrypto.Hash { return validatorSetHash(c.validators) }

// ValidatorCount returns the active committee size without copying its keys.
func (c *Chain) ValidatorCount() int {
	if c.validators == nil {
		return 0
	}
	return len(c.validators.Validators)
}

func (c *Chain) Validators() *ValidatorSet          { return c.validators.Clone() }
func (c *Chain) NextValidators() *ValidatorSet      { return c.nextValidators.Clone() }
func (c *Chain) BootstrapValidators() *ValidatorSet { return c.bootstrapValidators.Clone() }
func (c *Chain) StakedValidators() *ValidatorSet    { return c.stakedValidators.Clone() }
func (c *Chain) ValidatorSetAtHeight(height uint64) *ValidatorSet {
	if vs, ok := c.validatorSetAtHeight[height]; ok && vs != nil {
		return vs.Clone()
	}
	return nil
}
func (c *Chain) AutoSyncValidators() bool  { return c.autoSyncValidators }
func (c *Chain) TotalProposerFees() uint64 { return c.totalProposerFees }
func (c *Chain) GetDAChunkWithIndex(h ncrypto.Hash) (uint32, evalvm.WeightTensor, bool) {
	if c.daStore == nil {
		return 0, evalvm.WeightTensor{}, false
	}
	idx, t, ok := c.daStore.GetChunkWithIndex(h)
	if !ok {
		return 0, evalvm.WeightTensor{}, false
	}
	if t.Values != nil {
		t.Values = append([]int32(nil), t.Values...)
	}
	return idx, t, true
}
func (c *Chain) DASSamples() int                { return c.daSamples }
func (c *Chain) BootstrapDifficultyBits() uint8 { return c.policy.BootstrapDifficultyBits }
func (c *Chain) MempoolCount() int {
	if c.mp == nil {
		return 0
	}
	return c.mp.pendingCount + c.mp.queuedCount
}
func (c *Chain) BlockCount() int                       { return c.blocks.Len() }
func (c *Chain) CheckConservation() error              { return c.ledger.CheckConservation() }
func (c *Chain) CheckConservationFull() error          { return c.ledger.CheckConservationFull() }
func (c *Chain) CirculatingSupply() uint64             { return c.ledger.CirculatingSupply() }
func (c *Chain) TotalGenesis() uint64                  { return c.ledger.TotalGenesis() }
func (c *Chain) TotalMinted() uint64                   { return c.ledger.TotalMinted() }
func (c *Chain) TotalBurned() uint64                   { return c.ledger.TotalBurned() }
func (c *Chain) RemainingReserve() uint64              { return c.ledger.RemainingReserve() }
func (c *Chain) BalanceOf(addr ncrypto.Address) uint64 { return c.ledger.BalanceOf(addr) }
func (c *Chain) LockedBondOf(addr ncrypto.Address) uint64 {
	return c.ledger.LockedBondOf(addr)
}
func (c *Chain) ValidatorStakeOf(addr ncrypto.Address) uint64 {
	return c.validatorStakes[addr]
}
func (c *Chain) FreeSlotBanUntil(addr ncrypto.Address) uint64 {
	return c.freeSlotBanUntilEpoch[addr]
}

// GenesisHash returns Block #0's canonical hash (or zero hash if uninitialized).
func (c *Chain) GenesisHash() ncrypto.Hash {
	g, ok := c.blocks.Genesis()
	if !ok || g == nil {
		return ncrypto.Hash{}
	}
	return g.Hash()
}

// TipHash returns the current tip block's canonical hash without cloning the block body.
func (c *Chain) TipHash() ncrypto.Hash {
	tip, ok := c.blocks.Last()
	if !ok || tip == nil {
		return ncrypto.Hash{}
	}
	return tip.Hash()
}

// BlockAt returns a deep copy of the finalized block at height (if 0 <= height < len(blocks)).
// O(1) in total chain length; does not copy unrelated blocks.
func (c *Chain) BlockAt(height uint64) (*Block, bool) {
	if height >= uint64(c.blocks.Len()) {
		return nil, false
	}
	return c.blocks.At(int(height)).Clone(), true
}

// DefaultMaxBlockRange is the hard upper bound enforced inside the library on
// every BlockRange call so callers can NEVER pass a larger limit to bypass it
// and consensus lock holds remain O(1) in total chain length (Round-8 P0 #3).
const DefaultMaxBlockRange uint64 = 128

// DefaultTxLookupLimit is the default height window retained by the commit-maintained
// txID -> height index (analogous to go-ethereum --txlookuplimit).
const DefaultTxLookupLimit uint64 = 65_536

// TxLookupUnlimited disables height-based eviction in the txID index when explicitly requested.
const TxLookupUnlimited uint64 = ^uint64(0)

// maxTouchedHistory bounds per-block touched-address logs retained for incremental
// node snapshot updates.
const maxTouchedHistory uint64 = 256

type txIndexHeightSegment struct {
	height uint64
	ids    []ncrypto.Hash
}

// MempoolTxSummary is a lightweight, zero-brain-copy descriptor of a pending
// or queued mempool transaction for decoupled mempool HTTP snapshots.
type MempoolTxSummary struct {
	ID     ncrypto.Hash
	Type   TxType
	Sender ncrypto.Address
	Nonce  uint64
}

// BlockSummary holds lightweight value-only header and count metadata for a
// committed block without deep-cloning its transaction or evidence slices
// (Consensus Invariant #5; Round-9 P0 #2).
type BlockSummary struct {
	Header  BlockHeader
	Hash    ncrypto.Hash
	TxCount int
	QCVotes int
}

// BlockSummaryAt returns value-only header & count metadata for height h in O(1)
// with zero transaction cloning (Round-9 P0 #2).
func (c *Chain) BlockSummaryAt(h uint64) (BlockSummary, bool) {
	if h >= uint64(c.blocks.Len()) {
		return BlockSummary{}, false
	}
	b := c.blocks.At(int(h))
	if b == nil {
		return BlockSummary{}, false
	}
	qcVotes := 0
	if b.QC != nil {
		qcVotes = len(b.QC.Votes)
	}
	return BlockSummary{
		Header:  b.Header,
		Hash:    b.Hash(),
		TxCount: len(b.Txs),
		QCVotes: qcVotes,
	}, true
}

// BlockRange returns deep copies of finalized blocks in the inclusive range [from, to],
// clamped both to the chain tip and strictly to at most DefaultMaxBlockRange entries.
// The upper bound is enforced by the library; callers cannot supply a larger limit.
func (c *Chain) BlockRange(from, to uint64) []*Block {
	n := uint64(c.blocks.Len())
	if n == 0 || from > to || from >= n {
		return nil
	}
	if to >= n {
		to = n - 1
	}
	if to-from >= DefaultMaxBlockRange {
		to = from + DefaultMaxBlockRange - 1
	}
	out := make([]*Block, 0, to-from+1)
	for h := from; h <= to; h++ {
		out = append(out, c.blocks.At(int(h)).Clone())
	}
	return out
}

// SetTxLookupLimit configures the block-height window retained by the non-consensus
// txID -> height lookup index (0 = DefaultTxLookupLimit; TxLookupUnlimited = unbounded).
func (c *Chain) SetTxLookupLimit(limit uint64) {
	c.txLookupLimit = limit
}

func (c *Chain) effectiveTxLookupLimit() uint64 {
	if c.txLookupLimit == 0 {
		return DefaultTxLookupLimit
	}
	return c.txLookupLimit
}

// TxLocation looks up a finalized transaction by ID in O(1) time using the
// commit-maintained txID -> height index (bounded by TxLookupLimit).
func (c *Chain) TxLocation(id ncrypto.Hash) (TxLocation, bool) {
	return c.txIndex.Get(id)
}

func (c *Chain) indexBlockTxs(blk *Block) {
	if blk == nil || c.txIndex == nil {
		return
	}
	if len(blk.Txs) > 0 {
		blkHash := blk.Hash()
		ids := make([]ncrypto.Hash, 0, len(blk.Txs))
		for txIdx, tx := range blk.Txs {
			if tx == nil {
				continue
			}
			id := tx.ID()
			ids = append(ids, id)
			c.txIndex.Set(id, TxLocation{
				Height:    blk.Header.Height,
				TxIndex:   txIdx,
				BlockHash: blkHash,
				Epoch:     blk.Header.Epoch,
				Type:      tx.Type,
				Sender:    tx.Sender,
				Nonce:     tx.Nonce,
			})
		}
		if len(ids) > 0 {
			if c.txIndexQueue == nil {
				c.txIndexQueue = counted.NewFIFOQueue[txIndexHeightSegment]()
			}
			c.txIndexQueue.Enqueue(txIndexHeightSegment{
				height: blk.Header.Height,
				ids:    ids,
			})
		}
	}
	limit := c.effectiveTxLookupLimit()
	if limit != TxLookupUnlimited && blk.Header.Height >= limit && c.txIndexQueue != nil {
		cutoff := blk.Header.Height - limit
		for {
			front, ok := c.txIndexQueue.Peek()
			if !ok || front.height > cutoff {
				break
			}
			c.txIndexQueue.Dequeue()
			for _, id := range front.ids {
				c.txIndex.Delete(id)
			}
		}
	}
}

func (c *Chain) recordTouchedForHeight(height uint64) {
	ledTouched := c.ledger.DrainTouched()
	total := len(ledTouched) + len(c.blockTouchedExtra)
	var addrs []ncrypto.Address
	if total > 0 {
		// Deduplicate per-block touched addresses so multi-tx blocks from the same
		// senders/proposer emit each unique account once (preventing O(txs)
		// redundant Trie32.Set calls in node snapshot sync).
		seen := make(map[ncrypto.Address]struct{}, 32)
		addrs = make([]ncrypto.Address, 0, 32)
		for _, a := range ledTouched {
			if _, ok := seen[a]; !ok {
				seen[a] = struct{}{}
				addrs = append(addrs, a)
			}
		}
		for _, a := range c.blockTouchedExtra {
			if _, ok := seen[a]; !ok {
				seen[a] = struct{}{}
				addrs = append(addrs, a)
			}
		}
		c.blockTouchedExtra = c.blockTouchedExtra[:0]
	}
	c.storeTouchedHeight(height, addrs)
}

func (c *Chain) storeTouchedHeight(height uint64, addrs []ncrypto.Address) {
	if c.touchedByHeight == nil {
		c.touchedByHeight = make(map[uint64][]ncrypto.Address)
	}
	c.touchedByHeight[height] = addrs
	if height > maxTouchedHistory {
		cutoff := height - maxTouchedHistory
		for _, h := range ncrypto.SortedKeys(c.touchedByHeight) {
			if h <= cutoff {
				delete(c.touchedByHeight, h)
			}
		}
	}
}

// TouchedAccountsAt returns the non-consensus list of accounts whose balance,
// locked bond, nonce, or validator stake changed during block height. Returns
// ok=false if height has been pruned from the recent touched-account window.
func (c *Chain) TouchedAccountsAt(height uint64) ([]ncrypto.Address, bool) {
	if c.touchedByHeight == nil {
		return nil, false
	}
	addrs, ok := c.touchedByHeight[height]
	if !ok {
		return nil, false
	}
	return append([]ncrypto.Address(nil), addrs...), true
}

// BalancesSnapshot returns a deep copy of all non-zero liquid account balances.
func (c *Chain) BalancesSnapshot() map[ncrypto.Address]uint64 {
	return c.ledger.BalancesSnapshot()
}

// LockedBondsSnapshot returns a deep copy of all non-zero escrowed bond balances.
func (c *Chain) LockedBondsSnapshot() map[ncrypto.Address]uint64 {
	return c.ledger.LockedBondsSnapshot()
}

// NoncesSnapshot returns a deep copy of all non-zero account nonces.
func (c *Chain) NoncesSnapshot() map[ncrypto.Address]uint64 {
	out := make(map[ncrypto.Address]uint64, c.nonces.Len())
	c.nonces.ForEachSorted(func(a [32]byte, v uint64) bool {
		if v > 0 {
			out[ncrypto.Address(a)] = v
		}
		return true
	})
	return out
}

// MempoolSummary returns lightweight metadata for all pending and queued mempool
// transactions using cached mempoolEntry IDs (zero SHA-256 recomputation and
// zero deep-cloning of `.noe` brain weights or signatures).
func (c *Chain) MempoolSummary() []MempoolTxSummary {
	if c.mp == nil {
		return nil
	}
	return c.mp.snapshotSummaries()
}

// ValidatorStakesSnapshot returns a deep copy of all active on-chain validator stakes.
func (c *Chain) ValidatorStakesSnapshot() map[ncrypto.Address]uint64 {
	out := make(map[ncrypto.Address]uint64, len(c.validatorStakes))
	for _, a := range ncrypto.SortedAddressKeys(c.validatorStakes) {
		if v := c.validatorStakes[a]; v > 0 {
			out[a] = v
		}
	}
	return out
}

// EpochHistoryLen returns the number of finalized epochs without cloning summaries.
func (c *Chain) EpochHistoryLen() int {
	return len(c.epochHistory)
}

// EpochSummaryAt returns a deep copy of the finalized epoch summary at index idx.
func (c *Chain) EpochSummaryAt(idx int) (*protocol.EpochSummary, bool) {
	if idx < 0 || idx >= len(c.epochHistory) {
		return nil, false
	}
	return c.epochHistory[idx].Clone(), true
}

// BlocksSnapshot returns a deep copy of all finalized blocks.
// Intended for tests only; production code MUST use BlockAt or BlockRange so read latency
// and lock-hold duration remain independent of total chain length (Round-6 P0 #1).
func (c *Chain) BlocksSnapshot() []*Block {
	out := make([]*Block, c.blocks.Len())
	c.forEachBlock(0, func(i int, blk *Block) bool {
		out[i] = blk.Clone()
		return true
	})
	return out
}

// MempoolSnapshot returns a deep copy of the current mempool view.
func (c *Chain) MempoolSnapshot() []*Tx {
	if c.mp == nil {
		return nil
	}
	raw := c.mp.snapshotTxs()
	out := make([]*Tx, len(raw))
	for i, tx := range raw {
		out[i] = tx.Clone()
	}
	return out
}

// EpochHistorySnapshot returns a deep copy of finalized epoch summaries.
func (c *Chain) EpochHistorySnapshot() []*protocol.EpochSummary {
	out := make([]*protocol.EpochSummary, len(c.epochHistory))
	for i, s := range c.epochHistory {
		out[i] = s.Clone()
	}
	return out
}

// UnbondingQueueSnapshot returns a copy of pending validator unbonding entries.
func (c *Chain) UnbondingQueueSnapshot() []UnbondingEntry {
	out := make([]UnbondingEntry, len(c.unbondingQueue))
	copy(out, c.unbondingQueue)
	return out
}

// Active epoch read-only views (Chain never exposes a mutable *protocol.EpochEngine pointer).

func (c *Chain) ActiveEpochNumber() uint64 {
	if c.activeEpoch == nil {
		return 0
	}
	return c.activeEpoch.Epoch()
}

func (c *Chain) ActiveEpochStage() protocol.Stage {
	if c.activeEpoch == nil {
		return 0
	}
	return c.activeEpoch.Stage()
}

func (c *Chain) ActiveEpochFreeSlotsUsed() int {
	if c.activeEpoch == nil {
		return 0
	}
	return c.activeEpoch.FreeSlotsUsed()
}

func (c *Chain) ActiveEpochFutureBlockHash() ncrypto.Hash {
	if c.activeEpoch == nil {
		return ncrypto.Hash{}
	}
	return c.activeEpoch.FutureBlockHash()
}

func (c *Chain) ActiveEpochExamRoot() ncrypto.Hash {
	if c.activeEpoch == nil {
		return ncrypto.Hash{}
	}
	return c.activeEpoch.ExamRoot()
}

func (c *Chain) ActiveEpochNoExamStagnant() bool {
	if c.activeEpoch == nil {
		return false
	}
	return c.activeEpoch.NoExamStagnant()
}

func (c *Chain) ActiveEpochBaseline() *evalvm.Brain {
	if c.activeEpoch == nil {
		return nil
	}
	return c.activeEpoch.Baseline()
}

func (c *Chain) ActiveEpochBaselineManifest() *storage.BrainManifest {
	if c.activeEpoch == nil {
		return nil
	}
	return c.activeEpoch.BaselineManifest()
}

func (c *Chain) ActiveEpochRequiredFreeEntryDifficulty() (uint8, int, error) {
	if c.activeEpoch == nil {
		return c.policy.BootstrapDifficultyBits, 0, nil
	}
	return c.activeEpoch.RequiredFreeEntryDifficulty()
}

func (c *Chain) ActiveEpochHasCandidate(addr ncrypto.Address) bool {
	if c.activeEpoch == nil {
		return false
	}
	return c.activeEpoch.HasCandidate(addr)
}

func (c *Chain) ActiveEpochCandidateCount() int {
	if c.activeEpoch == nil {
		return 0
	}
	return c.activeEpoch.CandidateCount()
}

func (c *Chain) ActiveEpochCanaryExam() *evalvm.Exam {
	if c.activeEpoch == nil {
		return nil
	}
	return c.activeEpoch.CanaryExam()
}

func (c *Chain) ActiveEpochFullExam() *evalvm.Exam {
	if c.activeEpoch == nil {
		return nil
	}
	return c.activeEpoch.FullExam()
}
