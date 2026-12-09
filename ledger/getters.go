package ledger

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// Read-only getters on Chain (Consensus Invariant #5):
// Every mutable consensus-state field on Chain is unexported so external
// packages (node/, p2p/, cmd/, sim/) cannot mutate balances, nonces, blocks,
// epoch state, validator sets, or slashing state outside ApplyBlock/ProduceBlock*.

func (c *Chain) Schedule() EpochSchedule            { return c.schedule }
func (c *Chain) Policy() protocol.NichePolicy       { return c.policy }
func (c *Chain) HasValidators() bool                { return c.validators != nil }
func (c *Chain) ValidatorsHash() ncrypto.Hash       { return validatorSetHash(c.validators) }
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
func (c *Chain) BootstrapDifficultyBits() uint8 { return c.bootstrapDifficultyBits }
func (c *Chain) MempoolCount() int {
	if c.mp == nil {
		return 0
	}
	return c.mp.pendingCount + c.mp.queuedCount
}
func (c *Chain) BlockCount() int                       { return len(c.blocks) }
func (c *Chain) CheckConservation() error              { return c.ledger.CheckConservation() }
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
	if len(c.blocks) == 0 {
		return ncrypto.Hash{}
	}
	return c.blocks[0].Hash()
}

// TipHash returns the current tip block's canonical hash without cloning the block body.
func (c *Chain) TipHash() ncrypto.Hash {
	if len(c.blocks) == 0 {
		return ncrypto.Hash{}
	}
	return c.blocks[len(c.blocks)-1].Hash()
}

// BlockAt returns a deep copy of the finalized block at height (if 0 <= height < len(blocks)).
// O(1) in total chain length; does not copy unrelated blocks.
func (c *Chain) BlockAt(height uint64) (*Block, bool) {
	if height >= uint64(len(c.blocks)) {
		return nil, false
	}
	return c.blocks[height].Clone(), true
}

// DefaultMaxBlockRange is the standard upper bound on blocks returned by a
// single BlockRange call so consensus lock holds stay O(1) in total chain length.
const DefaultMaxBlockRange uint64 = 128

// BlockRange returns deep copies of finalized blocks in the inclusive range [from, to],
// clamped both to the chain tip and to at most maxBlocks entries (returning nil when
// maxBlocks == 0). O(min(to - from + 1, maxBlocks)) and independent of total chain length.
func (c *Chain) BlockRange(from, to, maxBlocks uint64) []*Block {
	n := uint64(len(c.blocks))
	if n == 0 || maxBlocks == 0 || from > to || from >= n {
		return nil
	}
	if to >= n {
		to = n - 1
	}
	if to-from >= maxBlocks {
		to = from + maxBlocks - 1
	}
	out := make([]*Block, 0, to-from+1)
	for h := from; h <= to; h++ {
		out = append(out, c.blocks[h].Clone())
	}
	return out
}

// TxLocation looks up a finalized transaction by ID in O(1) time using the
// commit-maintained txID -> height index.
func (c *Chain) TxLocation(id ncrypto.Hash) (TxLocation, bool) {
	if c.txIndex == nil {
		return TxLocation{}, false
	}
	loc, ok := c.txIndex[id]
	return loc, ok
}

func (c *Chain) indexBlockTxs(blk *Block) {
	if blk == nil || len(blk.Txs) == 0 {
		return
	}
	blkHash := blk.Hash()
	for txIdx, tx := range blk.Txs {
		if tx == nil {
			continue
		}
		c.txIndex[tx.ID()] = TxLocation{
			Height:    blk.Header.Height,
			TxIndex:   txIdx,
			BlockHash: blkHash,
			Epoch:     blk.Header.Epoch,
			Type:      tx.Type,
			Sender:    tx.Sender,
			Nonce:     tx.Nonce,
		}
	}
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
	out := make(map[ncrypto.Address]uint64, len(c.nonces))
	for _, a := range ncrypto.SortedAddressKeys(c.nonces) {
		if v := c.nonces[a]; v > 0 {
			out[a] = v
		}
	}
	return out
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
	out := make([]*Block, len(c.blocks))
	for i, blk := range c.blocks {
		out[i] = blk.Clone()
	}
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
		return c.bootstrapDifficultyBits, 0, nil
	}
	return c.activeEpoch.RequiredFreeEntryDifficulty(c.bootstrapDifficultyBits)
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

// SetGenesisBootstrapDifficultyBits configures the genesis bootstrap micro-PoW
// difficulty BEFORE block #1 is produced (refused once Height() > 0).
func (c *Chain) SetGenesisBootstrapDifficultyBits(bits uint8) error {
	if c.Height() > 0 {
		return fmt.Errorf("%w: cannot change bootstrap difficulty after height 0", ErrInvalidBlock)
	}
	c.bootstrapDifficultyBits = bits
	return nil
}
