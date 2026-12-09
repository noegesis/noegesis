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

func (c *Chain) Schedule() EpochSchedule              { return c.schedule }
func (c *Chain) Policy() protocol.NichePolicy         { return c.policy }
func (c *Chain) Validators() *ValidatorSet            { return c.validators }
func (c *Chain) BootstrapValidators() *ValidatorSet   { return c.bootstrapValidators }
func (c *Chain) StakedValidators() *ValidatorSet      { return c.stakedValidators }
func (c *Chain) AutoSyncValidators() bool             { return c.autoSyncValidators }
func (c *Chain) TotalProposerFees() uint64            { return c.totalProposerFees }
func (c *Chain) DAStore() *storage.CASStore           { return c.daStore }
func (c *Chain) DASSamples() int                      { return c.daSamples }
func (c *Chain) BootstrapDifficultyBits() uint8       { return c.bootstrapDifficultyBits }
func (c *Chain) MempoolCount() int {
	if c.mp == nil {
		return 0
	}
	return c.mp.pendingCount + c.mp.queuedCount
}
func (c *Chain) BlockCount() int                      { return len(c.blocks) }
func (c *Chain) CheckConservation() error             { return c.ledger.CheckConservation() }
func (c *Chain) CirculatingSupply() uint64            { return c.ledger.CirculatingSupply() }
func (c *Chain) TotalGenesis() uint64                 { return c.ledger.TotalGenesis() }
func (c *Chain) TotalMinted() uint64                  { return c.ledger.TotalMinted() }
func (c *Chain) TotalBurned() uint64                  { return c.ledger.TotalBurned() }
func (c *Chain) RemainingReserve() uint64             { return c.ledger.RemainingReserve() }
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

// BlockAt returns the finalized block at height (if 0 <= height < len(blocks)).
func (c *Chain) BlockAt(height uint64) (*Block, bool) {
	if height >= uint64(len(c.blocks)) {
		return nil, false
	}
	return c.blocks[height], true
}

// BlocksSnapshot returns a shallow copy of the finalized block slice so callers
// cannot mutate Chain's internal blocks slice.
func (c *Chain) BlocksSnapshot() []*Block {
	out := make([]*Block, len(c.blocks))
	copy(out, c.blocks)
	return out
}

// MempoolSnapshot returns a shallow copy of the current mempool view.
func (c *Chain) MempoolSnapshot() []*Tx {
	if c.mp == nil {
		return nil
	}
	return c.mp.snapshotTxs()
}

// EpochHistorySnapshot returns a shallow copy of finalized epoch summaries.
func (c *Chain) EpochHistorySnapshot() []*protocol.EpochSummary {
	out := make([]*protocol.EpochSummary, len(c.epochHistory))
	copy(out, c.epochHistory)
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
