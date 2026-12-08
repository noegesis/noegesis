package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// UnbondingEntry records validator stake locked in the post-unstake unbonding
// queue where it remains 100% slashable until UnlockHeight (Phase A8 / E2).
type UnbondingEntry struct {
	Validator    ncrypto.Address
	Amount       uint64
	UnlockHeight uint64
}

// EquivocationKey uniquely identifies a slashed double-sign offense (Offender, Height).
type EquivocationKey struct {
	Offender ncrypto.Address
	Height   uint64
}

// TxRejection records why a mempool transaction was dropped during block
// proposal or evicted during block application (operational telemetry; not part
// of consensus StateRoot).
type TxRejection struct {
	TxID   ncrypto.Hash
	Type   TxType
	Sender ncrypto.Address
	Nonce  uint64
	Height uint64
	Epoch  uint64
	Reason string
}

// Mempool DoS-protection bounds (default values used when Chain.MaxMempoolSize
// or Chain.MaxMempoolPerSender are zero).
const (
	DefaultMaxMempoolSize      = 4096
	DefaultMaxMempoolPerSender = 64
	DefaultMaxNonceGap         = 64
)

// Chain couples Noegesis's Fast Layer post-quantum blockchain with the Slow Layer
// seven-stage evolutionary EpochEngine. All state transitions are pure functions
// of block data (zero I/O, zero callbacks, zero wall clock).
type Chain struct {
	Schedule                EpochSchedule
	Policy                  protocol.NichePolicy
	Validators              *ValidatorSet                   // Active multi-validator BFT committee (nil = single-proposer devnet mode)
	BootstrapValidators     *ValidatorSet                   // Optional genesis bootstrap committee (non-spendable bootstrap weight)
	StakedValidators        *ValidatorSet                   // Live committee derived from on-chain TxValidatorStake/Unstake
	AutoSyncValidators      bool                            // When true, StakedValidators activates as Validators on the next block
	ValidatorStakes         map[ncrypto.Address]uint64      // Active bonded stake per validator address
	ValidatorPubKeys        map[ncrypto.Address][]byte      // Registered ML-DSA-65 pubkey per bonded validator
	ValidatorSetAtHeight    map[uint64]*ValidatorSet        // Historical committee snapshot governing each block height
	UnbondingQueue          []UnbondingEntry                // Validator unstake entries locked for 1 full epoch (slashable)
	SlashedEquivocations    map[EquivocationKey]bool        // Deduplicates processed TxEquivocationEvidence per (offender, height)
	FreeSlotBanUntilEpoch   map[ncrypto.Address]uint64      // Cooldown ban on zero-bond free slots after fraudulent free-slot claim
	TotalProposerFees       uint64                          // Cumulative Fast Layer fees awarded to block proposers (50% share)
	Ledger                  *protocol.Ledger
	Nonces                  map[ncrypto.Address]uint64
	Blocks                  []*Block
	Mempool                 []*Tx
	mempoolIDs              map[ncrypto.Hash]struct{} // O(1) mempool dedup index
	MaxMempoolSize          int                       // Global mempool tx cap (0 = DefaultMaxMempoolSize)
	MaxMempoolPerSender     int                       // Per-sender mempool tx cap (0 = DefaultMaxMempoolPerSender)
	LastDroppedTxs          []TxRejection             // Non-consensus operational log of txs dropped/evicted on the last block
	ActiveEpoch             *protocol.EpochEngine
	EpochHistory            []*protocol.EpochSummary
	DAStore                 *storage.CASStore
	DASSamples              int
	BootstrapDifficultyBits uint8

	// Immutable genesis inputs retained so VerifyChain() can deterministically
	// replay the entire chain from height 0 -> Tip.
	genesisBalances map[ncrypto.Address]uint64
	genesisBaseline *evalvm.Brain
}

// NewChain initializes a Genesis chain at height 0 with the initial open-source
// baseline brain and seeded genesis balances (no genesis bootstrap committee).
func NewChain(
	schedule EpochSchedule,
	policy protocol.NichePolicy,
	genesisProposer *ncrypto.KeyPair,
	genesisBalances map[ncrypto.Address]uint64,
	genesisBaseline *evalvm.Brain,
) (*Chain, error) {
	return NewChainWithCommittee(schedule, policy, genesisProposer, genesisBalances, genesisBaseline, nil)
}

// NewChainWithCommittee initializes a Genesis chain at height 0 committing an
// optional genesis BFT bootstrap committee directly into Block #0's StateRoot
// and GenesisHash (SPEC-003 §3.8), so nodes with mismatched committees reject
// each other at MsgHello before exchanging blocks or votes.
func NewChainWithCommittee(
	schedule EpochSchedule,
	policy protocol.NichePolicy,
	genesisProposer *ncrypto.KeyPair,
	genesisBalances map[ncrypto.Address]uint64,
	genesisBaseline *evalvm.Brain,
	bootstrapValidators *ValidatorSet,
) (*Chain, error) {
	if err := schedule.Validate(); err != nil {
		return nil, err
	}

	led := protocol.NewLedger()
	// Deterministic sorted genesis seeding
	addrs := make([]ncrypto.Address, 0, len(genesisBalances))
	for a := range genesisBalances {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return bytes.Compare(addrs[i][:], addrs[j][:]) < 0
	})
	for _, a := range addrs {
		led.CreditGenesis(a, genesisBalances[a])
	}

	ep1, err := protocol.NewEpochEngine(1, policy, led, genesisBaseline)
	if err != nil {
		return nil, err
	}

	genBalancesCopy := make(map[ncrypto.Address]uint64, len(genesisBalances))
	for a, bal := range genesisBalances {
		genBalancesCopy[a] = bal
	}

	c := &Chain{
		Schedule:                schedule,
		Policy:                  policy,
		Validators:              bootstrapValidators,
		BootstrapValidators:     bootstrapValidators,
		ValidatorStakes:         make(map[ncrypto.Address]uint64),
		ValidatorPubKeys:        make(map[ncrypto.Address][]byte),
		ValidatorSetAtHeight:    make(map[uint64]*ValidatorSet),
		SlashedEquivocations:    make(map[EquivocationKey]bool),
		FreeSlotBanUntilEpoch:   make(map[ncrypto.Address]uint64),
		Ledger:                  led,
		Nonces:                  make(map[ncrypto.Address]uint64),
		mempoolIDs:              make(map[ncrypto.Hash]struct{}),
		ActiveEpoch:             ep1,
		BootstrapDifficultyBits: DefaultBootstrapDifficultyBits,
		genesisBalances:         genBalancesCopy,
		genesisBaseline:         genesisBaseline,
	}

	// Seal Genesis block at Height 0
	genesisHeader := BlockHeader{
		Height:             0,
		PrevHash:           ncrypto.Hash{},
		Epoch:              0,
		TimestampUnix:      0,
		TxRoot:             ComputeTxRoot(nil),
		StateRoot:          c.ComputeStateRoot(),
		BaselineArchHash:   genesisBaseline.ArchHash(),
		BaselineWeightRoot: genesisBaseline.WeightRoot(),
		Proposer:           genesisProposer.Address,
	}
	sig, err := genesisProposer.SignDeterministic(ContextBlock, genesisHeader.Encode())
	if err != nil {
		return nil, err
	}
	c.Blocks = []*Block{{
		Header:         genesisHeader,
		ProposerPubKey: genesisProposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}}

	return c, nil
}

// Height returns the latest sealed block height.
func (c *Chain) Height() uint64 {
	return c.Blocks[len(c.Blocks)-1].Header.Height
}

// Tip returns the latest sealed block.
func (c *Chain) Tip() *Block {
	return c.Blocks[len(c.Blocks)-1]
}

// NextNonce returns the expected next nonce for account addr.
func (c *Chain) NextNonce(addr ncrypto.Address) uint64 {
	return c.Nonces[addr]
}

// ComputeStateRoot deterministically hashes all account balances, locked bonds,
// nonces, supply counters, and active baseline identity into a 32-byte root.
func (c *Chain) ComputeStateRoot() ncrypto.Hash {
	addrSet := make(map[ncrypto.Address]struct{})
	for a := range c.Ledger.Balances {
		addrSet[a] = struct{}{}
	}
	for a := range c.Ledger.LockedBonds {
		addrSet[a] = struct{}{}
	}
	for a := range c.Nonces {
		addrSet[a] = struct{}{}
	}
	addrs := make([]ncrypto.Address, 0, len(addrSet))
	for a := range addrSet {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return bytes.Compare(addrs[i][:], addrs[j][:]) < 0
	})

	buf := make([]byte, 0, 24+96+len(addrs)*56)
	buf = binary.BigEndian.AppendUint64(buf, c.Ledger.TotalGenesis)
	buf = binary.BigEndian.AppendUint64(buf, c.Ledger.TotalMinted)
	buf = binary.BigEndian.AppendUint64(buf, c.Ledger.TotalBurned)

	// SPEC-003 §3.8: Commit canonical NichePolicy into StateRoot (and Block #0 GenesisHash).
	polHash := c.Policy.PolicyHash()
	buf = append(buf, polHash[:]...)

	arch := c.ActiveEpoch.Baseline.ArchHash()
	wroot := c.ActiveEpoch.Baseline.WeightRoot()
	buf = append(buf, arch[:]...)
	buf = append(buf, wroot[:]...)

	for _, a := range addrs {
		buf = append(buf, a[:]...)
		buf = binary.BigEndian.AppendUint64(buf, c.Ledger.Balances[a])
		buf = binary.BigEndian.AppendUint64(buf, c.Ledger.LockedBonds[a])
		buf = binary.BigEndian.AppendUint64(buf, c.Nonces[a])
	}
	if c.StakedValidators != nil {
		vh := c.StakedValidators.Hash()
		buf = append(buf, vh[:]...)
	}
	// SPEC-003 §3.8: Commit genesis bootstrap committee into StateRoot (and Block #0 GenesisHash).
	if c.BootstrapValidators != nil {
		bvh := c.BootstrapValidators.Hash()
		buf = append(buf, 0x01)
		buf = append(buf, bvh[:]...)
	}
	// Commit Phase A8 UnbondingQueue and SlashedEquivocations deterministically (Invariants #4 & #6).
	if len(c.UnbondingQueue) > 0 {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(c.UnbondingQueue)))
		for _, u := range c.UnbondingQueue {
			buf = append(buf, u.Validator[:]...)
			buf = binary.BigEndian.AppendUint64(buf, u.Amount)
			buf = binary.BigEndian.AppendUint64(buf, u.UnlockHeight)
		}
	}
	if len(c.SlashedEquivocations) > 0 {
		keys := make([]EquivocationKey, 0, len(c.SlashedEquivocations))
		for k := range c.SlashedEquivocations {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if cmp := bytes.Compare(keys[i].Offender[:], keys[j].Offender[:]); cmp != 0 {
				return cmp < 0
			}
			return keys[i].Height < keys[j].Height
		})
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(keys)))
		for _, k := range keys {
			buf = append(buf, k.Offender[:]...)
			buf = binary.BigEndian.AppendUint64(buf, k.Height)
		}
	}
	if len(c.FreeSlotBanUntilEpoch) > 0 {
		banAddrs := make([]ncrypto.Address, 0, len(c.FreeSlotBanUntilEpoch))
		for a := range c.FreeSlotBanUntilEpoch {
			banAddrs = append(banAddrs, a)
		}
		sort.Slice(banAddrs, func(i, j int) bool {
			return bytes.Compare(banAddrs[i][:], banAddrs[j][:]) < 0
		})
		buf = append(buf, 0x02)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(banAddrs)))
		for _, a := range banAddrs {
			buf = append(buf, a[:]...)
			buf = binary.BigEndian.AppendUint64(buf, c.FreeSlotBanUntilEpoch[a])
		}
	}
	return ncrypto.DomainHash(DomainStateRoot, buf)
}

func (c *Chain) releaseMaturedUnbondings(height uint64) error {
	if len(c.UnbondingQueue) == 0 {
		return nil
	}
	remaining := make([]UnbondingEntry, 0, len(c.UnbondingQueue))
	for _, u := range c.UnbondingQueue {
		if u.UnlockHeight <= height {
			if err := c.Ledger.UnlockBond(u.Validator, u.Amount); err != nil {
				return err
			}
		} else {
			remaining = append(remaining, u)
		}
	}
	c.UnbondingQueue = remaining
	return nil
}

func (c *Chain) rebuildStakedValidators() error {
	if len(c.ValidatorStakes) == 0 {
		c.StakedValidators = nil
		return nil
	}
	vals := make([]Validator, 0, len(c.ValidatorStakes))
	for addr, stake := range c.ValidatorStakes {
		if stake == 0 {
			continue
		}
		vals = append(vals, Validator{
			Address:     addr,
			PubKey:      c.ValidatorPubKeys[addr],
			VotingPower: stake,
		})
	}
	if len(vals) == 0 {
		c.StakedValidators = nil
		return nil
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		return err
	}
	c.StakedValidators = vs
	return nil
}

// effectiveValidators merges optional genesis BootstrapValidators with live
// on-chain ValidatorStakes deterministically when AutoSyncValidators is enabled.
// This ensures a permissionless staker joins a running genesis BFT committee
// seamlessly instead of evicting the genesis committee and halting consensus.
// Any inconsistency (e.g. missing/mismatched validator pubkey) returns an error
// instead of silently falling back to a stale validator set.
func (c *Chain) effectiveValidators() (*ValidatorSet, error) {
	if !c.AutoSyncValidators {
		return c.Validators, nil
	}
	if c.BootstrapValidators == nil {
		return c.StakedValidators, nil
	}
	if len(c.ValidatorStakes) == 0 {
		return c.BootstrapValidators, nil
	}
	merged := make(map[ncrypto.Address]Validator, len(c.BootstrapValidators.Validators)+len(c.ValidatorStakes))
	for _, bv := range c.BootstrapValidators.Validators {
		merged[bv.Address] = Validator{
			Address:     bv.Address,
			PubKey:      append([]byte(nil), bv.PubKey...),
			VotingPower: bv.VotingPower,
		}
	}
	for addr, stake := range c.ValidatorStakes {
		if stake == 0 {
			continue
		}
		merged[addr] = Validator{
			Address:     addr,
			PubKey:      append([]byte(nil), c.ValidatorPubKeys[addr]...),
			VotingPower: stake,
		}
	}
	vals := make([]Validator, 0, len(merged))
	for _, v := range merged {
		vals = append(vals, v)
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		return nil, fmt.Errorf("ledger: merge effective validators: %w", err)
	}
	return vs, nil
}

func (c *Chain) collectFee(sender, proposer ncrypto.Address, fee uint64) {
	if fee == 0 {
		return
	}
	c.Ledger.Balances[sender] -= fee
	burn := (fee * FeeBurnBps) / protocol.BasisPoints
	tip := fee - burn
	c.Ledger.TotalBurned += burn
	c.Ledger.Balances[proposer] += tip
	c.TotalProposerFees += tip
}

// CheckTxMempoolEligibility verifies ML-DSA-65 authentication, nonce bounds,
// basic liquid balance sufficiency, and active epoch window eligibility so
// spam, unfunded, or out-of-window transactions are rejected before entering
// the mempool.
func (c *Chain) CheckTxMempoolEligibility(tx *Tx) error {
	if err := VerifyTx(tx); err != nil {
		return err
	}
	expectedNonce := c.Nonces[tx.Sender]
	if tx.Nonce < expectedNonce {
		return fmt.Errorf("%w: tx nonce %d < account next nonce %d", ErrInvalidNonce, tx.Nonce, expectedNonce)
	}
	if tx.Nonce > expectedNonce+DefaultMaxNonceGap {
		return fmt.Errorf("%w: tx nonce %d exceeds max future gap (%d + %d)", ErrInvalidNonce, tx.Nonce, expectedNonce, DefaultMaxNonceGap)
	}
	bal := c.Ledger.Balances[tx.Sender]
	if bal < tx.Fee {
		return ErrInsufficientFunds
	}
	nextHeight := c.Height() + 1
	epoch := c.ActiveEpoch.Epoch
	_, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)

	switch tx.Type {
	case TxTransfer, TxValidatorStake:
		totalCost := tx.Amount + tx.Fee
		if totalCost < tx.Amount || bal < totalCost {
			return ErrInsufficientFunds
		}
	case TxCommit:
		totalCost := tx.Fee + tx.Commitment.Bond
		if totalCost < tx.Fee || bal < totalCost {
			return ErrInsufficientFunds
		}
		if tx.Commitment.Epoch != epoch {
			return fmt.Errorf("%w: commitment epoch %d != active epoch %d", protocol.ErrEpochMismatch, tx.Commitment.Epoch, epoch)
		}
		if nextHeight > hCommit {
			return fmt.Errorf("%w: commit window for epoch %d closed at H_commit=%d (next block #%d); wait for epoch %d (height #%d)",
				ErrTxWindowClosed, epoch, hCommit, nextHeight, epoch+1, hFinal)
		}
		if _, dup := c.ActiveEpoch.Candidates[tx.Sender]; dup {
			return protocol.ErrDuplicateCommitment
		}
	case TxBootstrapCommit:
		if tx.Fee > 0 || tx.Commitment.Bond > 0 {
			totalCost := tx.Fee + tx.Commitment.Bond
			if totalCost < tx.Fee || bal < totalCost {
				return ErrInsufficientFunds
			}
		}
		if tx.Commitment.Epoch != epoch {
			return fmt.Errorf("%w: commitment epoch %d != active epoch %d", protocol.ErrEpochMismatch, tx.Commitment.Epoch, epoch)
		}
		if nextHeight > hCommit {
			return fmt.Errorf("%w: commit window for epoch %d closed at H_commit=%d (next block #%d); wait for epoch %d (height #%d)",
				ErrTxWindowClosed, epoch, hCommit, nextHeight, epoch+1, hFinal)
		}
		if _, dup := c.ActiveEpoch.Candidates[tx.Sender]; dup {
			return protocol.ErrDuplicateCommitment
		}
		if c.ActiveEpoch.FreeSlotsUsed >= protocol.MaxFreeEntrySlotsPerEpoch {
			return protocol.ErrFreeSlotsExhausted
		}
	case TxReveal:
		if tx.Reveal.Epoch != epoch {
			return fmt.Errorf("%w: reveal epoch %d != active epoch %d", protocol.ErrEpochMismatch, tx.Reveal.Epoch, epoch)
		}
		if nextHeight <= hExam || nextHeight > hReveal {
			return fmt.Errorf("%w: reveal for epoch %d at next block #%d outside (%d, %d]",
				ErrTxWindowClosed, epoch, nextHeight, hExam, hReveal)
		}
	case TxChallenge:
		totalCost := tx.Fee + c.Policy.ChallengeBondNoets
		if totalCost < tx.Fee || bal < totalCost {
			return ErrInsufficientFunds
		}
		if tx.ChallengeEpoch != epoch {
			return fmt.Errorf("%w: challenge epoch %d != active epoch %d", protocol.ErrEpochMismatch, tx.ChallengeEpoch, epoch)
		}
		if nextHeight <= hReveal || nextHeight > hFinal {
			return fmt.Errorf("%w: challenge for epoch %d at next block #%d outside (%d, %d]",
				ErrTxWindowClosed, epoch, nextHeight, hReveal, hFinal)
		}
	}
	return nil
}

func (c *Chain) rebuildMempoolIndex() {
	c.mempoolIDs = make(map[ncrypto.Hash]struct{}, len(c.Mempool))
	for _, tx := range c.Mempool {
		c.mempoolIDs[tx.ID()] = struct{}{}
	}
}

// SubmitTx verifies ML-DSA-65 authentication, nonce/balance/window eligibility,
// and global/per-sender mempool caps before admitting a transaction with O(1)
// transaction-ID deduplication.
func (c *Chain) SubmitTx(tx *Tx) error {
	if err := c.CheckTxMempoolEligibility(tx); err != nil {
		return err
	}
	if c.mempoolIDs == nil {
		c.rebuildMempoolIndex()
	}
	id := tx.ID()
	if _, exists := c.mempoolIDs[id]; exists {
		return nil
	}
	maxTotal := c.MaxMempoolSize
	if maxTotal <= 0 {
		maxTotal = DefaultMaxMempoolSize
	}
	if len(c.Mempool) >= maxTotal {
		return fmt.Errorf("%w: %d/%d", ErrMempoolFull, len(c.Mempool), maxTotal)
	}
	maxPerSender := c.MaxMempoolPerSender
	if maxPerSender <= 0 {
		maxPerSender = DefaultMaxMempoolPerSender
	}
	senderCount := 0
	for _, existing := range c.Mempool {
		if existing.Sender == tx.Sender {
			senderCount++
			if senderCount >= maxPerSender {
				return fmt.Errorf("%w: sender %s has %d/%d pending txs", ErrSenderMempoolFull, tx.Sender.Short(), senderCount, maxPerSender)
			}
		}
	}
	c.Mempool = append(c.Mempool, tx)
	c.mempoolIDs[id] = struct{}{}
	return nil
}

// ProduceBlock mines/seals the next Fast Layer block at Height+1 (Round 0), executes all
// eligible transactions in deterministic order, splits fees 50/50, and advances the
// Slow Layer 7-stage epoch clock when hitting H_exam, H_reveal, or H_final.
func (c *Chain) ProduceBlock(proposer *ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	return c.produceBlockForRound(proposer, 0, timestampUnix, nil)
}

// ProduceBlockWithExam seals Height+1 (Round 0), attaching examPayload when
// Height+1 == H_exam+1 (Phase A2: exam bytes live in the block body).
func (c *Chain) ProduceBlockWithExam(proposer *ncrypto.KeyPair, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	return c.produceBlockForRound(proposer, 0, timestampUnix, examPayload)
}

func (c *Chain) validatePhaseDuration(height uint64, blockTs int64, epoch uint64) error {
	hStart, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)
	switch height {
	case hCommit:
		if c.Schedule.MinCommitDurationSec > 0 && hCommit > hStart && int(hStart) < len(c.Blocks) {
			elapsed := blockTs - c.Blocks[hStart].Header.TimestampUnix
			if elapsed < c.Schedule.MinCommitDurationSec {
				return fmt.Errorf("%w: commit phase elapsed %ds < min %ds (H_start=%d -> H_commit=%d)",
					ErrPhaseDurationTooShort, elapsed, c.Schedule.MinCommitDurationSec, hStart, hCommit)
			}
		}
	case hExam:
		if c.Schedule.MinExamDurationSec > 0 && int(hCommit) < len(c.Blocks) {
			elapsed := blockTs - c.Blocks[hCommit].Header.TimestampUnix
			if elapsed < c.Schedule.MinExamDurationSec {
				return fmt.Errorf("%w: future-reality phase elapsed %ds < min %ds (H_commit=%d -> H_exam=%d)",
					ErrPhaseDurationTooShort, elapsed, c.Schedule.MinExamDurationSec, hCommit, hExam)
			}
		}
	case hReveal:
		if c.Schedule.MinRevealDurationSec > 0 && int(hExam) < len(c.Blocks) {
			elapsed := blockTs - c.Blocks[hExam].Header.TimestampUnix
			if elapsed < c.Schedule.MinRevealDurationSec {
				return fmt.Errorf("%w: reveal phase elapsed %ds < min %ds (H_exam=%d -> H_reveal=%d)",
					ErrPhaseDurationTooShort, elapsed, c.Schedule.MinRevealDurationSec, hExam, hReveal)
			}
		}
	case hFinal:
		if c.Schedule.MinChallengeDurationSec > 0 && int(hReveal) < len(c.Blocks) {
			elapsed := blockTs - c.Blocks[hReveal].Header.TimestampUnix
			if elapsed < c.Schedule.MinChallengeDurationSec {
				return fmt.Errorf("%w: challenge phase elapsed %ds < min %ds (H_reveal=%d -> H_final=%d)",
					ErrPhaseDurationTooShort, elapsed, c.Schedule.MinChallengeDurationSec, hReveal, hFinal)
			}
		}
	}
	return nil
}

func (c *Chain) produceBlockForRound(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	dry := c.CloneForProposal()
	blk, err := dry.produceBlockForRoundInPlace(proposer, round, timestampUnix, examPayload)
	if err != nil {
		return nil, err
	}
	c.commitFromClone(dry)
	return blk, nil
}

func (c *Chain) produceBlockForRoundInPlace(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	if proposer == nil {
		return nil, ErrInvalidBlock
	}
	if c.Validators == nil && len(c.Blocks) > 0 && proposer.Address != c.Blocks[0].Header.Proposer {
		return nil, fmt.Errorf("%w: non-BFT block proposer %s != authorized genesis proposer %s",
			ErrUnexpectedProposer, proposer.Address.Short(), c.Blocks[0].Header.Proposer.Short())
	}
	if err := ValidateBlockTimestamp(c.Tip().Header.TimestampUnix, timestampUnix); err != nil {
		return nil, fmt.Errorf("%w: parent=%d proposed=%d", err, c.Tip().Header.TimestampUnix, timestampUnix)
	}
	nextHeight := c.Height() + 1
	epoch := c.ActiveEpoch.Epoch
	if err := c.validatePhaseDuration(nextHeight, timestampUnix, epoch); err != nil {
		return nil, err
	}
	_, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)

	// Phase A2 + P0 #3: At height H_exam+1, the proposer includes a valid exam
	// payload in the block body OR nil when live post-cutoff material is
	// insufficient (fail-safe stagnant epoch: zero ExamRoot, 0 NOE minted, bonds refunded).
	if nextHeight == hExam+1 {
		if examPayload == nil {
			if err := c.ActiveEpoch.MarkStagnantNoExam(c.Tip().Hash()); err != nil {
				return nil, fmt.Errorf("height %d mark stagnant no-exam: %w", nextHeight, err)
			}
		} else {
			if err := examPayload.Validate(); err != nil {
				return nil, fmt.Errorf("%w: height %d (H_exam+1) requires valid exam payload", err, nextHeight)
			}
			if err := c.ActiveEpoch.FinalizeFutureReality(c.Tip().Hash(), examPayload.CanaryExam(), examPayload.FullExam()); err != nil {
				return nil, fmt.Errorf("height %d finalize future reality: %w", nextHeight, err)
			}
		}
	} else if examPayload != nil {
		return nil, fmt.Errorf("%w: unexpected exam payload at height %d (only allowed at H_exam+1=%d)", ErrExamPayloadInvalid, nextHeight, hExam+1)
	}

	pending := append([]*Tx(nil), c.Mempool...)
	// Deterministically sort pending transactions by (Sender, Nonce) while preserving
	// FIFO arrival order for conflicting same-(Sender, Nonce) transactions so
	// out-of-order nonce arrivals execute in order and first-seen wins conflicts.
	sort.SliceStable(pending, func(i, j int) bool {
		if cmp := bytes.Compare(pending[i].Sender[:], pending[j].Sender[:]); cmp != 0 {
			return cmp < 0
		}
		return pending[i].Nonce < pending[j].Nonce
	})
	c.LastDroppedTxs = nil

	var included []*Tx
	var kept []*Tx
	for _, tx := range pending {
		expectedNonce := c.Nonces[tx.Sender]
		if tx.Nonce > expectedNonce {
			// Retain future-nonce transactions in the mempool unless expired by epoch/window.
			if reason := c.mempoolEvictionReason(tx, nextHeight+1, epoch, hCommit, hReveal, hFinal); reason != "" {
				c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
					TxID:   tx.ID(),
					Type:   tx.Type,
					Sender: tx.Sender,
					Nonce:  tx.Nonce,
					Height: nextHeight,
					Epoch:  epoch,
					Reason: reason,
				})
				continue
			}
			kept = append(kept, tx)
			continue
		}
		if err := c.applyTx(tx, proposer.Address, nextHeight, hCommit, hExam, hReveal, hFinal); err != nil {
			// Invalid/out-of-window transactions at or below head nonce are deterministically
			// dropped without halting the chain; record exact reason in LastDroppedTxs.
			c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
				TxID:   tx.ID(),
				Type:   tx.Type,
				Sender: tx.Sender,
				Nonce:  tx.Nonce,
				Height: nextHeight,
				Epoch:  epoch,
				Reason: err.Error(),
			})
			continue
		}
		included = append(included, tx)
	}
	c.Mempool = kept
	c.rebuildMempoolIndex()

	// Release matured validator unbonding entries AFTER block transactions so
	// equivocation evidence arriving on the unlock block still slashes the offender.
	if err := c.releaseMaturedUnbondings(nextHeight); err != nil {
		return nil, fmt.Errorf("height %d release unbondings: %w", nextHeight, err)
	}

	// At H_reveal: run Stage 4 Canary Screening + Stage 5 Deterministic Ranking
	if nextHeight == hReveal {
		if err := c.ActiveEpoch.RunCanaryScreening(); err != nil {
			return nil, fmt.Errorf("height %d canary screening: %w", nextHeight, err)
		}
		if err := c.ActiveEpoch.RunDeterministicRanking(); err != nil {
			return nil, fmt.Errorf("height %d deterministic ranking: %w", nextHeight, err)
		}
	}

	// Capture active epoch ExamRoot BEFORE H_final rotates ActiveEpoch to epoch+1.
	// Blocks in [H_start, H_exam] have zero ExamRoot; blocks in [H_exam+1, H_final]
	// anchor the locked 32-byte ExamRoot directly in BlockHeader under consensus signatures.
	var headerExamRoot ncrypto.Hash
	if nextHeight > hExam && nextHeight <= hFinal {
		headerExamRoot = c.ActiveEpoch.ExamRoot
	}

	// At H_final: run Stage 7 Ratchet & Mint and initialize Epoch + 1
	if nextHeight == hFinal {
		summary, err := c.ActiveEpoch.FinalizeRatchetAndMint()
		if err != nil {
			return nil, fmt.Errorf("height %d finalize ratchet: %w", nextHeight, err)
		}
		for _, bannedAddr := range summary.SlashedFreeSlotMiners {
			until := epoch + protocol.FreeSlotFraudCooldownEpochs
			if until > c.FreeSlotBanUntilEpoch[bannedAddr] {
				c.FreeSlotBanUntilEpoch[bannedAddr] = until
			}
		}
		c.EpochHistory = append(c.EpochHistory, summary)

		nextEp, err := protocol.NewEpochEngine(epoch+1, c.Policy, c.Ledger, c.ActiveEpoch.Baseline)
		if err != nil {
			return nil, fmt.Errorf("height %d init epoch %d: %w", nextHeight, epoch+1, err)
		}
		if c.DAStore != nil {
			if err := nextEp.EnableDAS(c.DAStore, c.DASSamples); err != nil {
				return nil, fmt.Errorf("height %d enable DAS epoch %d: %w", nextHeight, epoch+1, err)
			}
		}
		c.ActiveEpoch = nextEp
	}

	if err := c.Ledger.CheckConservation(); err != nil {
		return nil, err
	}

	header := BlockHeader{
		Height:             nextHeight,
		PrevHash:           c.Tip().Hash(),
		Epoch:              epoch,
		TimestampUnix:      timestampUnix,
		TxRoot:             ComputeTxRoot(included),
		StateRoot:          c.ComputeStateRoot(),
		BaselineArchHash:   c.ActiveEpoch.Baseline.ArchHash(),
		BaselineWeightRoot: c.ActiveEpoch.Baseline.WeightRoot(),
		ExamRoot:           headerExamRoot,
		Round:              round,
		Proposer:           proposer.Address,
	}
	sig, err := proposer.SignDeterministic(ContextBlock, header.Encode())
	if err != nil {
		return nil, err
	}
	blk := &Block{
		Header:         header,
		Txs:            included,
		ExamPayload:    examPayload,
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}
	var nextValidators *ValidatorSet
	if c.AutoSyncValidators {
		eff, err := c.effectiveValidators()
		if err != nil {
			return nil, fmt.Errorf("height %d: %w", nextHeight, err)
		}
		nextValidators = eff
	}

	c.Blocks = append(c.Blocks, blk)
	c.ValidatorSetAtHeight[nextHeight] = c.Validators
	if c.AutoSyncValidators && nextValidators != nil {
		c.Validators = nextValidators
	}

	return blk, nil
}

// EnableBFT activates multi-validator rotating-proposer & 2/3+ ML-DSA-65 BFT finality.
func (c *Chain) EnableBFT(vs *ValidatorSet) {
	c.BootstrapValidators = vs
	c.Validators = vs
	if c.AutoSyncValidators {
		if eff, err := c.effectiveValidators(); err == nil && eff != nil {
			c.Validators = eff
		}
	}
}

// EnableDynamicStakedBFT enables permissionless on-chain TxValidatorStake/Unstake
// committee activation: staked validators automatically join/update the active
// rotating BFT committee starting on the block following the staking transaction.
func (c *Chain) EnableDynamicStakedBFT() {
	c.AutoSyncValidators = true
	if eff, err := c.effectiveValidators(); err == nil && eff != nil {
		c.Validators = eff
	}
}

// EnableDAS attaches a persistent content-addressed store to the chain for
// cross-generation dedup, Merkle DAS anti-withholding audits, and epoch-end GC.
func (c *Chain) EnableDAS(store *storage.CASStore, samples int) error {
	c.DAStore = store
	c.DASSamples = samples
	return c.ActiveEpoch.EnableDAS(store, samples)
}

// ProduceBFTBlock seals a block by the scheduled rotating proposer and collects
// ML-DSA-65 BFT finality votes from signers to form a verified 2/3+ QuorumCertificate.
func (c *Chain) ProduceBFTBlock(proposer *ncrypto.KeyPair, signers []*ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	return c.ProduceBFTBlockWithExam(proposer, signers, timestampUnix, nil)
}

func (c *Chain) ProduceBFTBlockWithExam(proposer *ncrypto.KeyPair, signers []*ncrypto.KeyPair, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	if c.Validators == nil {
		return nil, ErrEmptyValidatorSet
	}
	blockVS := c.Validators // Committee governing this block height (before any in-block stake changes take effect at H+1)
	nextHeight := c.Height() + 1
	expected := blockVS.ProposerForHeight(nextHeight, c.Tip().Hash())
	if proposer.Address != expected.Address {
		return nil, fmt.Errorf("%w: got %s, scheduled %s", ErrUnexpectedProposer, proposer.Address.Short(), expected.Address.Short())
	}

	// Verify quorum BEFORE mutating chain state by pre-checking signer power
	var potentialPower uint64
	seen := make(map[ncrypto.Address]bool, len(signers))
	for _, s := range signers {
		if seen[s.Address] {
			return nil, ErrDuplicateVote
		}
		if v, ok := blockVS.byAddr[s.Address]; ok {
			seen[s.Address] = true
			potentialPower += v.VotingPower
		}
	}
	if potentialPower < blockVS.QuorumPower() {
		return nil, fmt.Errorf("%w: signers have %d < quorum %d", ErrInsufficientQuorum, potentialPower, blockVS.QuorumPower())
	}

	dry := c.CloneForProposal()
	blk, err := dry.produceBlockForRoundInPlace(proposer, 0, timestampUnix, examPayload)
	if err != nil {
		return nil, err
	}

	genesisHash := c.Blocks[0].Hash()
	votes := make([]CommitVote, 0, len(signers))
	for _, s := range signers {
		vote, err := SignCommitVote(s, genesisHash, blk.Header)
		if err != nil {
			return nil, err
		}
		votes = append(votes, vote)
	}
	qc := &QuorumCertificate{
		Height:    blk.Header.Height,
		Round:     blk.Header.Round,
		BlockHash: blk.Hash(),
		Votes:     votes,
	}
	if err := VerifyQuorumCertificate(blockVS, genesisHash, blk.Header, qc); err != nil {
		return nil, err
	}
	blk.QC = qc
	c.commitFromClone(dry)
	return blk, nil
}

// commitFromClone atomically swaps verified state produced on a dry-run clone
// onto c, flushing any overlay CASStore writes and running deferred epoch-end
// CASStore GC only after the block is valid.
func (c *Chain) commitFromClone(dry *Chain) {
	if c.DAStore != nil && dry.DAStore != nil && dry.DAStore != c.DAStore {
		dry.DAStore.FlushIntoParent()
	}
	if dry.ActiveEpoch != nil {
		if c.DAStore != nil {
			dry.ActiveEpoch.DAStore = c.DAStore
		}
		dry.ActiveEpoch.SkipGC = false
	}
	if c.DAStore != nil && len(dry.EpochHistory) > len(c.EpochHistory) {
		summary := dry.EpochHistory[len(dry.EpochHistory)-1]
		if summary != nil && dry.ActiveEpoch != nil && dry.ActiveEpoch.BaselineManifest != nil {
			reclaimedChunks, reclaimedBytes := c.DAStore.GarbageCollect([]*storage.BrainManifest{dry.ActiveEpoch.BaselineManifest})
			summary.GCReclaimedChunks = reclaimedChunks
			summary.GCReclaimedBytes = reclaimedBytes
		}
	}
	c.Validators = dry.Validators
	c.BootstrapValidators = dry.BootstrapValidators
	c.StakedValidators = dry.StakedValidators
	c.AutoSyncValidators = dry.AutoSyncValidators
	c.ValidatorStakes = dry.ValidatorStakes
	c.ValidatorPubKeys = dry.ValidatorPubKeys
	c.ValidatorSetAtHeight = dry.ValidatorSetAtHeight
	c.UnbondingQueue = dry.UnbondingQueue
	c.SlashedEquivocations = dry.SlashedEquivocations
	c.FreeSlotBanUntilEpoch = dry.FreeSlotBanUntilEpoch
	c.TotalProposerFees = dry.TotalProposerFees
	c.Ledger = dry.Ledger
	c.Nonces = dry.Nonces
	c.Blocks = dry.Blocks
	c.Mempool = dry.Mempool
	c.mempoolIDs = dry.mempoolIDs
	c.LastDroppedTxs = dry.LastDroppedTxs
	c.ActiveEpoch = dry.ActiveEpoch
	c.EpochHistory = dry.EpochHistory
}

// CloneForProposal creates an isolated in-memory dry-run copy of the chain so
// cross-process BFT proposers and voters can build and verify candidate blocks
// without mutating live chain state prior to reaching 2/3+ quorum finality.
func (c *Chain) CloneForProposal() *Chain {
	clonedLed := c.Ledger.Clone()
	clonedNonces := make(map[ncrypto.Address]uint64, len(c.Nonces))
	for k, v := range c.Nonces {
		clonedNonces[k] = v
	}
	clonedStakes := make(map[ncrypto.Address]uint64, len(c.ValidatorStakes))
	for k, v := range c.ValidatorStakes {
		clonedStakes[k] = v
	}
	clonedPubs := make(map[ncrypto.Address][]byte, len(c.ValidatorPubKeys))
	for k, v := range c.ValidatorPubKeys {
		clonedPubs[k] = append([]byte(nil), v...)
	}
	clonedHistVS := make(map[uint64]*ValidatorSet, len(c.ValidatorSetAtHeight))
	for k, v := range c.ValidatorSetAtHeight {
		clonedHistVS[k] = v
	}
	clonedSlashed := make(map[EquivocationKey]bool, len(c.SlashedEquivocations))
	for k, v := range c.SlashedEquivocations {
		clonedSlashed[k] = v
	}
	clonedFreeSlotBans := make(map[ncrypto.Address]uint64, len(c.FreeSlotBanUntilEpoch))
	for k, v := range c.FreeSlotBanUntilEpoch {
		clonedFreeSlotBans[k] = v
	}
	clonedUnbonding := append([]UnbondingEntry(nil), c.UnbondingQueue...)
	clonedMempool := append([]*Tx(nil), c.Mempool...)
	clonedMemIDs := make(map[ncrypto.Hash]struct{}, len(clonedMempool))
	for _, tx := range clonedMempool {
		clonedMemIDs[tx.ID()] = struct{}{}
	}
	var dryStore *storage.CASStore
	if c.DAStore != nil {
		dryStore = c.DAStore.NewOverlay()
	}
	clonedEpoch := c.ActiveEpoch.CloneForDryRun(clonedLed)
	if clonedEpoch != nil && dryStore != nil {
		clonedEpoch.DAStore = dryStore
	}
	return &Chain{
		Schedule:                c.Schedule,
		Policy:                  c.Policy,
		Validators:              c.Validators,
		BootstrapValidators:     c.BootstrapValidators,
		StakedValidators:        c.StakedValidators,
		AutoSyncValidators:      c.AutoSyncValidators,
		ValidatorStakes:         clonedStakes,
		ValidatorPubKeys:        clonedPubs,
		ValidatorSetAtHeight:    clonedHistVS,
		UnbondingQueue:          clonedUnbonding,
		SlashedEquivocations:    clonedSlashed,
		FreeSlotBanUntilEpoch:   clonedFreeSlotBans,
		TotalProposerFees:       c.TotalProposerFees,
		Ledger:                  clonedLed,
		Nonces:                  clonedNonces,
		Blocks:                  append([]*Block(nil), c.Blocks...),
		Mempool:                 clonedMempool,
		mempoolIDs:              clonedMemIDs,
		MaxMempoolSize:          c.MaxMempoolSize,
		MaxMempoolPerSender:     c.MaxMempoolPerSender,
		ActiveEpoch:             clonedEpoch,
		EpochHistory:            append([]*protocol.EpochSummary(nil), c.EpochHistory...),
		DAStore:                 dryStore,
		DASSamples:              c.DASSamples,
		BootstrapDifficultyBits: c.BootstrapDifficultyBits,
		genesisBalances:         c.genesisBalances,
		genesisBaseline:         c.genesisBaseline,
	}
}

// BuildCandidateBlock constructs and signs a Round-0 candidate BFT block (QC == nil)
// on an isolated dry-run clone without mutating live chain state.
func (c *Chain) BuildCandidateBlock(proposer *ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	return c.BuildCandidateBlockForRoundWithExam(proposer, 0, timestampUnix, nil)
}

// BuildCandidateBlockForRound constructs and signs a candidate BFT block for
// consensus round (0 = primary proposer; >0 = view-change backup proposer) on an
// isolated dry-run clone without mutating live chain state.
func (c *Chain) BuildCandidateBlockForRound(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64) (*Block, error) {
	return c.BuildCandidateBlockForRoundWithExam(proposer, round, timestampUnix, nil)
}

// BuildCandidateBlockForRoundWithExam constructs and signs a candidate BFT block
// attaching examPayload when Height+1 == H_exam+1.
func (c *Chain) BuildCandidateBlockForRoundWithExam(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	blk, _, err := c.BuildCandidateBlockForRoundWithExamReport(proposer, round, timestampUnix, examPayload)
	return blk, err
}

// BuildCandidateBlockForRoundWithExamReport constructs and signs a candidate BFT
// block on an isolated dry-run clone and also returns any mempool transactions
// dropped during block construction so callers can log and evict them cleanly.
func (c *Chain) BuildCandidateBlockForRoundWithExamReport(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, []TxRejection, error) {
	if c.Validators != nil {
		nextHeight := c.Height() + 1
		expected := c.Validators.ProposerForRound(nextHeight, round, c.Tip().Hash())
		if proposer.Address != expected.Address {
			return nil, nil, fmt.Errorf("%w: round %d got %s, scheduled %s", ErrUnexpectedProposer, round, proposer.Address.Short(), expected.Address.Short())
		}
	}
	dry := c.CloneForProposal()
	blk, err := dry.produceBlockForRoundInPlace(proposer, round, timestampUnix, examPayload)
	return blk, dry.LastDroppedTxs, err
}

// EvictMempoolTx removes a specific transaction ID from the local mempool when
// it is known to be terminally invalid (e.g. failed at head nonce during proposal).
func (c *Chain) EvictMempoolTx(txID ncrypto.Hash) bool {
	for i, tx := range c.Mempool {
		if tx.ID() == txID {
			c.Mempool = append(c.Mempool[:i], c.Mempool[i+1:]...)
			if c.mempoolIDs != nil {
				delete(c.mempoolIDs, txID)
			}
			return true
		}
	}
	return false
}

// VerifyCandidateBlock independently validates a proposed BFT block (prior to QC
// attachment) on an isolated dry-run clone without mutating live chain state.
func (c *Chain) VerifyCandidateBlock(blk *Block) error {
	dry := c.CloneForProposal()
	return dry.applyBlock(blk, false)
}

// ApplyBlock atomically verifies and replays a block received from a remote peer
// on an isolated dry-run clone, committing state back to c ONLY if every header,
// signature, proposer/QC, ExamPayload/ExamRoot, transaction, conservation, and
// StateRoot check passes. Any rejected block leaves c completely unchanged.
func (c *Chain) ApplyBlock(blk *Block) error {
	dry := c.CloneForProposal()
	if err := dry.applyBlock(blk, true); err != nil {
		return err
	}
	c.commitFromClone(dry)
	return nil
}

func (c *Chain) applyBlock(blk *Block, requireQC bool) error {
	if blk == nil {
		return ErrInvalidBlock
	}
	expectedHeight := c.Height() + 1
	if blk.Header.Height != expectedHeight {
		return fmt.Errorf("%w: got height %d, want %d", ErrChainLinkBroken, blk.Header.Height, expectedHeight)
	}
	if blk.Header.PrevHash != c.Tip().Hash() {
		return fmt.Errorf("%w: prev hash mismatch at height %d", ErrChainLinkBroken, expectedHeight)
	}
	if err := ValidateBlockTimestamp(c.Tip().Header.TimestampUnix, blk.Header.TimestampUnix); err != nil {
		return fmt.Errorf("%w: height %d parent=%d got=%d", err, expectedHeight, c.Tip().Header.TimestampUnix, blk.Header.TimestampUnix)
	}
	if err := c.validatePhaseDuration(expectedHeight, blk.Header.TimestampUnix, c.ActiveEpoch.Epoch); err != nil {
		return err
	}
	if ncrypto.AddressFromPublicKey(blk.ProposerPubKey) != blk.Header.Proposer {
		return fmt.Errorf("%w: proposer address mismatch", ErrInvalidBlock)
	}
	if err := ncrypto.Verify(blk.ProposerPubKey, ContextBlock, blk.Header.Encode(), blk.ProposerSig); err != nil {
		return fmt.Errorf("%w: proposer signature: %v", ErrInvalidBlock, err)
	}
	if ComputeTxRoot(blk.Txs) != blk.Header.TxRoot {
		return fmt.Errorf("%w: tx root mismatch", ErrInvalidBlock)
	}
	if c.Validators != nil {
		if blk.Header.Round > MaxBFTRound {
			return fmt.Errorf("%w: header round %d exceeds MaxBFTRound %d", ErrInvalidBlock, blk.Header.Round, MaxBFTRound)
		}
		expectedProp := c.Validators.ProposerForRound(expectedHeight, blk.Header.Round, c.Tip().Hash())
		if blk.Header.Proposer != expectedProp.Address {
			return fmt.Errorf("%w: height %d round %d got %s, scheduled %s", ErrUnexpectedProposer, expectedHeight, blk.Header.Round, blk.Header.Proposer.Short(), expectedProp.Address.Short())
		}
		if requireQC {
			if err := VerifyQuorumCertificate(c.Validators, c.Blocks[0].Hash(), blk.Header, blk.QC); err != nil {
				return err
			}
		}
	} else {
		// Non-BFT single-proposer mode (devnet / pre-stake bootstrap): ONLY the
		// authorized genesis proposer may sign blocks. Reject arbitrary keys.
		if len(c.Blocks) == 0 || blk.Header.Proposer != c.Blocks[0].Header.Proposer {
			return fmt.Errorf("%w: height %d non-BFT proposer %s != authorized genesis proposer %s",
				ErrUnexpectedProposer, expectedHeight, blk.Header.Proposer.Short(), c.Blocks[0].Header.Proposer.Short())
		}
	}

	epoch := c.ActiveEpoch.Epoch
	if blk.Header.Epoch != epoch {
		return fmt.Errorf("%w: header epoch %d != active epoch %d", ErrInvalidBlock, blk.Header.Epoch, epoch)
	}
	_, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)

	// Phase A2 zero-I/O ExamPayload & ExamRoot enforcement:
	//  - Heights <= H_exam: ExamPayload MUST be nil and Header.ExamRoot MUST be zero.
	//  - Height == H_exam+1: ExamPayload MUST be valid, CanonicalExamRoot(epoch, PrevHash)
	//    MUST equal Header.ExamRoot, and FinalizeFutureReality runs strictly from block bytes.
	//  - Heights (H_exam+1, H_final]: ExamPayload MUST be nil and Header.ExamRoot MUST match ActiveEpoch.ExamRoot.
	if expectedHeight <= hExam {
		if blk.ExamPayload != nil {
			return fmt.Errorf("%w: premature exam payload at height %d <= H_exam %d", ErrExamPayloadInvalid, expectedHeight, hExam)
		}
		if !blk.Header.ExamRoot.IsZero() {
			return fmt.Errorf("%w: premature non-zero ExamRoot %s at height %d <= H_exam %d",
				ErrExamRootMismatch, blk.Header.ExamRoot.Short(), expectedHeight, hExam)
		}
	} else if expectedHeight == hExam+1 {
		if blk.ExamPayload == nil {
			if !blk.Header.ExamRoot.IsZero() {
				return fmt.Errorf("%w: height %d (H_exam+1) nil exam payload with non-zero ExamRoot %s",
					ErrExamPayloadInvalid, expectedHeight, blk.Header.ExamRoot.Short())
			}
			if err := c.ActiveEpoch.MarkStagnantNoExam(c.Tip().Hash()); err != nil {
				return fmt.Errorf("apply height %d mark stagnant no-exam: %w", expectedHeight, err)
			}
		} else {
			if err := blk.ExamPayload.Validate(); err != nil {
				return fmt.Errorf("%w: height %d (H_exam+1) missing or invalid exam payload", err, expectedHeight)
			}
			expectedRoot := blk.ExamPayload.CanonicalExamRoot(epoch, c.Tip().Hash())
			if blk.Header.ExamRoot != expectedRoot {
				return fmt.Errorf("%w: height %d payload ExamRoot %s != header %s",
					ErrExamRootMismatch, expectedHeight, expectedRoot.Short(), blk.Header.ExamRoot.Short())
			}
			if err := c.ActiveEpoch.FinalizeFutureReality(c.Tip().Hash(), blk.ExamPayload.CanaryExam(), blk.ExamPayload.FullExam()); err != nil {
				return fmt.Errorf("apply height %d finalize future reality: %w", expectedHeight, err)
			}
		}
	} else if expectedHeight <= hFinal {
		if blk.ExamPayload != nil {
			return fmt.Errorf("%w: unexpected exam payload at height %d (only allowed at H_exam+1=%d)", ErrExamPayloadInvalid, expectedHeight, hExam+1)
		}
		if c.ActiveEpoch.NoExamStagnant {
			if !blk.Header.ExamRoot.IsZero() {
				return fmt.Errorf("%w: height %d stagnant no-exam epoch requires zero ExamRoot, got %s",
					ErrExamRootMismatch, expectedHeight, blk.Header.ExamRoot.Short())
			}
		} else if c.ActiveEpoch.ExamRoot.IsZero() || blk.Header.ExamRoot != c.ActiveEpoch.ExamRoot {
			return fmt.Errorf("%w: height %d local ExamRoot %s != header %s",
				ErrExamRootMismatch, expectedHeight, c.ActiveEpoch.ExamRoot.Short(), blk.Header.ExamRoot.Short())
		}
	}

	for i, tx := range blk.Txs {
		if err := c.applyTx(tx, blk.Header.Proposer, expectedHeight, hCommit, hExam, hReveal, hFinal); err != nil {
			return fmt.Errorf("apply block %d tx %d: %w", expectedHeight, i, err)
		}
	}
	if err := c.releaseMaturedUnbondings(expectedHeight); err != nil {
		return fmt.Errorf("apply height %d release unbondings: %w", expectedHeight, err)
	}

	if expectedHeight == hReveal {
		if err := c.ActiveEpoch.RunCanaryScreening(); err != nil {
			return fmt.Errorf("apply height %d canary screening: %w", expectedHeight, err)
		}
		if err := c.ActiveEpoch.RunDeterministicRanking(); err != nil {
			return fmt.Errorf("apply height %d deterministic ranking: %w", expectedHeight, err)
		}
	}

	if expectedHeight == hFinal {
		summary, err := c.ActiveEpoch.FinalizeRatchetAndMint()
		if err != nil {
			return fmt.Errorf("apply height %d finalize ratchet: %w", expectedHeight, err)
		}
		for _, bannedAddr := range summary.SlashedFreeSlotMiners {
			until := epoch + protocol.FreeSlotFraudCooldownEpochs
			if until > c.FreeSlotBanUntilEpoch[bannedAddr] {
				c.FreeSlotBanUntilEpoch[bannedAddr] = until
			}
		}
		c.EpochHistory = append(c.EpochHistory, summary)

		nextEp, err := protocol.NewEpochEngine(epoch+1, c.Policy, c.Ledger, c.ActiveEpoch.Baseline)
		if err != nil {
			return fmt.Errorf("apply height %d init epoch %d: %w", expectedHeight, epoch+1, err)
		}
		if c.DAStore != nil {
			if err := nextEp.EnableDAS(c.DAStore, c.DASSamples); err != nil {
				return fmt.Errorf("apply height %d enable DAS epoch %d: %w", expectedHeight, epoch+1, err)
			}
		}
		c.ActiveEpoch = nextEp
	}

	if err := c.Ledger.CheckConservation(); err != nil {
		return err
	}

	localStateRoot := c.ComputeStateRoot()
	if localStateRoot != blk.Header.StateRoot {
		return fmt.Errorf("%w: local state root %s != header %s", ErrStateRootMismatch, localStateRoot.Short(), blk.Header.StateRoot.Short())
	}
	if c.ActiveEpoch.Baseline.ArchHash() != blk.Header.BaselineArchHash {
		return fmt.Errorf("%w: local baseline arch %s != header %s", ErrStateRootMismatch, c.ActiveEpoch.Baseline.ArchHash().Short(), blk.Header.BaselineArchHash.Short())
	}
	if c.ActiveEpoch.Baseline.WeightRoot() != blk.Header.BaselineWeightRoot {
		return fmt.Errorf("%w: local baseline weight root %s != header %s", ErrStateRootMismatch, c.ActiveEpoch.Baseline.WeightRoot().Short(), blk.Header.BaselineWeightRoot.Short())
	}

	var nextValidators *ValidatorSet
	if c.AutoSyncValidators {
		eff, err := c.effectiveValidators()
		if err != nil {
			return fmt.Errorf("apply height %d: %w", expectedHeight, err)
		}
		nextValidators = eff
	}

	c.Blocks = append(c.Blocks, blk)
	c.LastDroppedTxs = nil
	// Prune transactions included in blk, superseded by higher sender nonces, or
	// permanently expired past their epoch/phase window so dead txs never jam the mempool.
	if len(c.Mempool) > 0 {
		includedIDs := make(map[ncrypto.Hash]struct{}, len(blk.Txs))
		for _, tx := range blk.Txs {
			includedIDs[tx.ID()] = struct{}{}
		}
		nextH := c.Height() + 1
		activeEp := c.ActiveEpoch.Epoch
		_, hC, _, hR, hF := c.Schedule.Bounds(activeEp)
		kept := c.Mempool[:0]
		for _, tx := range c.Mempool {
			if _, done := includedIDs[tx.ID()]; done {
				continue
			}
			if reason := c.mempoolEvictionReason(tx, nextH, activeEp, hC, hR, hF); reason != "" {
				c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
					TxID:   tx.ID(),
					Type:   tx.Type,
					Sender: tx.Sender,
					Nonce:  tx.Nonce,
					Height: expectedHeight,
					Epoch:  activeEp,
					Reason: reason,
				})
				continue
			}
			kept = append(kept, tx)
		}
		c.Mempool = kept
		c.rebuildMempoolIndex()
	}
	c.ValidatorSetAtHeight[expectedHeight] = c.Validators
	if c.AutoSyncValidators && nextValidators != nil {
		c.Validators = nextValidators
	}

	return nil
}

func (c *Chain) mempoolEvictionReason(tx *Tx, nextHeight, activeEpoch, hCommit, hReveal, hFinal uint64) string {
	if tx.Nonce < c.Nonces[tx.Sender] {
		return fmt.Sprintf("%s: tx nonce %d < account next nonce %d", ErrInvalidNonce.Error(), tx.Nonce, c.Nonces[tx.Sender])
	}
	switch tx.Type {
	case TxCommit, TxBootstrapCommit:
		if tx.Commitment == nil {
			return ErrInvalidTxPayload.Error()
		}
		if tx.Commitment.Epoch < activeEpoch {
			return fmt.Sprintf("%s: commitment epoch %d < active epoch %d (expired)", protocol.ErrEpochMismatch.Error(), tx.Commitment.Epoch, activeEpoch)
		}
		if tx.Commitment.Epoch == activeEpoch && nextHeight > hCommit {
			return fmt.Sprintf("%s: commit window for epoch %d closed at H_commit=%d (next block #%d)", ErrTxWindowClosed.Error(), activeEpoch, hCommit, nextHeight)
		}
		if tx.Commitment.Epoch == activeEpoch {
			if _, dup := c.ActiveEpoch.Candidates[tx.Sender]; dup {
				return protocol.ErrDuplicateCommitment.Error()
			}
			if tx.Type == TxBootstrapCommit && c.ActiveEpoch.FreeSlotsUsed >= protocol.MaxFreeEntrySlotsPerEpoch {
				return protocol.ErrFreeSlotsExhausted.Error()
			}
		}
	case TxReveal:
		if tx.Reveal == nil {
			return ErrInvalidTxPayload.Error()
		}
		if tx.Reveal.Epoch < activeEpoch {
			return fmt.Sprintf("%s: reveal epoch %d < active epoch %d (expired)", protocol.ErrEpochMismatch.Error(), tx.Reveal.Epoch, activeEpoch)
		}
		if tx.Reveal.Epoch == activeEpoch && nextHeight > hReveal {
			return fmt.Sprintf("%s: reveal window for epoch %d closed at H_reveal=%d (next block #%d)", ErrTxWindowClosed.Error(), activeEpoch, hReveal, nextHeight)
		}
	case TxChallenge:
		if tx.ChallengeEpoch < activeEpoch {
			return fmt.Sprintf("%s: challenge epoch %d < active epoch %d (expired)", protocol.ErrEpochMismatch.Error(), tx.ChallengeEpoch, activeEpoch)
		}
		if tx.ChallengeEpoch == activeEpoch && nextHeight > hFinal {
			return fmt.Sprintf("%s: challenge window for epoch %d closed at H_final=%d (next block #%d)", ErrTxWindowClosed.Error(), activeEpoch, hFinal, nextHeight)
		}
	case TxEquivocationEvidence:
		if tx.Evidence != nil {
			offender := tx.Evidence.VoteA.ValidatorAddr
			if c.SlashedEquivocations[EquivocationKey{Offender: offender, Height: tx.Evidence.Height}] {
				return ErrDuplicateEvidence.Error()
			}
		}
	}
	return ""
}

func (c *Chain) applyTx(tx *Tx, proposerAddr ncrypto.Address, height, hCommit, hExam, hReveal, hFinal uint64) error {
	if err := VerifyTx(tx); err != nil {
		return err
	}
	if tx.Nonce != c.Nonces[tx.Sender] {
		return ErrInvalidNonce
	}
	if c.Ledger.Balances[tx.Sender] < tx.Fee {
		return ErrInsufficientFunds
	}

	switch tx.Type {
	case TxTransfer:
		totalCost := tx.Amount + tx.Fee
		if totalCost < tx.Amount || c.Ledger.Balances[tx.Sender] < totalCost {
			return ErrInsufficientFunds
		}
		c.Ledger.Balances[tx.Sender] -= tx.Amount
		c.Ledger.Balances[tx.To] += tx.Amount
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxCommit:
		if height > hCommit {
			return fmt.Errorf("%w: commit at height %d > H_commit %d", ErrTxWindowClosed, height, hCommit)
		}
		if c.Ledger.Balances[tx.Sender] < tx.Fee+tx.Commitment.Bond {
			return ErrInsufficientFunds
		}
		if err := c.ActiveEpoch.SubmitCommitment(tx.Commitment); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxBootstrapCommit:
		if height > hCommit {
			return fmt.Errorf("%w: bootstrap commit at height %d > H_commit %d", ErrTxWindowClosed, height, hCommit)
		}
		if until, banned := c.FreeSlotBanUntilEpoch[tx.Sender]; banned && c.ActiveEpoch.Epoch <= until {
			return fmt.Errorf("%w: %s banned through epoch %d (current %d)", ErrFreeSlotBanned, tx.Sender.Short(), until, c.ActiveEpoch.Epoch)
		}
		if tx.Fee > 0 || tx.Commitment.Bond > 0 {
			if c.Ledger.Balances[tx.Sender] < tx.Fee+tx.Commitment.Bond {
				return ErrInsufficientFunds
			}
		}
		diff := c.BootstrapDifficultyBits
		if diff == 0 {
			diff = DefaultBootstrapDifficultyBits
		}
		if err := c.ActiveEpoch.SubmitBootstrapCommitment(tx.Commitment, *tx.GenesisTicket, diff); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxReveal:
		if height <= hExam || height > hReveal {
			return fmt.Errorf("%w: reveal at height %d outside (%d, %d]", ErrTxWindowClosed, height, hExam, hReveal)
		}
		if err := c.ActiveEpoch.SubmitReveal(tx.Reveal); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxChallenge:
		if height <= hReveal || height > hFinal {
			return fmt.Errorf("%w: challenge at height %d outside (%d, %d]", ErrTxWindowClosed, height, hReveal, hFinal)
		}
		if tx.ChallengeEpoch != c.ActiveEpoch.Epoch || tx.ChallengeTier != c.Policy.Tier.TierID {
			return protocol.ErrEpochMismatch
		}
		if c.Ledger.Balances[tx.Sender] < tx.Fee+c.Policy.ChallengeBondNoets {
			return ErrInsufficientFunds
		}
		// Build a key-handle carrying challenger's verified address for bisection accounting
		challengerHandle := &ncrypto.KeyPair{Address: tx.Sender}
		if _, err := c.ActiveEpoch.ChallengeProvisionalWinner(challengerHandle); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxValidatorStake:
		totalCost := tx.Amount + tx.Fee
		if totalCost < tx.Amount || c.Ledger.Balances[tx.Sender] < totalCost {
			return ErrInsufficientFunds
		}
		newStake := c.ValidatorStakes[tx.Sender] + tx.Amount
		if newStake < tx.Amount || newStake < MinValidatorStakeNoets {
			return fmt.Errorf("%w: total stake %d < min %d", ErrInsufficientStake, newStake, MinValidatorStakeNoets)
		}
		if err := c.Ledger.LockBond(tx.Sender, tx.Amount); err != nil {
			return err
		}
		c.ValidatorStakes[tx.Sender] = newStake
		c.ValidatorPubKeys[tx.Sender] = append([]byte(nil), tx.SenderPubKey...)
		if err := c.rebuildStakedValidators(); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxValidatorUnstake:
		curStake := c.ValidatorStakes[tx.Sender]
		if curStake < tx.Amount {
			return fmt.Errorf("%w: have %d, want %d", ErrInsufficientStakedAmount, curStake, tx.Amount)
		}
		rem := curStake - tx.Amount
		if rem > 0 && rem < MinValidatorStakeNoets {
			return fmt.Errorf("%w: remaining stake %d < min %d (unstake full amount to exit)", ErrInsufficientStake, rem, MinValidatorStakeNoets)
		}
		if rem == 0 && len(c.ValidatorStakes) == 1 && (c.Validators != nil || c.AutoSyncValidators) {
			return ErrLastValidatorCannotLeave
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)
		// Phase A8 (E2): Do NOT unlock immediately. Voting power drops right away,
		// while the unstaked bond enters the unbonding queue for 1 full epoch so
		// equivocation evidence remains 100% slashable across the entire window.
		c.UnbondingQueue = append(c.UnbondingQueue, UnbondingEntry{
			Validator:    tx.Sender,
			Amount:       tx.Amount,
			UnlockHeight: height + c.Schedule.EpochDuration(),
		})
		if rem == 0 {
			delete(c.ValidatorStakes, tx.Sender)
			delete(c.ValidatorPubKeys, tx.Sender)
		} else {
			c.ValidatorStakes[tx.Sender] = rem
		}
		if err := c.rebuildStakedValidators(); err != nil {
			return err
		}

	case TxEquivocationEvidence:
		ev := tx.Evidence
		if ev == nil || ev.Height == 0 || ev.Height > height {
			return fmt.Errorf("%w: evidence height %d out of bounds for block %d", ErrStaleEvidence, ev.Height, height)
		}
		if ev.GenesisHash != c.Blocks[0].Hash() {
			return fmt.Errorf("%w: evidence genesis %s != chain genesis %s", ErrInvalidEvidence, ev.GenesisHash.Short(), c.Blocks[0].Hash().Short())
		}
		if height-ev.Height > c.Schedule.EpochDuration() {
			return fmt.Errorf("%w: evidence age %d exceeds 1-epoch slashing window %d", ErrStaleEvidence, height-ev.Height, c.Schedule.EpochDuration())
		}
		offender := ev.VoteA.ValidatorAddr
		if tx.Sender == offender {
			return fmt.Errorf("%w: %s", ErrSelfReportForbidden, offender.Short())
		}
		// Verify offender was an active member of the BFT committee at ev.Height.
		vsAtH := c.ValidatorSetAtHeight[ev.Height]
		if ev.Height == height {
			vsAtH = c.Validators
		}
		if vsAtH == nil || !vsAtH.HasValidator(offender) || !bytes.Equal(vsAtH.byAddr[offender].PubKey, ev.OffenderPubKey) {
			return fmt.Errorf("%w: offender %s was not a committee validator at height %d", ErrUnknownValidator, offender.Short(), ev.Height)
		}
		eqKey := EquivocationKey{Offender: offender, Height: ev.Height}
		if c.SlashedEquivocations[eqKey] {
			return fmt.Errorf("%w: offender %s height %d", ErrDuplicateEvidence, offender.Short(), ev.Height)
		}
		totalSlashable := c.ValidatorStakes[offender]
		for _, u := range c.UnbondingQueue {
			if u.Validator == offender {
				totalSlashable += u.Amount
			}
		}
		if totalSlashable == 0 {
			return fmt.Errorf("%w: %s", ErrNothingToSlash, offender.Short())
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)
		reporter := tx.Sender
		// SPEC-003 §3.6 (P0 #4): 90% permanently burned, 10% bounty to non-offender reporter.
		if _, _, err := c.Ledger.SlashBondWithBountyBps(offender, totalSlashable, &reporter, EquivocationReporterBps); err != nil {
			return err
		}
		delete(c.ValidatorStakes, offender)
		delete(c.ValidatorPubKeys, offender)
		remainingQueue := c.UnbondingQueue[:0]
		for _, u := range c.UnbondingQueue {
			if u.Validator != offender {
				remainingQueue = append(remainingQueue, u)
			}
		}
		c.UnbondingQueue = remainingQueue
		c.SlashedEquivocations[eqKey] = true
		if err := c.rebuildStakedValidators(); err != nil {
			return err
		}

	default:
		return ErrInvalidTxPayload
	}

	c.Nonces[tx.Sender]++
	return nil
}

// VerifyHeaders validates block headers, linkage, timestamps, proposer/QC
// authorization, ML-DSA-65 block & transaction signatures, TxRoot, and ledger
// conservation without re-executing VM state transitions. Suitable for fast
// status polling; use VerifyChain for full Genesis-to-Tip state replay.
func (c *Chain) VerifyHeaders() error {
	if len(c.Blocks) == 0 {
		return ErrChainLinkBroken
	}
	genesisProposer := c.Blocks[0].Header.Proposer
	for i, blk := range c.Blocks {
		if blk.Header.Height != uint64(i) {
			return fmt.Errorf("%w: index %d has height %d", ErrChainLinkBroken, i, blk.Header.Height)
		}
		if i > 0 {
			if blk.Header.PrevHash != c.Blocks[i-1].Hash() {
				return fmt.Errorf("%w: height %d prev hash mismatch", ErrChainLinkBroken, i)
			}
			if err := ValidateBlockTimestamp(c.Blocks[i-1].Header.TimestampUnix, blk.Header.TimestampUnix); err != nil {
				return fmt.Errorf("%w: height %d parent=%d got=%d", err, i, c.Blocks[i-1].Header.TimestampUnix, blk.Header.TimestampUnix)
			}
		}
		if ncrypto.AddressFromPublicKey(blk.ProposerPubKey) != blk.Header.Proposer {
			return fmt.Errorf("%w: height %d proposer address mismatch", ErrInvalidBlock, i)
		}
		if err := ncrypto.Verify(blk.ProposerPubKey, ContextBlock, blk.Header.Encode(), blk.ProposerSig); err != nil {
			return fmt.Errorf("%w: height %d signature: %v", ErrInvalidBlock, i, err)
		}
		if ComputeTxRoot(blk.Txs) != blk.Header.TxRoot {
			return fmt.Errorf("%w: height %d tx root mismatch", ErrInvalidBlock, i)
		}
		if i > 0 {
			vs, hasSnap := c.ValidatorSetAtHeight[blk.Header.Height]
			if !hasSnap {
				vs = c.Validators
			}
			if vs != nil {
				expectedProp := vs.ProposerForRound(blk.Header.Height, blk.Header.Round, c.Blocks[i-1].Hash())
				if blk.Header.Proposer != expectedProp.Address {
					return fmt.Errorf("%w: height %d round %d got %s, scheduled %s", ErrUnexpectedProposer, i, blk.Header.Round, blk.Header.Proposer.Short(), expectedProp.Address.Short())
				}
				if err := VerifyQuorumCertificate(vs, c.Blocks[0].Hash(), blk.Header, blk.QC); err != nil {
					return fmt.Errorf("height %d QC: %w", i, err)
				}
			} else if blk.Header.Proposer != genesisProposer {
				return fmt.Errorf("%w: height %d non-BFT proposer %s != authorized genesis proposer %s",
					ErrUnexpectedProposer, i, blk.Header.Proposer.Short(), genesisProposer.Short())
			}
		}
		for _, tx := range blk.Txs {
			if err := VerifyTx(tx); err != nil {
				return fmt.Errorf("%w: height %d tx %s: %v", ErrInvalidBlock, i, tx.ID().Short(), err)
			}
		}
	}
	return c.Ledger.CheckConservation()
}

// VerifyChain performs full Genesis-to-Tip verification: first runs
// VerifyHeaders, then deterministically replays every block from Genesis #0 to
// Tip on a fresh Chain instance via ApplyBlock, asserting bit-exact agreement
// of every intermediate StateRoot, ExamRoot, baseline hash, and final state.
func (c *Chain) VerifyChain() error {
	if err := c.VerifyHeaders(); err != nil {
		return err
	}
	if len(c.Blocks) <= 1 {
		return nil
	}
	if c.genesisBaseline == nil {
		return fmt.Errorf("%w: missing genesis baseline for full state replay", ErrInvalidBlock)
	}

	led := protocol.NewLedger()
	addrs := make([]ncrypto.Address, 0, len(c.genesisBalances))
	for a := range c.genesisBalances {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return bytes.Compare(addrs[i][:], addrs[j][:]) < 0
	})
	for _, a := range addrs {
		led.CreditGenesis(a, c.genesisBalances[a])
	}
	ep1, err := protocol.NewEpochEngine(1, c.Policy, led, c.genesisBaseline)
	if err != nil {
		return fmt.Errorf("replay init epoch 1: %w", err)
	}
	replay := &Chain{
		Schedule:                c.Schedule,
		Policy:                  c.Policy,
		Validators:              c.BootstrapValidators,
		BootstrapValidators:     c.BootstrapValidators,
		AutoSyncValidators:      c.AutoSyncValidators,
		ValidatorStakes:         make(map[ncrypto.Address]uint64),
		ValidatorPubKeys:        make(map[ncrypto.Address][]byte),
		ValidatorSetAtHeight:    make(map[uint64]*ValidatorSet),
		SlashedEquivocations:    make(map[EquivocationKey]bool),
		FreeSlotBanUntilEpoch:   make(map[ncrypto.Address]uint64),
		Ledger:                  led,
		Nonces:                  make(map[ncrypto.Address]uint64),
		Blocks:                  []*Block{c.Blocks[0]},
		mempoolIDs:              make(map[ncrypto.Hash]struct{}),
		ActiveEpoch:             ep1,
		BootstrapDifficultyBits: c.BootstrapDifficultyBits,
		genesisBalances:         c.genesisBalances,
		genesisBaseline:         c.genesisBaseline,
	}
	for i := 1; i < len(c.Blocks); i++ {
		if err := replay.ApplyBlock(c.Blocks[i]); err != nil {
			return fmt.Errorf("replay height %d: %w", i, err)
		}
	}
	if replay.ComputeStateRoot() != c.ComputeStateRoot() {
		return fmt.Errorf("%w: full replay state root %s != live chain %s",
			ErrStateRootMismatch, replay.ComputeStateRoot().Short(), c.ComputeStateRoot().Short())
	}
	return nil
}
