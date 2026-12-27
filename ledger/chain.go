package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/counted"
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

// canonicalKey encodes (Offender || be64(Height)) as a fixed 40-byte string
// whose natural cmp.Ordered ascending byte order is strictly identical to
// (Offender asc, Height asc) so ledger uses crypto.SortedKeys directly.
func (k EquivocationKey) canonicalKey() string {
	var raw [40]byte
	copy(raw[:32], k.Offender[:])
	binary.BigEndian.PutUint64(raw[32:], k.Height)
	return string(raw[:])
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

// TxLocation records the finalized block height and metadata for an included
// transaction in the O(1) txID -> height read index maintained on block commit
// (non-consensus read index; derived strictly from finalized blocks).
type TxLocation struct {
	Height    uint64
	TxIndex   int
	BlockHash ncrypto.Hash
	Epoch     uint64
	Type      TxType
	Sender    ncrypto.Address
	Nonce     uint64
}

// Chain couples Noegesis's Fast Layer post-quantum blockchain with the Slow Layer
// seven-stage evolutionary EpochEngine. All state transitions are pure functions
// of block data (zero I/O, zero callbacks, zero wall clock).
type Chain struct {
	schedule               EpochSchedule
	policy                 protocol.NichePolicy
	validators             *ValidatorSet              // Active BFT committee for height H+1 (nil = single-proposer devnet mode)
	nextValidators         *ValidatorSet              // Pre-committed BFT committee for height H+2 (CometBFT H+2 pipeline delay)
	bootstrapValidators    *ValidatorSet              // Optional genesis bootstrap committee (non-spendable bootstrap weight)
	stakedValidators       *ValidatorSet              // Live committee derived from on-chain TxValidatorStake/Unstake
	autoSyncValidators     bool                       // When true, StakedValidators activates as Validators on the next block
	validatorStakes        map[ncrypto.Address]uint64 // Active bonded stake per validator address
	validatorPubKeys       map[ncrypto.Address][]byte // Registered ML-DSA-65 pubkey per bonded validator
	validatorSetAtHeight   map[uint64]*ValidatorSet   // Historical committee snapshot governing each block height
	unbondingQueue         []UnbondingEntry           // Validator unstake entries locked for 1 full epoch (slashable)
	slashedEquivocations   map[string]bool            // Deduplicates processed Block.Evidence per canonicalKey(offender, height)
	freeSlotBanUntilEpoch  map[ncrypto.Address]uint64 // Cooldown ban on zero-bond free slots after fraudulent free-slot claim
	totalProposerFees      uint64                     // Cumulative Fast Layer fees awarded to block proposers (50% share)
	ledger                 *protocol.Ledger
	nonces                 *ncrypto.Trie32[uint64]
	blocks                 *counted.BlockLog[*Block]
	txIndex                *counted.HashMap[TxLocation]             // O(1) txID -> height index bounded by txLookupLimit (nil on dry-run clones)
	txIndexQueue           *counted.FIFOQueue[txIndexHeightSegment] // Encapsulated FIFO height segments for O(1)-amortized txlookuplimit eviction (Round-14 P0 #3)
	txLookupLimit          uint64                                   // Block height window for txID index (0 = DefaultTxLookupLimit; TxLookupUnlimited = unbounded)
	touchedByHeight        map[uint64][]ncrypto.Address             // Non-consensus per-block touched accounts (bounded to maxTouchedHistory heights)
	blockTouchedExtra      []ncrypto.Address                        // Scratch per-block non-ledger touched addresses (nonces/stakes)
	stateRootBuckets       counted.StateRootBuckets                 // Non-consensus CoW serialized 56B account records partitioned by addr[0]
	stateRootDirty         [4]uint64                                // Non-consensus 256-bit dirty bucket mask for nonces
	stateRootCacheReady    bool                                     // Non-consensus flag: stateRootBuckets initialized
	packing                PackingPolicy
	mp                     *mempoolIndex // Incremental O(1)/O(log S) pending+queued mempool index
	evPool                 *evidencePool // Independent CometBFT verified equivocation evidence pool (no sender/nonce/fee)
	MaxMempoolSize         int           // Global pending mempool tx cap (0 = DefaultMaxMempoolSize)
	MaxQueuedMempoolSize   int           // Global queued future-nonce tx cap (0 = DefaultMaxQueuedMempoolSize)
	MaxMempoolPerSender    int           // Per-sender pending tx cap (0 = DefaultMaxMempoolPerSender)
	MaxQueuedPerSender     int           // Per-sender queued tx cap (0 = DefaultMaxQueuedPerSender)
	MinMempoolFeeNoets     uint64        // Minimum mempool fee floor (0 = DefaultMinMempoolFeeNoets)
	QueuedTxLifetimeBlocks uint64        // Block-height TTL for queued future-nonce txs (0 = DefaultQueuedTxLifetimeBlocks)
	LastDroppedTxs         []TxRejection // Non-consensus operational log of txs dropped/evicted on the last block
	activeEpoch            *protocol.EpochEngine
	epochHistory           []*protocol.EpochSummary
	daStore                *storage.CASStore
	daSamples              int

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
	// Require exact match between the active EpochSchedule and policy.PhaseDurations
	// so Block #0's PolicyHash / GenesisHash and ExamOracleParams sub-windows never
	// silently diverge from the executed phase timings (Round-7 P1 #7).
	if policy.PhaseDurations != schedule.ToPhaseDurations() {
		return nil, fmt.Errorf("%w: schedule PhaseDurations (%+v) != policy.PhaseDurations (%+v)",
			protocol.ErrInvalidPolicy, schedule.ToPhaseDurations(), policy.PhaseDurations)
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}

	// Clone genesisBaseline on entry so caller mutations cannot alias consensus
	// state or Block #0 baseline commitments (Consensus Invariant #5, Round-8 P1 #7).
	baselineCopy := genesisBaseline.Clone()

	led := protocol.NewLedger()
	// Deterministic sorted genesis seeding (bulk Trie32Builder on empty ledger)
	addrs := ncrypto.SortedAddressKeys(genesisBalances)
	led.SeedGenesisBalances(addrs, genesisBalances)

	ep1, err := protocol.NewEpochEngine(1, policy, led, baselineCopy)
	if err != nil {
		return nil, err
	}

	genBalancesCopy := make(map[ncrypto.Address]uint64, len(genesisBalances))
	for _, a := range addrs {
		genBalancesCopy[a] = genesisBalances[a]
	}

	var initNextVS *ValidatorSet
	if bootstrapValidators != nil {
		initNextVS = bootstrapValidators.CopyIncrementProposerPriority(1)
	}

	c := &Chain{
		schedule:              schedule,
		policy:                policy,
		validators:            bootstrapValidators.Clone(),
		nextValidators:        initNextVS,
		bootstrapValidators:   bootstrapValidators.Clone(),
		validatorStakes:       make(map[ncrypto.Address]uint64),
		validatorPubKeys:      make(map[ncrypto.Address][]byte),
		validatorSetAtHeight:  make(map[uint64]*ValidatorSet),
		slashedEquivocations:  make(map[string]bool),
		freeSlotBanUntilEpoch: make(map[ncrypto.Address]uint64),
		ledger:                led,
		nonces:                nil,
		blocks:                counted.NewBlockLog[*Block](16),
		txIndex:               counted.NewTxIndexHashMap[TxLocation](0),
		touchedByHeight:       make(map[uint64][]ncrypto.Address),
		mp:                    newMempoolIndex(),
		evPool:                newEvidencePool(),
		activeEpoch:           ep1,
		genesisBalances:       genBalancesCopy,
		genesisBaseline:       baselineCopy,
	}

	// Seal Genesis block at Height 0
	genesisHeader := BlockHeader{
		Height:             0,
		PrevHash:           ncrypto.Hash{},
		Epoch:              0,
		TimestampUnix:      0,
		TxRoot:             ComputeTxRoot(nil),
		TxCount:            0,
		EvidenceHash:       ComputeEvidenceRoot(nil),
		StateRoot:          c.ComputeStateRoot(),
		ValidatorsHash:     validatorSetHash(c.validators),
		NextValidatorsHash: validatorSetHash(c.nextValidators),
		BaselineArchHash:   baselineCopy.ArchHash(),
		BaselineWeightRoot: baselineCopy.WeightRoot(),
		Proposer:           genesisProposer.Address,
	}
	sig, err := genesisProposer.SignDeterministic(ContextBlock, genesisHeader.Encode())
	if err != nil {
		return nil, err
	}
	c.blocks.Append(&Block{
		Header:         genesisHeader,
		ProposerPubKey: genesisProposer.PublicKeyBytes(),
		ProposerSig:    sig,
	})

	return c, nil
}

// Height returns the latest sealed block height.
func (c *Chain) Height() uint64 {
	tip, ok := c.blocks.Last()
	if !ok || tip == nil {
		return 0
	}
	return tip.Header.Height
}

// Tip returns a deep copy of the latest sealed block (Consensus Invariant #5).
func (c *Chain) Tip() *Block {
	tip, ok := c.blocks.Last()
	if !ok || tip == nil {
		return nil
	}
	return tip.Clone()
}

// NextNonce returns the expected next nonce for account addr.
func (c *Chain) NextNonce(addr ncrypto.Address) uint64 {
	v, _ := c.nonces.Get(addr)
	return v
}

// serializeStateRootBucket serializes all tracked accounts with addr[0] == prefix
// in exact ascending [32]byte order as 56-byte (addr||bal||locked||nonce) records.
// Allocates a fresh slice so dry-run clones never alias parent buckets (CoW).
func (c *Chain) serializeStateRootBucket(prefix byte) []byte {
	acctIt := c.ledger.IterPrefixByte(prefix)
	nonceIt := c.nonces.IterPrefixByte(prefix)
	hasAcct := acctIt != nil && acctIt.Next()
	hasNonce := nonceIt != nil && nonceIt.Next()
	if !hasAcct && !hasNonce {
		return nil
	}
	var ak, nk [32]byte
	if hasAcct {
		ak = acctIt.Key()
	}
	if hasNonce {
		nk = nonceIt.Key()
	}
	var out []byte
	var rec [56]byte
	for hasAcct || hasNonce {
		var addr [32]byte
		var bal, locked, nonce uint64
		cmp := 0
		if hasAcct && hasNonce {
			cmp = bytes.Compare(ak[:], nk[:])
		} else if hasAcct {
			cmp = -1
		} else {
			cmp = 1
		}
		if cmp <= 0 {
			addr = ak
			a := acctIt.Value()
			bal = a.Balance
			locked = a.LockedBond
			hasAcct = acctIt.Next()
			if hasAcct {
				ak = acctIt.Key()
			}
		}
		if cmp >= 0 {
			addr = nk
			nonce = nonceIt.Value()
			hasNonce = nonceIt.Next()
			if hasNonce {
				nk = nonceIt.Key()
			}
		}
		copy(rec[0:32], addr[:])
		binary.BigEndian.PutUint64(rec[32:40], bal)
		binary.BigEndian.PutUint64(rec[40:48], locked)
		binary.BigEndian.PutUint64(rec[48:56], nonce)
		out = append(out, rec[:]...)
	}
	return out
}

// ComputeStateRoot deterministically hashes all account balances, locked bonds,
// nonces, supply counters, and active baseline identity into a 32-byte root.
// Uses a 256-bucket CoW serialized account cache partitioned by addr[0] so normal
// blocks only re-serialize the 1-3 dirty buckets touched by the block and stream
// the remaining contiguous slices directly into hardware-accelerated SHA-256.
func (c *Chain) ComputeStateRoot() ncrypto.Hash {
	h := sha256.New()
	h.Write([]byte(DomainStateRoot))
	h.Write([]byte{0})

	var hdr [24 + 96]byte
	binary.BigEndian.PutUint64(hdr[0:8], c.ledger.TotalGenesis())
	binary.BigEndian.PutUint64(hdr[8:16], c.ledger.TotalMinted())
	binary.BigEndian.PutUint64(hdr[16:24], c.ledger.TotalBurned())

	// SPEC-003 §3.8: Commit canonical NichePolicy into StateRoot (and Block #0 GenesisHash).
	polHash := c.policy.PolicyHash()
	copy(hdr[24:56], polHash[:])

	arch := c.activeEpoch.Baseline().ArchHash()
	wroot := c.activeEpoch.Baseline().WeightRoot()
	copy(hdr[56:88], arch[:])
	copy(hdr[88:120], wroot[:])
	h.Write(hdr[:])

	if !c.stateRootCacheReady {
		_ = c.ledger.DrainDirtyBuckets()
		c.stateRootDirty = [4]uint64{}
		for b := 0; b < 256; b++ {
			c.stateRootBuckets.Set(byte(b), c.serializeStateRootBucket(byte(b)))
		}
		c.stateRootCacheReady = true
	} else if c.ledger.HasDirtyBuckets() || (c.stateRootDirty[0]|c.stateRootDirty[1]|c.stateRootDirty[2]|c.stateRootDirty[3]) != 0 {
		ledDirty := c.ledger.DrainDirtyBuckets()
		for w := 0; w < 4; w++ {
			mask := c.stateRootDirty[w] | ledDirty[w]
			c.stateRootDirty[w] = 0
			for mask != 0 {
				bit := 0
				for (mask & (uint64(1) << bit)) == 0 {
					bit++
				}
				b := w*64 + bit
				c.stateRootBuckets.Set(byte(b), c.serializeStateRootBucket(byte(b)))
				mask &^= uint64(1) << bit
			}
		}
	}
	c.forEachStateRootBucket(func(_ int, data []byte) bool {
		if len(data) > 0 {
			h.Write(data)
		}
		return true
	})

	var tail []byte
	if c.stakedValidators != nil {
		vh := c.stakedValidators.Hash()
		tail = append(tail, vh[:]...)
	}
	// SPEC-003 §3.8: Commit genesis bootstrap committee into StateRoot (and Block #0 GenesisHash).
	if c.bootstrapValidators != nil {
		bvh := c.bootstrapValidators.Hash()
		tail = append(tail, 0x01)
		tail = append(tail, bvh[:]...)
	}
	// P0 #2 & P0 #4 (CometBFT ProposerPriority WRR + H+2 pipeline): Commit BOTH
	// active V_{H+1} (tag 0x03) and pre-committed V_{H+2} (tag 0x04) into StateRoot.
	if c.validators != nil {
		tail = append(tail, 0x03)
		tail = binary.BigEndian.AppendUint32(tail, uint32(len(c.validators.Validators)))
		for _, v := range c.validators.Validators {
			tail = append(tail, v.Address[:]...)
			tail = binary.BigEndian.AppendUint64(tail, v.VotingPower)
			tail = binary.BigEndian.AppendUint64(tail, uint64(v.ProposerPriority))
		}
	}
	if c.nextValidators != nil {
		tail = append(tail, 0x04)
		tail = binary.BigEndian.AppendUint32(tail, uint32(len(c.nextValidators.Validators)))
		for _, v := range c.nextValidators.Validators {
			tail = append(tail, v.Address[:]...)
			tail = binary.BigEndian.AppendUint64(tail, v.VotingPower)
			tail = binary.BigEndian.AppendUint64(tail, uint64(v.ProposerPriority))
		}
	}
	// Commit Phase A8 UnbondingQueue and SlashedEquivocations deterministically (Invariants #4 & #6).
	if len(c.unbondingQueue) > 0 {
		tail = binary.BigEndian.AppendUint32(tail, uint32(len(c.unbondingQueue)))
		for _, u := range c.unbondingQueue {
			tail = append(tail, u.Validator[:]...)
			tail = binary.BigEndian.AppendUint64(tail, u.Amount)
			tail = binary.BigEndian.AppendUint64(tail, u.UnlockHeight)
		}
	}
	if len(c.slashedEquivocations) > 0 {
		keys := ncrypto.SortedKeys(c.slashedEquivocations)
		tail = binary.BigEndian.AppendUint32(tail, uint32(len(keys)))
		for _, k := range keys {
			tail = append(tail, k...)
		}
	}
	if len(c.freeSlotBanUntilEpoch) > 0 {
		banAddrs := ncrypto.SortedAddressKeys(c.freeSlotBanUntilEpoch)
		tail = append(tail, 0x02)
		tail = binary.BigEndian.AppendUint32(tail, uint32(len(banAddrs)))
		for _, a := range banAddrs {
			tail = append(tail, a[:]...)
			tail = binary.BigEndian.AppendUint64(tail, c.freeSlotBanUntilEpoch[a])
		}
	}
	if len(tail) > 0 {
		h.Write(tail)
	}
	var out ncrypto.Hash
	h.Sum(out[:0])
	return out
}

// advanceValidatorsForNextHeight snapshots the governing committee for
// executedHeight, promotes the already-committed V_{executedHeight+1} into
// c.validators, and computes V_{executedHeight+2} incorporating any dynamic
// stake/unstake/slash mutations from executedHeight (CometBFT H+2 delay,
// SPEC-003 §4.5.1 #4). In BFT mode, neither V_{H+1} nor V_{H+2} may ever be
// nil or empty (Round-7 P1 #5: vNext==nil fallback branches deleted).
func (c *Chain) advanceValidatorsForNextHeight(executedHeight uint64) error {
	blockVS := c.validators
	if blockVS == nil {
		if c.autoSyncValidators {
			return ErrEmptyValidatorSet
		}
		return nil
	}
	c.validatorSetAtHeight[executedHeight] = blockVS
	// Round-7 P2 #15: prune historical validator-set snapshots older than the
	// evidence slashing window (EpochDuration). Equivocation evidence at height h
	// is valid iff h + EpochDuration > tipHeight (ledger/evidence_pool.go), so
	// snapshots with h + EpochDuration <= executedHeight can never be slashed.
	if epDur := c.schedule.EpochDuration(); epDur > 0 && executedHeight >= epDur {
		cutoff := executedHeight - epDur
		for _, h := range ncrypto.SortedKeys(c.validatorSetAtHeight) {
			if h <= cutoff {
				delete(c.validatorSetAtHeight, h)
			}
		}
	}

	vNext := c.nextValidators
	if vNext == nil || len(vNext.Validators) == 0 {
		return ErrEmptyValidatorSet
	}

	var vPlus2 *ValidatorSet
	if c.autoSyncValidators {
		eff, err := c.effectiveValidators()
		if err != nil {
			return err
		}
		if eff == nil || len(eff.Validators) == 0 {
			return ErrEmptyValidatorSet
		}
		vPlus2 = eff.WithPrioritiesFrom(vNext).CopyIncrementProposerPriority(1)
	} else {
		vPlus2 = vNext.CopyIncrementProposerPriority(1)
	}
	if vPlus2 == nil || len(vPlus2.Validators) == 0 {
		return ErrEmptyValidatorSet
	}

	c.validators = vNext
	c.nextValidators = vPlus2
	return nil
}

// wouldEmptyValidatorsOnRemoval reports whether removing addr from active
// consensus membership would leave the BFT validator set empty (Round-7 P1 #5).
func (c *Chain) wouldEmptyValidatorsOnRemoval(addr ncrypto.Address) bool {
	if c.validators == nil && !c.autoSyncValidators {
		return false
	}
	if !c.autoSyncValidators {
		if c.validators == nil || len(c.validators.Validators) == 0 {
			return true
		}
		return len(c.validators.Validators) == 1 && c.validators.HasValidator(addr)
	}
	remaining := 0
	seen := make(map[ncrypto.Address]struct{})
	if c.bootstrapValidators != nil {
		for _, bv := range c.bootstrapValidators.Validators {
			if bv.Address == addr {
				continue
			}
			if _, ok := seen[bv.Address]; !ok {
				seen[bv.Address] = struct{}{}
				remaining++
			}
		}
	}
	for _, k := range ncrypto.SortedAddressKeys(c.validatorStakes) {
		if k == addr || c.validatorStakes[k] == 0 {
			continue
		}
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			remaining++
		}
	}
	return remaining == 0
}

func (c *Chain) releaseMaturedUnbondings(height uint64) error {
	if len(c.unbondingQueue) == 0 {
		return nil
	}
	remaining := make([]UnbondingEntry, 0, len(c.unbondingQueue))
	for _, u := range c.unbondingQueue {
		if u.UnlockHeight <= height {
			if err := c.ledger.UnlockBond(u.Validator, u.Amount); err != nil {
				return err
			}
		} else {
			remaining = append(remaining, u)
		}
	}
	c.unbondingQueue = remaining
	return nil
}

func (c *Chain) rebuildStakedValidators() error {
	if len(c.validatorStakes) == 0 {
		c.stakedValidators = nil
		return nil
	}
	vals := make([]Validator, 0, len(c.validatorStakes))
	for _, addr := range ncrypto.SortedAddressKeys(c.validatorStakes) {
		stake := c.validatorStakes[addr]
		if stake == 0 {
			continue
		}
		vals = append(vals, Validator{
			Address:     addr,
			PubKey:      c.validatorPubKeys[addr],
			VotingPower: stake,
		})
	}
	if len(vals) == 0 {
		c.stakedValidators = nil
		return nil
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		return err
	}
	c.stakedValidators = vs
	return nil
}

// effectiveValidators merges optional genesis BootstrapValidators with live
// on-chain ValidatorStakes deterministically when AutoSyncValidators is enabled.
// This ensures a permissionless staker joins a running genesis BFT committee
// seamlessly instead of evicting the genesis committee and halting consensus.
// Any inconsistency (e.g. missing/mismatched validator pubkey) returns an error
// instead of silently falling back to a stale validator set.
func (c *Chain) effectiveValidators() (*ValidatorSet, error) {
	if !c.autoSyncValidators {
		return c.validators, nil
	}
	if c.bootstrapValidators == nil {
		return c.stakedValidators, nil
	}
	if len(c.validatorStakes) == 0 {
		return c.bootstrapValidators, nil
	}
	merged := make(map[ncrypto.Address]Validator, len(c.bootstrapValidators.Validators)+len(c.validatorStakes))
	for _, bv := range c.bootstrapValidators.Validators {
		merged[bv.Address] = Validator{
			Address:     bv.Address,
			PubKey:      append([]byte(nil), bv.PubKey...),
			VotingPower: bv.VotingPower,
		}
	}
	for _, addr := range ncrypto.SortedAddressKeys(c.validatorStakes) {
		stake := c.validatorStakes[addr]
		if stake == 0 {
			continue
		}
		merged[addr] = Validator{
			Address:     addr,
			PubKey:      append([]byte(nil), c.validatorPubKeys[addr]...),
			VotingPower: stake,
		}
	}
	vals := make([]Validator, 0, len(merged))
	for _, addr := range ncrypto.SortedAddressKeys(merged) {
		vals = append(vals, merged[addr])
	}
	vs, err := NewValidatorSet(vals)
	if err != nil {
		return nil, fmt.Errorf("ledger: merge effective validators: %w", err)
	}
	return vs, nil
}

func validatorSetHash(vs *ValidatorSet) ncrypto.Hash {
	if vs == nil {
		return ncrypto.Hash{}
	}
	return vs.Hash()
}

func (c *Chain) collectFee(sender, proposer ncrypto.Address, fee uint64) {
	if fee == 0 {
		return
	}
	tip, err := c.ledger.CollectFee(sender, proposer, fee, FeeBurnBps)
	if err != nil {
		return
	}
	c.totalProposerFees += tip
}

// CheckTxMempoolEligibility verifies ML-DSA-65 authentication, nonce bounds,
// basic liquid balance sufficiency, and active epoch window eligibility so
// spam, unfunded, or out-of-window transactions are rejected before entering
// the mempool.
func (c *Chain) CheckTxMempoolEligibility(tx *Tx) error {
	if err := verifyTx(tx, protocol.VerifyRevealSignature); err != nil {
		return err
	}
	return c.checkMempoolWindow(tx, c.Height()+1)
}

func (c *Chain) checkMempoolWindow(tx *Tx, nextHeight uint64) error {
	expectedNonce := c.NextNonce(tx.Sender)
	if tx.Nonce < expectedNonce {
		return fmt.Errorf("%w: tx nonce %d < account next nonce %d", ErrInvalidNonce, tx.Nonce, expectedNonce)
	}
	if tx.Nonce-expectedNonce > DefaultMaxNonceGap {
		return fmt.Errorf("%w: tx nonce %d exceeds max future gap (%d + %d)", ErrInvalidNonce, tx.Nonce, expectedNonce, DefaultMaxNonceGap)
	}
	if !c.isZeroFeeExempt(tx) && tx.Fee < c.minMempoolFee() {
		return fmt.Errorf("%w: fee %d < min %d", ErrFeeTooLow, tx.Fee, c.minMempoolFee())
	}
	bal := c.ledger.BalanceOf(tx.Sender)
	if bal < tx.Fee {
		return ErrInsufficientFunds
	}
	epoch := c.activeEpoch.Epoch()
	_, hCommit, hExam, hReveal, hFinal := c.schedule.Bounds(epoch)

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
		if c.activeEpoch.HasCandidate(tx.Sender) {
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
		if c.activeEpoch.HasCandidate(tx.Sender) {
			return protocol.ErrDuplicateCommitment
		}
		if c.activeEpoch.FreeSlotsUsed() >= c.policy.MaxFreeEntrySlots {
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
		totalCost := tx.Fee + c.policy.ChallengeBondNoets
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
	hStart, hCommit, hExam, hReveal, hFinal := c.schedule.Bounds(epoch)
	switch height {
	case hCommit:
		if c.schedule.MinCommitDurationSec > 0 && hCommit > hStart && int(hStart) < c.blocks.Len() {
			elapsed := blockTs - c.blocks.At(int(hStart)).Header.TimestampUnix
			if elapsed < c.schedule.MinCommitDurationSec {
				return fmt.Errorf("%w: commit phase elapsed %ds < min %ds (H_start=%d -> H_commit=%d)",
					ErrPhaseDurationTooShort, elapsed, c.schedule.MinCommitDurationSec, hStart, hCommit)
			}
		}
	case hExam:
		if c.schedule.MinExamDurationSec > 0 && int(hCommit) < c.blocks.Len() {
			elapsed := blockTs - c.blocks.At(int(hCommit)).Header.TimestampUnix
			if elapsed < c.schedule.MinExamDurationSec {
				return fmt.Errorf("%w: future-reality phase elapsed %ds < min %ds (H_commit=%d -> H_exam=%d)",
					ErrPhaseDurationTooShort, elapsed, c.schedule.MinExamDurationSec, hCommit, hExam)
			}
		}
	case hReveal:
		if c.schedule.MinRevealDurationSec > 0 && int(hExam) < c.blocks.Len() {
			elapsed := blockTs - c.blocks.At(int(hExam)).Header.TimestampUnix
			if elapsed < c.schedule.MinRevealDurationSec {
				return fmt.Errorf("%w: reveal phase elapsed %ds < min %ds (H_exam=%d -> H_reveal=%d)",
					ErrPhaseDurationTooShort, elapsed, c.schedule.MinRevealDurationSec, hExam, hReveal)
			}
		}
	case hFinal:
		if c.schedule.MinChallengeDurationSec > 0 && int(hReveal) < c.blocks.Len() {
			elapsed := blockTs - c.blocks.At(int(hReveal)).Header.TimestampUnix
			if elapsed < c.schedule.MinChallengeDurationSec {
				return fmt.Errorf("%w: challenge phase elapsed %ds < min %ds (H_reveal=%d -> H_final=%d)",
					ErrPhaseDurationTooShort, elapsed, c.schedule.MinChallengeDurationSec, hReveal, hFinal)
			}
		}
	}
	return nil
}

func (c *Chain) produceBlockForRound(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	blk, dry, err := c.PrepareProducedBlockWithExam(proposer, round, timestampUnix, examPayload)
	if err != nil {
		return nil, err
	}
	c.commitFromClone(dry)
	return blk, nil
}

// PrepareProducedBlockWithExam builds and validates Height+1 on an isolated
// dry-run clone WITHOUT advancing c's in-memory tip. Callers holding the chain
// write lock can persist the sealed block to disk first (CometBFT ordering) and
// then invoke CommitPreparedBlock(dry).
func (c *Chain) PrepareProducedBlockWithExam(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, *Chain, error) {
	dry := c.CloneForProposal()
	blk, err := dry.produceBlockForRoundInPlace(proposer, round, timestampUnix, examPayload)
	if err != nil {
		return nil, nil, err
	}
	return blk.Clone(), dry, nil
}

func (c *Chain) produceBlockForRoundInPlace(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	if proposer == nil {
		return nil, ErrInvalidBlock
	}
	if c.validators == nil {
		if gen, ok := c.blocks.Genesis(); ok && proposer.Address != gen.Header.Proposer {
			return nil, fmt.Errorf("%w: non-BFT block proposer %s != authorized genesis proposer %s",
				ErrUnexpectedProposer, proposer.Address.Short(), gen.Header.Proposer.Short())
		}
	}
	if err := ValidateBlockTimestamp(c.Tip().Header.TimestampUnix, timestampUnix); err != nil {
		return nil, fmt.Errorf("%w: parent=%d proposed=%d", err, c.Tip().Header.TimestampUnix, timestampUnix)
	}
	nextHeight := c.Height() + 1
	epoch := c.activeEpoch.Epoch()
	if err := c.validatePhaseDuration(nextHeight, timestampUnix, epoch); err != nil {
		return nil, err
	}
	c.ledger.ResetTouched()
	c.blockTouchedExtra = c.blockTouchedExtra[:0]
	_, hCommit, hExam, hReveal, hFinal := c.schedule.Bounds(epoch)

	examPayload = examPayload.Clone()

	// Phase A2 + P0 #3: At height H_exam+1, the proposer includes a valid exam
	// payload in the block body OR nil when live post-cutoff material is
	// insufficient (fail-safe stagnant epoch: zero ExamRoot, 0 NOE minted, bonds refunded).
	if nextHeight == hExam+1 {
		if examPayload == nil {
			if err := c.activeEpoch.MarkStagnantNoExam(c.Tip().Hash()); err != nil {
				return nil, fmt.Errorf("height %d mark stagnant no-exam: %w", nextHeight, err)
			}
		} else {
			if err := examPayload.Validate(); err != nil {
				return nil, fmt.Errorf("%w: height %d (H_exam+1) requires valid exam payload", err, nextHeight)
			}
			if err := c.activeEpoch.FinalizeFutureReality(c.Tip().Hash(), examPayload.CanaryExam(), examPayload.FullExam()); err != nil {
				return nil, fmt.Errorf("height %d finalize future reality: %w", nextHeight, err)
			}
		}
	} else if examPayload != nil {
		return nil, fmt.Errorf("%w: unexpected exam payload at height %d (only allowed at H_exam+1=%d)", ErrExamPayloadInvalid, nextHeight, hExam+1)
	}

	// Pack executable pending transactions in descending fee/byte order while
	// strictly preserving per-sender ascending nonce order and enforcing per-block
	// tx-count (MaxBlockTxs) and byte-size (MaxBlockTxBytes <= MaxFrameBytes/2) caps.
	evidence := c.selectPendingEvidenceForBlock()
	var remaining int
	if c.packing != nil {
		budget, err := c.packing.TxBudget(c.ValidatorCount(), examPayload, evidence)
		if err != nil {
			return nil, err
		}
		remaining = budget
	}
	ordered := c.selectPendingForBlock()
	c.LastDroppedTxs = nil

	var included []*Tx
	includedIDs := make(map[ncrypto.Hash]struct{}, len(ordered))
	var blockTxBytes uint64
	for _, entry := range ordered {
		tx := entry.tx
		if len(included) >= MaxBlockTxs {
			break
		}
		txBytes := entry.size
		if blockTxBytes+txBytes > MaxBlockTxBytes {
			continue
		}
		expectedNonce := c.NextNonce(tx.Sender)
		if tx.Nonce > expectedNonce {
			continue
		}
		wireBytes := entry.wireBytes
		if c.packing != nil {
			if wireBytes == 0 {
				n, err := c.packing.TxBytes(tx)
				if err != nil {
					return nil, err
				}
				wireBytes = n
			}
			// Defer only this transaction. Later senders may still fit.
			if wireBytes > remaining {
				continue
			}
		}
		// Mempool entries already passed VerifyTx on admission and were cloned
		// into immutable mempoolEntry copies; applyTxValidated skips duplicate
		// ML-DSA-65 verification while ApplyBlock always verifies unconditionally.
		if err := c.applyTxValidated(tx, proposer.Address, nextHeight, hCommit, hExam, hReveal, hFinal); err != nil {
			c.LastDroppedTxs = append(c.LastDroppedTxs, TxRejection{
				TxID:   tx.ID(),
				Type:   tx.Type,
				Sender: tx.Sender,
				Nonce:  tx.Nonce,
				Height: nextHeight,
				Epoch:  epoch,
				Reason: err.Error(),
			})
			c.EvictMempoolTx(tx.ID())
			continue
		}
		remaining -= wireBytes
		included = append(included, tx.Clone())
		includedIDs[tx.ID()] = struct{}{}
		blockTxBytes += txBytes
	}
	c.pruneMempoolAfterBlock(includedIDs, nextHeight)

	// Pull verified equivocation evidences from the independent CometBFT evidence
	// pool (no sender/nonce/fee) and execute them before releasing unbondings.
	var includedEvidence []*EquivocationEvidence
	for _, ev := range evidence {
		if err := c.applyEvidence(ev, proposer.Address, nextHeight); err != nil {
			continue
		}
		includedEvidence = append(includedEvidence, ev.Clone())
	}
	c.pruneEvidencePool(nextHeight)

	// Release matured validator unbonding entries AFTER block transactions so
	// equivocation evidence arriving on the unlock block still slashes the offender.
	if err := c.releaseMaturedUnbondings(nextHeight); err != nil {
		return nil, fmt.Errorf("height %d release unbondings: %w", nextHeight, err)
	}

	// At H_reveal: run Stage 4 Canary Screening + Stage 5 Deterministic Ranking
	if nextHeight == hReveal {
		if err := c.activeEpoch.RunCanaryScreening(); err != nil {
			return nil, fmt.Errorf("height %d canary screening: %w", nextHeight, err)
		}
		if err := c.activeEpoch.RunDeterministicRanking(); err != nil {
			return nil, fmt.Errorf("height %d deterministic ranking: %w", nextHeight, err)
		}
	}

	// Capture active epoch ExamRoot BEFORE H_final rotates ActiveEpoch to epoch+1.
	// Blocks in [H_start, H_exam] have zero ExamRoot; blocks in [H_exam+1, H_final]
	// anchor the locked 32-byte ExamRoot directly in BlockHeader under consensus signatures.
	var headerExamRoot ncrypto.Hash
	if nextHeight > hExam && nextHeight <= hFinal {
		headerExamRoot = c.activeEpoch.ExamRoot()
	}

	// At H_final: run Stage 7 Ratchet & Mint and initialize Epoch + 1
	if nextHeight == hFinal {
		summary, err := c.activeEpoch.FinalizeRatchetAndMint()
		if err != nil {
			return nil, fmt.Errorf("height %d finalize ratchet: %w", nextHeight, err)
		}
		for _, bannedAddr := range summary.SlashedFreeSlotMiners {
			until := epoch + c.policy.FreeSlotFraudCooldownEpochs
			if until > c.freeSlotBanUntilEpoch[bannedAddr] {
				c.freeSlotBanUntilEpoch[bannedAddr] = until
			}
		}
		c.epochHistory = append(c.epochHistory, summary)

		nextEp, err := protocol.NewEpochEngine(epoch+1, c.policy, c.ledger, c.activeEpoch.Baseline())
		if err != nil {
			return nil, fmt.Errorf("height %d init epoch %d: %w", nextHeight, epoch+1, err)
		}
		if c.daStore != nil {
			if err := nextEp.EnableDAS(c.daStore, c.daSamples); err != nil {
				return nil, fmt.Errorf("height %d enable DAS epoch %d: %w", nextHeight, epoch+1, err)
			}
		}
		c.activeEpoch = nextEp
	}

	if err := c.ledger.CheckConservation(); err != nil {
		return nil, err
	}
	curValHash := validatorSetHash(c.validators)
	if err := c.advanceValidatorsForNextHeight(nextHeight); err != nil {
		return nil, fmt.Errorf("height %d: %w", nextHeight, err)
	}
	nextValHash := validatorSetHash(c.validators)

	header := BlockHeader{
		Height:             nextHeight,
		PrevHash:           c.Tip().Hash(),
		Epoch:              epoch,
		TimestampUnix:      timestampUnix,
		TxRoot:             ComputeTxRoot(included),
		TxCount:            uint32(len(included)),
		EvidenceHash:       ComputeEvidenceRoot(includedEvidence),
		StateRoot:          c.ComputeStateRoot(),
		ValidatorsHash:     curValHash,
		NextValidatorsHash: nextValHash,
		BaselineArchHash:   c.activeEpoch.Baseline().ArchHash(),
		BaselineWeightRoot: c.activeEpoch.Baseline().WeightRoot(),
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
		Evidence:       includedEvidence,
		ExamPayload:    examPayload,
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}

	c.blocks.Append(blk)
	c.recordTouchedForHeight(nextHeight)

	return blk, nil
}

// EnableBFT activates multi-validator rotating-proposer & 2/3+ ML-DSA-65 BFT finality.
// Permitted strictly at genesis height 0 (refused once Height() > 0 to preserve
// Consensus Invariant #5 and prevent mid-chain committee substitution).
func (c *Chain) EnableBFT(vs *ValidatorSet) error {
	if c.Height() > 0 {
		return fmt.Errorf("%w: EnableBFT is only permitted at height 0 (current height=%d)", ErrInvalidBlock, c.Height())
	}
	if vs == nil || len(vs.Validators) == 0 {
		return ErrEmptyValidatorSet
	}
	c.bootstrapValidators = vs.Clone()
	c.validators = vs.Clone()
	if c.autoSyncValidators {
		if eff, err := c.effectiveValidators(); err == nil && eff != nil {
			c.validators = eff.WithPrioritiesFrom(c.validators)
		}
	}
	if c.validators != nil {
		c.nextValidators = c.validators.CopyIncrementProposerPriority(1)
	} else {
		c.nextValidators = nil
	}
	return nil
}

// EnableDynamicStakedBFT enables permissionless on-chain TxValidatorStake/Unstake
// committee activation under CometBFT's H+2 validator-set pipeline delay.
// Per Round-7 P1 #5, BFT mode MUST start at height 0 with a non-empty genesis
// committee (configured via NewChainWithCommittee or EnableBFT); calling
// EnableDynamicStakedBFT without an active genesis committee returns ErrEmptyValidatorSet.
func (c *Chain) EnableDynamicStakedBFT() error {
	if c.Height() > 0 {
		return fmt.Errorf("%w: EnableDynamicStakedBFT is only permitted at height 0 (current height=%d)", ErrInvalidBlock, c.Height())
	}
	if c.validators == nil || len(c.validators.Validators) == 0 {
		return ErrEmptyValidatorSet
	}
	if c.bootstrapValidators == nil || len(c.bootstrapValidators.Validators) == 0 {
		c.bootstrapValidators = c.validators.Clone()
	}
	c.autoSyncValidators = true
	eff, err := c.effectiveValidators()
	if err != nil {
		c.autoSyncValidators = false
		return err
	}
	if eff == nil || len(eff.Validators) == 0 {
		c.autoSyncValidators = false
		return ErrEmptyValidatorSet
	}
	c.validators = eff.WithPrioritiesFrom(c.validators)
	c.nextValidators = c.validators.CopyIncrementProposerPriority(1)
	return nil
}

// EnableDAS attaches a persistent content-addressed store to the chain for
// cross-generation dedup, Merkle DAS anti-withholding audits, and epoch-end GC.
func (c *Chain) EnableDAS(store *storage.CASStore, samples int) error {
	c.daStore = store
	c.daSamples = samples
	return c.activeEpoch.EnableDAS(store, samples)
}

// ProduceBFTBlock seals a block by the scheduled rotating proposer and collects
// ML-DSA-65 BFT finality votes from signers to form a verified 2/3+ QuorumCertificate.
func (c *Chain) ProduceBFTBlock(proposer *ncrypto.KeyPair, signers []*ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	return c.ProduceBFTBlockWithExam(proposer, signers, timestampUnix, nil)
}

func (c *Chain) ProduceBFTBlockWithExam(proposer *ncrypto.KeyPair, signers []*ncrypto.KeyPair, timestampUnix int64, examPayload *BlockExamPayload) (*Block, error) {
	blk, dry, err := c.PrepareBFTBlockWithExam(proposer, signers, timestampUnix, examPayload)
	if err != nil {
		return nil, err
	}
	c.commitFromClone(dry)
	return blk, nil
}

// PrepareBFTBlockWithExam builds and QC-seals Height+1 on an isolated dry-run
// clone WITHOUT advancing c's in-memory tip so callers can persist to disk
// before calling CommitPreparedBlock(dry) under the same lock.
func (c *Chain) PrepareBFTBlockWithExam(proposer *ncrypto.KeyPair, signers []*ncrypto.KeyPair, timestampUnix int64, examPayload *BlockExamPayload) (*Block, *Chain, error) {
	if c.validators == nil {
		return nil, nil, ErrEmptyValidatorSet
	}
	blockVS := c.validators // Committee governing this block height (before any in-block stake changes take effect at H+1)
	nextHeight := c.Height() + 1
	expected, err := blockVS.ProposerForHeight(nextHeight, c.Tip().Hash())
	if err != nil {
		return nil, nil, err
	}
	if proposer.Address != expected.Address {
		return nil, nil, fmt.Errorf("%w: got %s, scheduled %s", ErrUnexpectedProposer, proposer.Address.Short(), expected.Address.Short())
	}

	// Verify quorum BEFORE mutating chain state by pre-checking signer power
	var potentialPower uint64
	seen := make(map[ncrypto.Address]bool, len(signers))
	for _, s := range signers {
		if seen[s.Address] {
			return nil, nil, ErrDuplicateVote
		}
		if v, ok := blockVS.byAddr[s.Address]; ok {
			seen[s.Address] = true
			potentialPower += v.VotingPower
		}
	}
	if potentialPower < blockVS.QuorumPower() {
		return nil, nil, fmt.Errorf("%w: signers have %d < quorum %d", ErrInsufficientQuorum, potentialPower, blockVS.QuorumPower())
	}

	dry := c.CloneForProposal()
	blk, err := dry.produceBlockForRoundInPlace(proposer, 0, timestampUnix, examPayload)
	if err != nil {
		return nil, nil, err
	}

	genesisHash := c.GenesisHash()
	votes := make([]CommitVote, 0, len(signers))
	for _, s := range signers {
		vote, err := SignCommitVote(s, genesisHash, blk.Header)
		if err != nil {
			return nil, nil, err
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
		return nil, nil, err
	}
	blk.QC = qc
	return blk.Clone(), dry, nil
}

// commitFromClone atomically swaps verified state produced on a dry-run clone
// onto c, flushing any overlay CASStore writes and running deferred epoch-end
// CASStore GC only after the block is valid.
func (c *Chain) commitFromClone(dry *Chain) {
	if c.daStore != nil && dry.daStore != nil && dry.daStore != c.daStore {
		dry.daStore.FlushIntoParent()
	}
	if dry.activeEpoch != nil {
		dry.activeEpoch.FinalizeDryRunStore(c.daStore)
	}
	if c.daStore != nil && len(dry.epochHistory) > len(c.epochHistory) {
		summary := dry.epochHistory[len(dry.epochHistory)-1]
		if summary != nil && dry.activeEpoch != nil && dry.activeEpoch.BaselineManifest() != nil {
			reclaimedChunks, reclaimedBytes := c.daStore.GarbageCollect([]*storage.BrainManifest{dry.activeEpoch.BaselineManifest()})
			summary.GCReclaimedChunks = reclaimedChunks
			summary.GCReclaimedBytes = reclaimedBytes
		}
	}
	c.validators = dry.validators
	c.nextValidators = dry.nextValidators
	c.bootstrapValidators = dry.bootstrapValidators
	c.stakedValidators = dry.stakedValidators
	c.autoSyncValidators = dry.autoSyncValidators
	c.validatorStakes = dry.validatorStakes
	c.validatorPubKeys = dry.validatorPubKeys
	c.validatorSetAtHeight = dry.validatorSetAtHeight
	c.unbondingQueue = dry.unbondingQueue
	c.slashedEquivocations = dry.slashedEquivocations
	c.freeSlotBanUntilEpoch = dry.freeSlotBanUntilEpoch
	c.totalProposerFees = dry.totalProposerFees
	oldBlockCount := c.blocks.Len()
	c.ledger = dry.ledger
	c.nonces = dry.nonces
	c.stateRootBuckets.CopyFrom(&dry.stateRootBuckets)
	c.stateRootDirty = dry.stateRootDirty
	c.stateRootCacheReady = dry.stateRootCacheReady
	if !c.blocks.CommitFromOverlay(dry.blocks) {
		c.blocks = dry.blocks
	}
	if c.txIndex == nil {
		c.txIndex = counted.NewTxIndexHashMap[TxLocation](0)
	}
	c.forEachBlock(oldBlockCount, func(_ int, blk *Block) bool {
		c.indexBlockTxs(blk)
		h := blk.Header.Height
		if addrs, ok := dry.touchedByHeight[h]; ok {
			c.storeTouchedHeight(h, addrs)
		}
		return true
	})
	if c.mp != nil && c.mp.trackEvents && len(c.mp.events) > 0 && dry.mp != nil {
		dry.mp.events = append(c.mp.events, dry.mp.events...)
	}
	c.mp = dry.mp
	c.evPool = dry.evPool
	c.LastDroppedTxs = dry.LastDroppedTxs
	c.activeEpoch = dry.activeEpoch
	c.epochHistory = dry.epochHistory
}

// CloneForProposal creates an isolated in-memory dry-run copy of the chain so
// cross-process BFT proposers and voters can build and verify candidate blocks
// without mutating live chain state prior to reaching 2/3+ quorum finality.
func (c *Chain) CloneForProposal() *Chain {
	clonedLed := c.ledger.Clone()
	clonedStakes := make(map[ncrypto.Address]uint64, len(c.validatorStakes))
	for _, k := range ncrypto.SortedAddressKeys(c.validatorStakes) {
		clonedStakes[k] = c.validatorStakes[k]
	}
	clonedPubs := make(map[ncrypto.Address][]byte, len(c.validatorPubKeys))
	for _, k := range ncrypto.SortedAddressKeys(c.validatorPubKeys) {
		clonedPubs[k] = append([]byte(nil), c.validatorPubKeys[k]...)
	}
	clonedHistVS := make(map[uint64]*ValidatorSet, len(c.validatorSetAtHeight))
	for _, k := range ncrypto.SortedKeys(c.validatorSetAtHeight) {
		clonedHistVS[k] = c.validatorSetAtHeight[k]
	}
	clonedSlashed := make(map[string]bool, len(c.slashedEquivocations))
	for _, k := range ncrypto.SortedKeys(c.slashedEquivocations) {
		clonedSlashed[k] = c.slashedEquivocations[k]
	}
	clonedFreeSlotBans := make(map[ncrypto.Address]uint64, len(c.freeSlotBanUntilEpoch))
	for _, k := range ncrypto.SortedAddressKeys(c.freeSlotBanUntilEpoch) {
		clonedFreeSlotBans[k] = c.freeSlotBanUntilEpoch[k]
	}
	clonedUnbonding := append([]UnbondingEntry(nil), c.unbondingQueue...)
	var dryStore *storage.CASStore
	if c.daStore != nil {
		dryStore = c.daStore.NewOverlay()
	}
	clonedEpoch := c.activeEpoch.CloneForDryRun(clonedLed)
	if clonedEpoch != nil && dryStore != nil {
		clonedEpoch.AttachOverlayStore(dryStore)
	}
	var clonedBuckets counted.StateRootBuckets
	clonedBuckets.CopyFrom(&c.stateRootBuckets)
	return &Chain{
		packing:                c.packing,
		schedule:               c.schedule,
		policy:                 c.policy,
		validators:             c.validators.Clone(),
		nextValidators:         c.nextValidators.Clone(),
		bootstrapValidators:    c.bootstrapValidators.Clone(),
		stakedValidators:       c.stakedValidators.Clone(),
		autoSyncValidators:     c.autoSyncValidators,
		validatorStakes:        clonedStakes,
		validatorPubKeys:       clonedPubs,
		validatorSetAtHeight:   clonedHistVS,
		unbondingQueue:         clonedUnbonding,
		slashedEquivocations:   clonedSlashed,
		freeSlotBanUntilEpoch:  clonedFreeSlotBans,
		totalProposerFees:      c.totalProposerFees,
		ledger:                 clonedLed,
		nonces:                 c.nonces,
		stateRootBuckets:       clonedBuckets,
		stateRootDirty:         c.stateRootDirty,
		stateRootCacheReady:    c.stateRootCacheReady,
		blocks:                 c.blocks.Clone(),
		touchedByHeight:        make(map[uint64][]ncrypto.Address),
		mp:                     c.mp.clone(),
		evPool:                 c.evPool.clone(),
		MaxMempoolSize:         c.MaxMempoolSize,
		MaxQueuedMempoolSize:   c.MaxQueuedMempoolSize,
		MaxMempoolPerSender:    c.MaxMempoolPerSender,
		MaxQueuedPerSender:     c.MaxQueuedPerSender,
		MinMempoolFeeNoets:     c.MinMempoolFeeNoets,
		QueuedTxLifetimeBlocks: c.QueuedTxLifetimeBlocks,
		activeEpoch:            clonedEpoch,
		epochHistory:           append([]*protocol.EpochSummary(nil), c.epochHistory...),
		daStore:                dryStore,
		daSamples:              c.daSamples,
		genesisBalances:        c.genesisBalances,
		genesisBaseline:        c.genesisBaseline,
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
	if c.validators != nil {
		nextHeight := c.Height() + 1
		expected, err := c.validators.ProposerForRound(nextHeight, round, c.Tip().Hash())
		if err != nil {
			return nil, nil, err
		}
		if proposer.Address != expected.Address {
			return nil, nil, fmt.Errorf("%w: round %d got %s, scheduled %s", ErrUnexpectedProposer, round, proposer.Address.Short(), expected.Address.Short())
		}
	}
	dry := c.CloneForProposal()
	blk, err := dry.produceBlockForRoundInPlace(proposer, round, timestampUnix, examPayload)
	return blk, dry.LastDroppedTxs, err
}

// VerifyCandidateBlock independently validates a proposed BFT block (prior to QC
// attachment) on an isolated dry-run clone without mutating live chain state.
// Pre-finality proposals MUST NOT carry a non-nil QuorumCertificate (Round-10 P0 #3).
func (c *Chain) VerifyCandidateBlock(blk *Block) error {
	if blk == nil || blk.QC != nil {
		return ErrInvalidBlock
	}
	dry := c.CloneForProposal()
	return dry.applyBlock(blk, false)
}

// PrepareBlock validates and replays blk on an isolated dry-run clone without
// advancing c's in-memory tip. Callers holding the chain write lock may persist
// blk to disk before calling CommitPreparedBlock(dry) (CometBFT ordering).
func (c *Chain) PrepareBlock(blk *Block) (*Chain, error) {
	if blk == nil {
		return nil, ErrInvalidBlock
	}
	blkCopy := blk.Clone()
	dry := c.CloneForProposal()
	if err := dry.applyBlock(blkCopy, true); err != nil {
		return nil, err
	}
	return dry, nil
}

// CommitPreparedBlock atomically commits a dry-run clone produced by
// PrepareBlock, PrepareProducedBlockWithExam, or PrepareBFTBlockWithExam.
func (c *Chain) CommitPreparedBlock(dry *Chain) {
	if dry == nil {
		return
	}
	c.commitFromClone(dry)
}

// ApplyBlock atomically verifies and replays a block received from a remote peer
// on an isolated dry-run clone, committing state back to c ONLY if every header,
// signature, proposer/QC, ExamPayload/ExamRoot, transaction, conservation, and
// StateRoot check passes. Any rejected block leaves c completely unchanged.
func (c *Chain) ApplyBlock(blk *Block) error {
	dry, err := c.PrepareBlock(blk)
	if err != nil {
		return err
	}
	c.CommitPreparedBlock(dry)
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
	if err := c.validatePhaseDuration(expectedHeight, blk.Header.TimestampUnix, c.activeEpoch.Epoch()); err != nil {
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
	if blk.Header.TxCount != uint32(len(blk.Txs)) {
		return fmt.Errorf("%w: header TxCount %d != len(Txs) %d", ErrInvalidBlock, blk.Header.TxCount, len(blk.Txs))
	}
	if ComputeEvidenceRoot(blk.Evidence) != blk.Header.EvidenceHash {
		return fmt.Errorf("%w: evidence hash mismatch", ErrInvalidBlock)
	}
	if len(blk.Txs) > MaxBlockTxs {
		return fmt.Errorf("%w: %d txs > MaxBlockTxs %d", ErrBlockTooLarge, len(blk.Txs), MaxBlockTxs)
	}
	var blockTxBytes uint64
	for _, tx := range blk.Txs {
		txBytes := EstimateTxBytesV10(tx)
		blockTxBytes += txBytes
		if blockTxBytes > MaxBlockTxBytes {
			return fmt.Errorf("%w: tx bytes %d > MaxBlockTxBytes %d", ErrBlockTooLarge, blockTxBytes, MaxBlockTxBytes)
		}
	}
	if len(blk.Evidence) > MaxBlockEvidenceCount {
		return fmt.Errorf("%w: evidence count %d > MaxBlockEvidenceCount %d", ErrBlockTooLarge, len(blk.Evidence), MaxBlockEvidenceCount)
	}
	var blockEvBytes uint64
	for _, ev := range blk.Evidence {
		blockEvBytes += EstimateEvidenceBytes(ev)
		if blockEvBytes > MaxBlockEvidenceBytes {
			return fmt.Errorf("%w: evidence bytes %d > MaxBlockEvidenceBytes %d", ErrBlockTooLarge, blockEvBytes, MaxBlockEvidenceBytes)
		}
	}
	if c.validators != nil {
		if blk.Header.Round > MaxBFTRound {
			return fmt.Errorf("%w: header round %d exceeds MaxBFTRound %d", ErrInvalidBlock, blk.Header.Round, MaxBFTRound)
		}
		expectedProp, err := c.validators.ProposerForRound(expectedHeight, blk.Header.Round, c.Tip().Hash())
		if err != nil {
			return err
		}
		if blk.Header.Proposer != expectedProp.Address {
			return fmt.Errorf("%w: height %d round %d got %s, scheduled %s", ErrUnexpectedProposer, expectedHeight, blk.Header.Round, blk.Header.Proposer.Short(), expectedProp.Address.Short())
		}
		if requireQC {
			if err := VerifyQuorumCertificate(c.validators, c.GenesisHash(), blk.Header, blk.QC); err != nil {
				return err
			}
		}
	} else {
		// Non-BFT single-proposer mode (devnet / pre-stake bootstrap): ONLY the
		// authorized genesis proposer may sign blocks. Reject arbitrary keys.
		gen, ok := c.blocks.Genesis()
		if !ok || blk.Header.Proposer != gen.Header.Proposer {
			return fmt.Errorf("%w: height %d non-BFT proposer %s != authorized genesis proposer %s",
				ErrUnexpectedProposer, expectedHeight, blk.Header.Proposer.Short(), gen.Header.Proposer.Short())
		}
	}

	epoch := c.activeEpoch.Epoch()
	if blk.Header.Epoch != epoch {
		return fmt.Errorf("%w: header epoch %d != active epoch %d", ErrInvalidBlock, blk.Header.Epoch, epoch)
	}
	c.ledger.ResetTouched()
	c.blockTouchedExtra = c.blockTouchedExtra[:0]
	_, hCommit, hExam, hReveal, hFinal := c.schedule.Bounds(epoch)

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
			if err := c.activeEpoch.MarkStagnantNoExam(c.Tip().Hash()); err != nil {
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
			if err := c.activeEpoch.FinalizeFutureReality(c.Tip().Hash(), blk.ExamPayload.CanaryExam(), blk.ExamPayload.FullExam()); err != nil {
				return fmt.Errorf("apply height %d finalize future reality: %w", expectedHeight, err)
			}
		}
	} else if expectedHeight <= hFinal {
		if blk.ExamPayload != nil {
			return fmt.Errorf("%w: unexpected exam payload at height %d (only allowed at H_exam+1=%d)", ErrExamPayloadInvalid, expectedHeight, hExam+1)
		}
		if c.activeEpoch.NoExamStagnant() {
			if !blk.Header.ExamRoot.IsZero() {
				return fmt.Errorf("%w: height %d stagnant no-exam epoch requires zero ExamRoot, got %s",
					ErrExamRootMismatch, expectedHeight, blk.Header.ExamRoot.Short())
			}
		} else if c.activeEpoch.ExamRoot().IsZero() || blk.Header.ExamRoot != c.activeEpoch.ExamRoot() {
			return fmt.Errorf("%w: height %d local ExamRoot %s != header %s",
				ErrExamRootMismatch, expectedHeight, c.activeEpoch.ExamRoot().Short(), blk.Header.ExamRoot.Short())
		}
	}

	for i, tx := range blk.Txs {
		if err := c.applyTx(tx, blk.Header.Proposer, expectedHeight, hCommit, hExam, hReveal, hFinal); err != nil {
			return fmt.Errorf("apply block %d tx %d: %w", expectedHeight, i, err)
		}
	}
	for i, ev := range blk.Evidence {
		if err := c.applyEvidence(ev, blk.Header.Proposer, expectedHeight); err != nil {
			return fmt.Errorf("apply block %d evidence %d: %w", expectedHeight, i, err)
		}
	}
	if err := c.releaseMaturedUnbondings(expectedHeight); err != nil {
		return fmt.Errorf("apply height %d release unbondings: %w", expectedHeight, err)
	}

	if expectedHeight == hReveal {
		if err := c.activeEpoch.RunCanaryScreening(); err != nil {
			return fmt.Errorf("apply height %d canary screening: %w", expectedHeight, err)
		}
		if err := c.activeEpoch.RunDeterministicRanking(); err != nil {
			return fmt.Errorf("apply height %d deterministic ranking: %w", expectedHeight, err)
		}
	}

	if expectedHeight == hFinal {
		summary, err := c.activeEpoch.FinalizeRatchetAndMint()
		if err != nil {
			return fmt.Errorf("apply height %d finalize ratchet: %w", expectedHeight, err)
		}
		for _, bannedAddr := range summary.SlashedFreeSlotMiners {
			until := epoch + c.policy.FreeSlotFraudCooldownEpochs
			if until > c.freeSlotBanUntilEpoch[bannedAddr] {
				c.freeSlotBanUntilEpoch[bannedAddr] = until
			}
		}
		c.epochHistory = append(c.epochHistory, summary)

		nextEp, err := protocol.NewEpochEngine(epoch+1, c.policy, c.ledger, c.activeEpoch.Baseline())
		if err != nil {
			return fmt.Errorf("apply height %d init epoch %d: %w", expectedHeight, epoch+1, err)
		}
		if c.daStore != nil {
			if err := nextEp.EnableDAS(c.daStore, c.daSamples); err != nil {
				return fmt.Errorf("apply height %d enable DAS epoch %d: %w", expectedHeight, epoch+1, err)
			}
		}
		c.activeEpoch = nextEp
	}

	if err := c.ledger.CheckConservation(); err != nil {
		return err
	}
	expectedCurValHash := validatorSetHash(c.validators)
	if err := c.advanceValidatorsForNextHeight(expectedHeight); err != nil {
		return fmt.Errorf("apply height %d: %w", expectedHeight, err)
	}
	expectedNextValHash := validatorSetHash(c.validators)

	localStateRoot := c.ComputeStateRoot()
	if localStateRoot != blk.Header.StateRoot {
		return fmt.Errorf("%w: local state root %s != header %s", ErrStateRootMismatch, localStateRoot.Short(), blk.Header.StateRoot.Short())
	}
	if blk.Header.ValidatorsHash != expectedCurValHash {
		return fmt.Errorf("%w: local ValidatorsHash %s != header %s", ErrStateRootMismatch, expectedCurValHash.Short(), blk.Header.ValidatorsHash.Short())
	}
	if blk.Header.NextValidatorsHash != expectedNextValHash {
		return fmt.Errorf("%w: local NextValidatorsHash %s != header %s", ErrStateRootMismatch, expectedNextValHash.Short(), blk.Header.NextValidatorsHash.Short())
	}
	if c.activeEpoch.Baseline().ArchHash() != blk.Header.BaselineArchHash {
		return fmt.Errorf("%w: local baseline arch %s != header %s", ErrStateRootMismatch, c.activeEpoch.Baseline().ArchHash().Short(), blk.Header.BaselineArchHash.Short())
	}
	if c.activeEpoch.Baseline().WeightRoot() != blk.Header.BaselineWeightRoot {
		return fmt.Errorf("%w: local baseline weight root %s != header %s", ErrStateRootMismatch, c.activeEpoch.Baseline().WeightRoot().Short(), blk.Header.BaselineWeightRoot.Short())
	}

	c.blocks.Append(blk)
	c.recordTouchedForHeight(expectedHeight)
	if c.txIndex != nil {
		c.indexBlockTxs(blk)
	}
	c.LastDroppedTxs = nil
	if c.MempoolCount() > 0 {
		includedIDs := make(map[ncrypto.Hash]struct{}, len(blk.Txs))
		for _, tx := range blk.Txs {
			includedIDs[tx.ID()] = struct{}{}
		}
		c.pruneMempoolAfterBlock(includedIDs, expectedHeight)
	}
	c.pruneEvidencePool(expectedHeight)

	return nil
}

func (c *Chain) mempoolEvictionReason(tx *Tx, nextHeight, activeEpoch, hCommit, hReveal, hFinal uint64) string {
	// A reveal can enter at H_exam before the decision is known. Evict it
	// from either queue once a certificate closes this epoch's exam window.
	if (tx.Type == TxReveal || tx.Type == TxChallenge) && c.activeEpoch != nil && c.activeEpoch.NoExamV11() {
		return ErrInvalidTxPayload.Error()
	}
	if nextN := c.NextNonce(tx.Sender); tx.Nonce < nextN {
		return fmt.Sprintf("%s: tx nonce %d < account next nonce %d", ErrInvalidNonce.Error(), tx.Nonce, nextN)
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
			if c.activeEpoch.HasCandidate(tx.Sender) {
				return protocol.ErrDuplicateCommitment.Error()
			}
			if tx.Type == TxBootstrapCommit && c.activeEpoch.FreeSlotsUsed() >= c.policy.MaxFreeEntrySlots {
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
	}
	return ""
}

func (c *Chain) applyTx(tx *Tx, proposerAddr ncrypto.Address, height, hCommit, hExam, hReveal, hFinal uint64) error {
	if err := verifyTx(tx, protocol.VerifyRevealSignature); err != nil {
		return err
	}
	return c.applyTxValidated(tx, proposerAddr, height, hCommit, hExam, hReveal, hFinal)
}

func (c *Chain) applyTxValidated(tx *Tx, proposerAddr ncrypto.Address, height, hCommit, hExam, hReveal, hFinal uint64) error {
	if tx.Nonce != c.NextNonce(tx.Sender) {
		return ErrInvalidNonce
	}
	if c.ledger.BalanceOf(tx.Sender) < tx.Fee {
		return ErrInsufficientFunds
	}

	switch tx.Type {
	case TxTransfer:
		totalCost := tx.Amount + tx.Fee
		if totalCost < tx.Amount || c.ledger.BalanceOf(tx.Sender) < totalCost {
			return ErrInsufficientFunds
		}
		if err := c.ledger.Transfer(tx.Sender, tx.To, tx.Amount); err != nil {
			return ErrInsufficientFunds
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxCommit:
		if height > hCommit {
			return fmt.Errorf("%w: commit at height %d > H_commit %d", ErrTxWindowClosed, height, hCommit)
		}
		if c.ledger.BalanceOf(tx.Sender) < tx.Fee+tx.Commitment.Bond {
			return ErrInsufficientFunds
		}
		if err := c.activeEpoch.SubmitCommitment(tx.Commitment); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxBootstrapCommit:
		if height > hCommit {
			return fmt.Errorf("%w: bootstrap commit at height %d > H_commit %d", ErrTxWindowClosed, height, hCommit)
		}
		if until, banned := c.freeSlotBanUntilEpoch[tx.Sender]; banned && c.activeEpoch.Epoch() <= until {
			return fmt.Errorf("%w: %s banned through epoch %d (current %d)", ErrFreeSlotBanned, tx.Sender.Short(), until, c.activeEpoch.Epoch())
		}
		if tx.Fee > 0 || tx.Commitment.Bond > 0 {
			if c.ledger.BalanceOf(tx.Sender) < tx.Fee+tx.Commitment.Bond {
				return ErrInsufficientFunds
			}
		}
		if err := c.activeEpoch.SubmitBootstrapCommitment(tx.Commitment, *tx.GenesisTicket); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxReveal:
		if height <= hExam || height > hReveal {
			return fmt.Errorf("%w: reveal at height %d outside (%d, %d]", ErrTxWindowClosed, height, hExam, hReveal)
		}
		if err := c.activeEpoch.SubmitReveal(tx.Reveal); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxChallenge:
		if height <= hReveal || height > hFinal {
			return fmt.Errorf("%w: challenge at height %d outside (%d, %d]", ErrTxWindowClosed, height, hReveal, hFinal)
		}
		if tx.ChallengeEpoch != c.activeEpoch.Epoch() || tx.ChallengeTier != c.policy.Tier.TierID {
			return protocol.ErrEpochMismatch
		}
		if c.ledger.BalanceOf(tx.Sender) < tx.Fee+c.policy.ChallengeBondNoets {
			return ErrInsufficientFunds
		}
		// Build a key-handle carrying challenger's verified address for bisection accounting
		challengerHandle := &ncrypto.KeyPair{Address: tx.Sender}
		if _, err := c.activeEpoch.ChallengeProvisionalWinner(challengerHandle); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxValidatorStake:
		totalCost := tx.Amount + tx.Fee
		if totalCost < tx.Amount || c.ledger.BalanceOf(tx.Sender) < totalCost {
			return ErrInsufficientFunds
		}
		newStake := c.validatorStakes[tx.Sender] + tx.Amount
		if newStake < tx.Amount || newStake < MinValidatorStakeNoets {
			return fmt.Errorf("%w: total stake %d < min %d", ErrInsufficientStake, newStake, MinValidatorStakeNoets)
		}
		if err := c.ledger.LockBond(tx.Sender, tx.Amount); err != nil {
			return err
		}
		c.validatorStakes[tx.Sender] = newStake
		c.validatorPubKeys[tx.Sender] = append([]byte(nil), tx.SenderPubKey...)
		c.blockTouchedExtra = append(c.blockTouchedExtra, tx.Sender)
		if err := c.rebuildStakedValidators(); err != nil {
			return err
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)

	case TxValidatorUnstake:
		curStake := c.validatorStakes[tx.Sender]
		if curStake < tx.Amount {
			return fmt.Errorf("%w: have %d, want %d", ErrInsufficientStakedAmount, curStake, tx.Amount)
		}
		rem := curStake - tx.Amount
		if rem > 0 && rem < MinValidatorStakeNoets {
			return fmt.Errorf("%w: remaining stake %d < min %d (unstake full amount to exit)", ErrInsufficientStake, rem, MinValidatorStakeNoets)
		}
		if rem == 0 && c.wouldEmptyValidatorsOnRemoval(tx.Sender) {
			return ErrLastValidatorCannotLeave
		}
		c.collectFee(tx.Sender, proposerAddr, tx.Fee)
		// Phase A8 (E2): Do NOT unlock immediately. Voting power drops right away,
		// while the unstaked bond enters the unbonding queue for 1 full epoch so
		// equivocation evidence remains 100% slashable across the entire window.
		c.unbondingQueue = append(c.unbondingQueue, UnbondingEntry{
			Validator:    tx.Sender,
			Amount:       tx.Amount,
			UnlockHeight: height + c.schedule.EpochDuration(),
		})
		if rem == 0 {
			delete(c.validatorStakes, tx.Sender)
			delete(c.validatorPubKeys, tx.Sender)
		} else {
			c.validatorStakes[tx.Sender] = rem
		}
		c.blockTouchedExtra = append(c.blockTouchedExtra, tx.Sender)
		if err := c.rebuildStakedValidators(); err != nil {
			return err
		}

	default:
		return ErrInvalidTxPayload
	}

	c.nonces = c.nonces.Set(tx.Sender, c.NextNonce(tx.Sender)+1)
	c.stateRootDirty[tx.Sender[0]>>6] |= 1 << (tx.Sender[0] & 63)
	c.blockTouchedExtra = append(c.blockTouchedExtra, tx.Sender)
	return nil
}

// VerifyHeaders validates block headers, linkage, timestamps, proposer/QC
// authorization, ML-DSA-65 block & transaction signatures, TxRoot, and ledger
// conservation without re-executing VM state transitions. Suitable for fast
// status polling; use VerifyChain for full Genesis-to-Tip state replay.
func (c *Chain) VerifyHeaders() error {
	gen, ok := c.blocks.Genesis()
	if !ok || gen == nil {
		return ErrChainLinkBroken
	}
	genesisHash := gen.Hash()
	genesisProposer := gen.Header.Proposer
	var verifyErr error
	var prevBlk *Block
	c.forEachBlock(0, func(i int, blk *Block) bool {
		if blk.Header.Height != uint64(i) {
			verifyErr = fmt.Errorf("%w: index %d has height %d", ErrChainLinkBroken, i, blk.Header.Height)
			return false
		}
		if i > 0 {
			if blk.Header.PrevHash != prevBlk.Hash() {
				verifyErr = fmt.Errorf("%w: height %d prev hash mismatch", ErrChainLinkBroken, i)
				return false
			}
			if err := ValidateBlockTimestamp(prevBlk.Header.TimestampUnix, blk.Header.TimestampUnix); err != nil {
				verifyErr = fmt.Errorf("%w: height %d parent=%d got=%d", err, i, prevBlk.Header.TimestampUnix, blk.Header.TimestampUnix)
				return false
			}
		}
		if ncrypto.AddressFromPublicKey(blk.ProposerPubKey) != blk.Header.Proposer {
			verifyErr = fmt.Errorf("%w: height %d proposer address mismatch", ErrInvalidBlock, i)
			return false
		}
		if err := ncrypto.Verify(blk.ProposerPubKey, ContextBlock, blk.Header.Encode(), blk.ProposerSig); err != nil {
			verifyErr = fmt.Errorf("%w: height %d signature: %v", ErrInvalidBlock, i, err)
			return false
		}
		if ComputeTxRoot(blk.Txs) != blk.Header.TxRoot {
			verifyErr = fmt.Errorf("%w: height %d tx root mismatch", ErrInvalidBlock, i)
			return false
		}
		if i > 0 {
			vs, hasSnap := c.validatorSetAtHeight[blk.Header.Height]
			if hasSnap && vs != nil {
				expectedProp, err := vs.ProposerForRound(blk.Header.Height, blk.Header.Round, prevBlk.Hash())
				if err != nil {
					verifyErr = fmt.Errorf("height %d: %w", i, err)
					return false
				}
				if blk.Header.Proposer != expectedProp.Address {
					verifyErr = fmt.Errorf("%w: height %d round %d got %s, scheduled %s", ErrUnexpectedProposer, i, blk.Header.Round, blk.Header.Proposer.Short(), expectedProp.Address.Short())
					return false
				}
				if err := VerifyQuorumCertificate(vs, genesisHash, blk.Header, blk.QC); err != nil {
					verifyErr = fmt.Errorf("height %d QC: %w", i, err)
					return false
				}
			} else if c.validators != nil {
				// Height older than the evidence slashing window has been pruned from
				// c.validatorSetAtHeight (Round-7 P2 #15). Verify committed validator-set
				// hash linkage and QC header binding; full Genesis-to-Tip proposer/QC
				// verification is performed by ApplyBlock / VerifyChain replay.
				tipH := c.Height()
				epDur := c.schedule.EpochDuration()
				if epDur == 0 || blk.Header.Height+epDur > tipH {
					verifyErr = fmt.Errorf("%w: height %d missing validator-set snapshot inside slashing window (tip=%d)", ErrInvalidBlock, i, tipH)
					return false
				}
				if blk.Header.ValidatorsHash.IsZero() {
					verifyErr = fmt.Errorf("%w: height %d zero ValidatorsHash in BFT mode", ErrInvalidBlock, i)
					return false
				}
				if i == 1 {
					if c.bootstrapValidators != nil && blk.Header.ValidatorsHash != c.bootstrapValidators.Hash() {
						verifyErr = fmt.Errorf("%w: height 1 ValidatorsHash mismatch against genesis committee", ErrInvalidBlock)
						return false
					}
				} else if blk.Header.ValidatorsHash != prevBlk.Header.NextValidatorsHash {
					verifyErr = fmt.Errorf("%w: height %d ValidatorsHash mismatch against parent NextValidatorsHash", ErrInvalidBlock, i)
					return false
				}
				if blk.QC == nil || blk.QC.Height != blk.Header.Height || blk.QC.BlockHash != blk.Hash() {
					verifyErr = fmt.Errorf("%w: height %d missing or mismatched QC", ErrInvalidBlock, i)
					return false
				}
			} else if blk.Header.Proposer != genesisProposer {
				verifyErr = fmt.Errorf("%w: height %d non-BFT proposer %s != authorized genesis proposer %s",
					ErrUnexpectedProposer, i, blk.Header.Proposer.Short(), genesisProposer.Short())
				return false
			}
		}
		for _, tx := range blk.Txs {
			if err := verifyTx(tx, protocol.VerifyRevealSignature); err != nil {
				verifyErr = fmt.Errorf("%w: height %d tx %s: %v", ErrInvalidBlock, i, tx.ID().Short(), err)
				return false
			}
		}
		prevBlk = blk
		return true
	})
	if verifyErr != nil {
		return verifyErr
	}
	return c.ledger.CheckConservation()
}

// VerifyChain performs full Genesis-to-Tip verification: first runs
// VerifyHeaders, then deterministically replays every block from Genesis #0 to
// Tip on a fresh Chain instance via ApplyBlock, asserting bit-exact agreement
// of every intermediate StateRoot, ExamRoot, baseline hash, and final state.
func (c *Chain) VerifyChain() error {
	if err := c.VerifyHeaders(); err != nil {
		return err
	}
	if c.blocks.Len() <= 1 {
		return nil
	}
	if c.genesisBaseline == nil {
		return fmt.Errorf("%w: missing genesis baseline for full state replay", ErrInvalidBlock)
	}

	led := protocol.NewLedger()
	addrs := ncrypto.SortedAddressKeys(c.genesisBalances)
	for _, a := range addrs {
		led.CreditGenesis(a, c.genesisBalances[a])
	}
	ep1, err := protocol.NewEpochEngine(1, c.policy, led, c.genesisBaseline)
	if err != nil {
		return fmt.Errorf("replay init epoch 1: %w", err)
	}
	var replayNextVS *ValidatorSet
	if c.bootstrapValidators != nil {
		replayNextVS = c.bootstrapValidators.CopyIncrementProposerPriority(1)
	}
	replayBlocks := counted.NewBlockLog[*Block](c.blocks.Len())
	if gen, ok := c.blocks.Genesis(); ok {
		replayBlocks.Append(gen)
	}
	replay := &Chain{
		schedule:              c.schedule,
		policy:                c.policy,
		validators:            c.bootstrapValidators.Clone(),
		nextValidators:        replayNextVS,
		bootstrapValidators:   c.bootstrapValidators.Clone(),
		autoSyncValidators:    c.autoSyncValidators,
		validatorStakes:       make(map[ncrypto.Address]uint64),
		validatorPubKeys:      make(map[ncrypto.Address][]byte),
		validatorSetAtHeight:  make(map[uint64]*ValidatorSet),
		slashedEquivocations:  make(map[string]bool),
		freeSlotBanUntilEpoch: make(map[ncrypto.Address]uint64),
		ledger:                led,
		nonces:                nil,
		blocks:                replayBlocks,
		touchedByHeight:       make(map[uint64][]ncrypto.Address),
		mp:                    newMempoolIndex(),
		activeEpoch:           ep1,
		genesisBalances:       c.genesisBalances,
		genesisBaseline:       c.genesisBaseline,
	}
	var replayErr error
	c.forEachBlock(1, func(i int, blk *Block) bool {
		if err := replay.ApplyBlock(blk); err != nil {
			replayErr = fmt.Errorf("replay height %d: %w", i, err)
			return false
		}
		return true
	})
	if replayErr != nil {
		return replayErr
	}
	if replay.ComputeStateRoot() != c.ComputeStateRoot() {
		return fmt.Errorf("%w: full replay state root %s != live chain %s",
			ErrStateRootMismatch, replay.ComputeStateRoot().Short(), c.ComputeStateRoot().Short())
	}
	// Round-9 P0 #2: Independent full-sum conservation audit across every account
	// in both live and replayed ledgers (cross-checks O(1) incremental counters).
	if err := c.ledger.CheckConservationFull(); err != nil {
		return fmt.Errorf("live chain full conservation check: %w", err)
	}
	if err := replay.ledger.CheckConservationFull(); err != nil {
		return fmt.Errorf("replayed chain full conservation check: %w", err)
	}
	return nil
}
