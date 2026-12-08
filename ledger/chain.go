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

// ExamProvider is invoked strictly when the chain seals height H_exam = H_commit + k,
// receiving the unpredictable real blockhash(H_exam) to assemble the post-cutoff
// Canary and Full exams (Axiom 2: Arrow of Time).
type ExamProvider func(epoch uint64, futureBlockHash ncrypto.Hash) (canary *evalvm.Exam, full *evalvm.Exam, err error)

// Chain couples Noegesis's Fast Layer post-quantum blockchain with the Slow Layer
// seven-stage evolutionary EpochEngine.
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
	TotalProposerFees       uint64                          // Cumulative Fast Layer fees awarded to block proposers (50% share)
	Ledger                  *protocol.Ledger
	Nonces                  map[ncrypto.Address]uint64
	Blocks       []*Block
	Mempool      []*Tx
	ActiveEpoch             *protocol.EpochEngine
	EpochHistory            []*protocol.EpochSummary
	ExamProvider            ExamProvider
	ExamRootLookup          func(epoch uint64) (ncrypto.Hash, bool) // Optional Layer 1 RealityBundle.ExamRoot lookup
	DAStore                 *storage.CASStore
	DASSamples              int
	BootstrapDifficultyBits uint8
	isDryRun                bool // true on isolated CloneForProposal dry-run clones (skips external ExamProvider side effects)
}

// NewChain initializes a Genesis chain at height 0 with the initial open-source
// baseline brain and seeded genesis balances.
func NewChain(
	schedule EpochSchedule,
	policy protocol.NichePolicy,
	genesisProposer *ncrypto.KeyPair,
	genesisBalances map[ncrypto.Address]uint64,
	genesisBaseline *evalvm.Brain,
	examProvider ExamProvider,
) (*Chain, error) {
	if err := schedule.Validate(); err != nil {
		return nil, err
	}
	if examProvider == nil {
		return nil, ErrMissingExamProvider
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

	c := &Chain{
		Schedule:                schedule,
		Policy:                  policy,
		ValidatorStakes:         make(map[ncrypto.Address]uint64),
		ValidatorPubKeys:        make(map[ncrypto.Address][]byte),
		ValidatorSetAtHeight:    make(map[uint64]*ValidatorSet),
		Ledger:                  led,
		Nonces:                  make(map[ncrypto.Address]uint64),
		ActiveEpoch:             ep1,
		ExamProvider:            examProvider,
		BootstrapDifficultyBits: DefaultBootstrapDifficultyBits,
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

	buf := make([]byte, 0, 24+64+len(addrs)*56)
	buf = binary.BigEndian.AppendUint64(buf, c.Ledger.TotalGenesis)
	buf = binary.BigEndian.AppendUint64(buf, c.Ledger.TotalMinted)
	buf = binary.BigEndian.AppendUint64(buf, c.Ledger.TotalBurned)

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
	return ncrypto.DomainHash(DomainStateRoot, buf)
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
func (c *Chain) effectiveValidators() *ValidatorSet {
	if !c.AutoSyncValidators {
		return c.Validators
	}
	if c.BootstrapValidators == nil {
		return c.StakedValidators
	}
	if len(c.ValidatorStakes) == 0 {
		return c.BootstrapValidators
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
		return c.Validators
	}
	return vs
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

// SubmitTx verifies ML-DSA-65 authentication and admits a transaction to the mempool,
// deduplicating identical transaction IDs across multi-peer P2P gossip.
func (c *Chain) SubmitTx(tx *Tx) error {
	if err := VerifyTx(tx); err != nil {
		return err
	}
	id := tx.ID()
	for _, existing := range c.Mempool {
		if existing.ID() == id {
			return nil
		}
	}
	c.Mempool = append(c.Mempool, tx)
	return nil
}

// ProduceBlock mines/seals the next Fast Layer block at Height+1 (Round 0), executes all
// eligible transactions in deterministic order, splits fees 50/50, and advances the
// Slow Layer 7-stage epoch clock when hitting H_exam, H_reveal, or H_final.
func (c *Chain) ProduceBlock(proposer *ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	return c.produceBlockForRound(proposer, 0, timestampUnix)
}

func (c *Chain) produceBlockForRound(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64) (*Block, error) {
	if err := ValidateBlockTimestamp(c.Tip().Header.TimestampUnix, timestampUnix); err != nil {
		return nil, fmt.Errorf("%w: parent=%d proposed=%d", err, c.Tip().Header.TimestampUnix, timestampUnix)
	}
	nextHeight := c.Height() + 1
	epoch := c.ActiveEpoch.Epoch
	_, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)

	pending := c.Mempool
	c.Mempool = nil

	var included []*Tx
	for _, tx := range pending {
		if err := c.applyTx(tx, proposer.Address, nextHeight, hCommit, hExam, hReveal, hFinal); err != nil {
			// Invalid/out-of-window transactions are deterministically dropped without halting the chain
			continue
		}
		included = append(included, tx)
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
		ProposerPubKey: proposer.PublicKeyBytes(),
		ProposerSig:    sig,
	}
	c.Blocks = append(c.Blocks, blk)
	c.ValidatorSetAtHeight[nextHeight] = c.Validators
	if c.AutoSyncValidators {
		if eff := c.effectiveValidators(); eff != nil {
			c.Validators = eff
		}
	}

	// At H_exam = H_commit + k: the newly sealed block's unpredictable hash
	// causally seeds the post-cutoff Future Reality exam (Axiom 2)!
	// Skipped on isolated dry-run proposal clones so candidate construction never
	// triggers side-effecting external HTTP feed pulls before H_exam finalizes.
	if nextHeight == hExam && !c.isDryRun {
		canary, full, err := c.ExamProvider(epoch, blk.Hash())
		if err != nil {
			return nil, fmt.Errorf("height %d exam provider: %w", nextHeight, err)
		}
		if err := c.ActiveEpoch.FinalizeFutureReality(blk.Hash(), canary, full); err != nil {
			return nil, fmt.Errorf("height %d finalize future reality: %w", nextHeight, err)
		}
		if c.ExamRootLookup != nil {
			if l1Root, ok := c.ExamRootLookup(epoch); ok {
				c.ActiveEpoch.SetExamRoot(l1Root)
			}
		}
	}

	return blk, nil
}

// EnableBFT activates multi-validator rotating-proposer & 2/3+ ML-DSA-65 BFT finality.
func (c *Chain) EnableBFT(vs *ValidatorSet) {
	c.BootstrapValidators = vs
	c.Validators = vs
	if c.AutoSyncValidators {
		if eff := c.effectiveValidators(); eff != nil {
			c.Validators = eff
		}
	}
}

// EnableDynamicStakedBFT enables permissionless on-chain TxValidatorStake/Unstake
// committee activation: staked validators automatically join/update the active
// rotating BFT committee starting on the block following the staking transaction.
func (c *Chain) EnableDynamicStakedBFT() {
	c.AutoSyncValidators = true
	if eff := c.effectiveValidators(); eff != nil {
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

	blk, err := c.ProduceBlock(proposer, timestampUnix)
	if err != nil {
		return nil, err
	}

	votes := make([]CommitVote, 0, len(signers))
	for _, s := range signers {
		vote, err := SignCommitVote(s, blk.Header)
		if err != nil {
			return nil, err
		}
		votes = append(votes, vote)
	}
	qc := &QuorumCertificate{
		Height:    blk.Header.Height,
		BlockHash: blk.Hash(),
		Votes:     votes,
	}
	if err := VerifyQuorumCertificate(blockVS, blk.Header, qc); err != nil {
		return nil, err
	}
	blk.QC = qc
	return blk, nil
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
		TotalProposerFees:       c.TotalProposerFees,
		Ledger:                  clonedLed,
		Nonces:                  clonedNonces,
		Blocks:                  append([]*Block(nil), c.Blocks...),
		Mempool:                 append([]*Tx(nil), c.Mempool...),
		ActiveEpoch:             c.ActiveEpoch.CloneForDryRun(clonedLed),
		EpochHistory:            append([]*protocol.EpochSummary(nil), c.EpochHistory...),
		ExamProvider:            c.ExamProvider,
		ExamRootLookup:          c.ExamRootLookup,
		DAStore:                 c.DAStore,
		DASSamples:              c.DASSamples,
		BootstrapDifficultyBits: c.BootstrapDifficultyBits,
		isDryRun:                true,
	}
}

// BuildCandidateBlock constructs and signs a Round-0 candidate BFT block (QC == nil)
// on an isolated dry-run clone without mutating live chain state.
func (c *Chain) BuildCandidateBlock(proposer *ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	return c.BuildCandidateBlockForRound(proposer, 0, timestampUnix)
}

// BuildCandidateBlockForRound constructs and signs a candidate BFT block for
// consensus round (0 = primary proposer; >0 = view-change backup proposer) on an
// isolated dry-run clone without mutating live chain state.
func (c *Chain) BuildCandidateBlockForRound(proposer *ncrypto.KeyPair, round uint32, timestampUnix int64) (*Block, error) {
	if c.Validators != nil {
		nextHeight := c.Height() + 1
		expected := c.Validators.ProposerForRound(nextHeight, round, c.Tip().Hash())
		if proposer.Address != expected.Address {
			return nil, fmt.Errorf("%w: round %d got %s, scheduled %s", ErrUnexpectedProposer, round, proposer.Address.Short(), expected.Address.Short())
		}
	}
	dry := c.CloneForProposal()
	return dry.produceBlockForRound(proposer, round, timestampUnix)
}

// VerifyCandidateBlock independently validates a proposed BFT block (prior to QC
// attachment) on an isolated dry-run clone without mutating live chain state.
func (c *Chain) VerifyCandidateBlock(blk *Block) error {
	dry := c.CloneForProposal()
	return dry.applyBlock(blk, false)
}

// OverrideActiveExam updates the un-anchored speculative exam strictly at H_exam
// (before H_exam+1 commits on-chain) to a verified Layer 1 RealityBundle proposed
// by the H_exam+1 BFT proposer. Never permitted once height > H_exam.
func (c *Chain) OverrideActiveExam(futureBlockHash ncrypto.Hash, canary, full *evalvm.Exam, examRoot ncrypto.Hash) error {
	_, _, hExam, _, _ := c.Schedule.Bounds(c.ActiveEpoch.Epoch)
	if c.Height() != hExam {
		return fmt.Errorf("%w: exam override only permitted at H_exam %d (current height %d)", ErrExamRootMismatch, hExam, c.Height())
	}
	if c.Tip().Hash() != futureBlockHash {
		return fmt.Errorf("%w: future block hash mismatch at H_exam %d", ErrExamRootMismatch, hExam)
	}
	return c.ActiveEpoch.OverrideFutureReality(futureBlockHash, canary, full, examRoot)
}

// VerifyCandidateBlockWithExam validates an H_exam+1 candidate BFT block against
// a cryptographically verified RealityBundle proposed for that epoch without
// mutating live chain state.
func (c *Chain) VerifyCandidateBlockWithExam(blk *Block, futureBlockHash ncrypto.Hash, canary, full *evalvm.Exam, examRoot ncrypto.Hash) error {
	dry := c.CloneForProposal()
	if err := dry.OverrideActiveExam(futureBlockHash, canary, full, examRoot); err != nil {
		return err
	}
	return dry.applyBlock(blk, false)
}

// ApplyBlock independently verifies and replays a block received from a remote
// peer. It checks height/PrevHash linkage, ML-DSA-65 proposer signature, TxRoot,
// replays every transaction and slow-layer epoch transition locally, and asserts
// bit-exact equality of StateRoot, BaselineArchHash, BaselineWeightRoot, and ExamRoot.
func (c *Chain) ApplyBlock(blk *Block) error {
	return c.applyBlock(blk, true)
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
		expectedProp := c.Validators.ProposerForRound(expectedHeight, blk.Header.Round, c.Tip().Hash())
		if blk.Header.Proposer != expectedProp.Address {
			return fmt.Errorf("%w: height %d round %d got %s, scheduled %s", ErrUnexpectedProposer, expectedHeight, blk.Header.Round, blk.Header.Proposer.Short(), expectedProp.Address.Short())
		}
		if requireQC {
			if err := VerifyQuorumCertificate(c.Validators, blk.Header, blk.QC); err != nil {
				return err
			}
		}
	}

	epoch := c.ActiveEpoch.Epoch
	if blk.Header.Epoch != epoch {
		return fmt.Errorf("%w: header epoch %d != active epoch %d", ErrInvalidBlock, blk.Header.Epoch, epoch)
	}
	_, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)

	// Consensus ExamRoot enforcement (prevents network-partition Layer 1 exam forks):
	//  - Before/at H_exam: ExamRoot MUST be zero (exam does not exist yet — Axiom 2).
	//  - In [H_exam+1, H_final]: ExamRoot MUST match the locally locked ExamRoot bit-for-bit!
	if expectedHeight <= hExam {
		if !blk.Header.ExamRoot.IsZero() {
			return fmt.Errorf("%w: premature non-zero ExamRoot %s at height %d <= H_exam %d",
				ErrExamRootMismatch, blk.Header.ExamRoot.Short(), expectedHeight, hExam)
		}
	} else if expectedHeight <= hFinal {
		if c.ActiveEpoch.ExamRoot.IsZero() || blk.Header.ExamRoot != c.ActiveEpoch.ExamRoot {
			return fmt.Errorf("%w: height %d local ExamRoot %s != header %s",
				ErrExamRootMismatch, expectedHeight, c.ActiveEpoch.ExamRoot.Short(), blk.Header.ExamRoot.Short())
		}
	}

	for i, tx := range blk.Txs {
		if err := c.applyTx(tx, blk.Header.Proposer, expectedHeight, hCommit, hExam, hReveal, hFinal); err != nil {
			return fmt.Errorf("apply block %d tx %d: %w", expectedHeight, i, err)
		}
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

	c.Blocks = append(c.Blocks, blk)
	// Prune transactions included in blk (or superseded by higher sender nonces) from local mempool
	if len(c.Mempool) > 0 && !c.isDryRun {
		includedIDs := make(map[ncrypto.Hash]struct{}, len(blk.Txs))
		for _, tx := range blk.Txs {
			includedIDs[tx.ID()] = struct{}{}
		}
		kept := c.Mempool[:0]
		for _, tx := range c.Mempool {
			if _, done := includedIDs[tx.ID()]; done {
				continue
			}
			if tx.Nonce < c.Nonces[tx.Sender] {
				continue
			}
			kept = append(kept, tx)
		}
		c.Mempool = kept
	}
	c.ValidatorSetAtHeight[expectedHeight] = c.Validators
	if c.AutoSyncValidators {
		if eff := c.effectiveValidators(); eff != nil {
			c.Validators = eff
		}
	}

	if expectedHeight == hExam && !c.isDryRun {
		canary, full, err := c.ExamProvider(epoch, blk.Hash())
		if err != nil {
			return fmt.Errorf("apply height %d exam provider: %w", expectedHeight, err)
		}
		if err := c.ActiveEpoch.FinalizeFutureReality(blk.Hash(), canary, full); err != nil {
			return fmt.Errorf("apply height %d finalize future reality: %w", expectedHeight, err)
		}
		if c.ExamRootLookup != nil {
			if l1Root, ok := c.ExamRootLookup(epoch); ok {
				c.ActiveEpoch.SetExamRoot(l1Root)
			}
		}
	}

	return nil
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
		c.Ledger.UnlockBond(tx.Sender, tx.Amount)
		if rem == 0 {
			delete(c.ValidatorStakes, tx.Sender)
			delete(c.ValidatorPubKeys, tx.Sender)
		} else {
			c.ValidatorStakes[tx.Sender] = rem
		}
		if err := c.rebuildStakedValidators(); err != nil {
			return err
		}

	default:
		return ErrInvalidTxPayload
	}

	c.Nonces[tx.Sender]++
	return nil
}

// VerifyChain validates the entire block chain from Genesis to Tip:
// height sequence, PrevHash linkage, TxRoot Merkle roots, ML-DSA-65 block
// signatures, all embedded transaction ML-DSA-65 signatures, and conservation.
func (c *Chain) VerifyChain() error {
	for i, blk := range c.Blocks {
		if blk.Header.Height != uint64(i) {
			return fmt.Errorf("%w: index %d has height %d", ErrChainLinkBroken, i, blk.Header.Height)
		}
		if i > 0 && blk.Header.PrevHash != c.Blocks[i-1].Hash() {
			return fmt.Errorf("%w: height %d prev hash mismatch", ErrChainLinkBroken, i)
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
				if err := VerifyQuorumCertificate(vs, blk.Header, blk.QC); err != nil {
					return fmt.Errorf("height %d QC: %w", i, err)
				}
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
