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
	Schedule     EpochSchedule
	Policy       protocol.NichePolicy
	Validators   *ValidatorSet // Optional multi-validator BFT committee (nil = single-proposer devnet mode)
	Ledger       *protocol.Ledger
	Nonces       map[ncrypto.Address]uint64
	Blocks       []*Block
	Mempool      []*Tx
	ActiveEpoch             *protocol.EpochEngine
	EpochHistory            []*protocol.EpochSummary
	ExamProvider            ExamProvider
	ExamRootLookup          func(epoch uint64) (ncrypto.Hash, bool) // Optional Layer 1 RealityBundle.ExamRoot lookup
	DAStore                 *storage.CASStore
	DASSamples              int
	BootstrapDifficultyBits uint8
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
	return ncrypto.DomainHash(DomainStateRoot, buf)
}

// SubmitTx verifies ML-DSA-65 authentication and admits a transaction to the mempool.
func (c *Chain) SubmitTx(tx *Tx) error {
	if err := VerifyTx(tx); err != nil {
		return err
	}
	c.Mempool = append(c.Mempool, tx)
	return nil
}

// ProduceBlock mines/seals the next Fast Layer block at Height+1, executes all
// eligible transactions in deterministic order, burns base fees, and advances the
// Slow Layer 7-stage epoch clock when hitting H_exam, H_reveal, or H_final.
func (c *Chain) ProduceBlock(proposer *ncrypto.KeyPair, timestampUnix int64) (*Block, error) {
	nextHeight := c.Height() + 1
	epoch := c.ActiveEpoch.Epoch
	_, hCommit, hExam, hReveal, hFinal := c.Schedule.Bounds(epoch)

	pending := c.Mempool
	c.Mempool = nil

	var included []*Tx
	for _, tx := range pending {
		if err := c.applyTx(tx, nextHeight, hCommit, hExam, hReveal, hFinal); err != nil {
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

	// At H_exam = H_commit + k: the newly sealed block's unpredictable hash
	// causally seeds the post-cutoff Future Reality exam (Axiom 2)!
	if nextHeight == hExam {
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
	c.Validators = vs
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
	nextHeight := c.Height() + 1
	expected := c.Validators.ProposerForHeight(nextHeight, c.Tip().Hash())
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
		if v, ok := c.Validators.byAddr[s.Address]; ok {
			seen[s.Address] = true
			potentialPower += v.VotingPower
		}
	}
	if potentialPower < c.Validators.QuorumPower() {
		return nil, fmt.Errorf("%w: signers have %d < quorum %d", ErrInsufficientQuorum, potentialPower, c.Validators.QuorumPower())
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
	if err := VerifyQuorumCertificate(c.Validators, blk.Header, qc); err != nil {
		return nil, err
	}
	blk.QC = qc
	return blk, nil
}

// ApplyBlock independently verifies and replays a block received from a remote
// peer. It checks height/PrevHash linkage, ML-DSA-65 proposer signature, TxRoot,
// replays every transaction and slow-layer epoch transition locally, and asserts
// bit-exact equality of StateRoot, BaselineArchHash, and BaselineWeightRoot.
func (c *Chain) ApplyBlock(blk *Block) error {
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
		expectedProp := c.Validators.ProposerForHeight(expectedHeight, c.Tip().Hash())
		if blk.Header.Proposer != expectedProp.Address {
			return fmt.Errorf("%w: height %d got %s, scheduled %s", ErrUnexpectedProposer, expectedHeight, blk.Header.Proposer.Short(), expectedProp.Address.Short())
		}
		if err := VerifyQuorumCertificate(c.Validators, blk.Header, blk.QC); err != nil {
			return err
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
		if err := c.applyTx(tx, expectedHeight, hCommit, hExam, hReveal, hFinal); err != nil {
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

	if expectedHeight == hExam {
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

func (c *Chain) applyTx(tx *Tx, height, hCommit, hExam, hReveal, hFinal uint64) error {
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
		c.Ledger.Balances[tx.Sender] -= totalCost
		c.Ledger.Balances[tx.To] += tx.Amount
		c.Ledger.TotalBurned += tx.Fee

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
		c.Ledger.Balances[tx.Sender] -= tx.Fee
		c.Ledger.TotalBurned += tx.Fee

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
		if tx.Fee > 0 {
			c.Ledger.Balances[tx.Sender] -= tx.Fee
			c.Ledger.TotalBurned += tx.Fee
		}

	case TxReveal:
		if height <= hExam || height > hReveal {
			return fmt.Errorf("%w: reveal at height %d outside (%d, %d]", ErrTxWindowClosed, height, hExam, hReveal)
		}
		if err := c.ActiveEpoch.SubmitReveal(tx.Reveal); err != nil {
			return err
		}
		c.Ledger.Balances[tx.Sender] -= tx.Fee
		c.Ledger.TotalBurned += tx.Fee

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
		c.Ledger.Balances[tx.Sender] -= tx.Fee
		c.Ledger.TotalBurned += tx.Fee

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
		if i > 0 && c.Validators != nil {
			expectedProp := c.Validators.ProposerForHeight(blk.Header.Height, c.Blocks[i-1].Hash())
			if blk.Header.Proposer != expectedProp.Address {
				return fmt.Errorf("%w: height %d got %s, scheduled %s", ErrUnexpectedProposer, i, blk.Header.Proposer.Short(), expectedProp.Address.Short())
			}
			if err := VerifyQuorumCertificate(c.Validators, blk.Header, blk.QC); err != nil {
				return fmt.Errorf("height %d QC: %w", i, err)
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
