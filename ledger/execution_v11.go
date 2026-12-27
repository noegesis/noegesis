package ledger

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// ExecutionStateV11 is the post-block state used by proposal execution and
// replay. The epoch and bonding state share a ledger. A successor owns its
// own copy, so an invalid block cannot partially advance either subsystem.
type ExecutionStateV11 struct {
	State           StateRootInputV11
	Epoch           *protocol.EpochEngine
	techTestnet     bool
	tip             BlockHeaderV11
	genesis         ncrypto.Hash
	history         *ncrypto.HistoryMMR
	phaseStarted    int64
	commitTimestamp int64
	winner          *protocol.EpochSummary
}

// NewExecutionStateV11 anchors replay in the verified genesis header.
func NewExecutionStateV11(header BlockHeaderV11, state StateRootInputV11, epoch *protocol.EpochEngine) (*ExecutionStateV11, error) {
	if header.Height != 0 || epoch == nil || epoch.Epoch() != 1 || state.Bonding == nil || state.Committee == nil ||
		state.Committee.Tip != 0 || ComputeStateRootV11(state) != header.StateRoot ||
		header.BaselineArchHash != epoch.Baseline().ArchHash() || header.BaselineWeightRoot != epoch.Baseline().WeightRoot() {
		return nil, ErrInvalidBlock
	}
	com := state.Committee
	if com.SoloProposer == (ncrypto.Address{}) && (com.Validators == nil || com.NextValidators == nil) {
		return nil, ErrEmptyValidatorSet
	}
	if com.SoloProposer != (ncrypto.Address{}) && (state.Bonding.Network != "devnet" || com.Validators != nil || com.NextValidators != nil ||
		len(com.History) != 0 || header.ValidatorsHash != (ncrypto.Hash{}) || header.NextValidatorsHash != (ncrypto.Hash{})) {
		return nil, ErrInvalidBlock
	}
	history := ncrypto.NewHistoryMMR()
	genesis := header.Hash()
	if err := history.Append(genesis); err != nil {
		return nil, err
	}
	return &ExecutionStateV11{State: state, Epoch: epoch, tip: header, genesis: genesis, history: history}, nil
}

// NewNetworkExecutionStateV11 binds the exception only at verified genesis.
// Generic execution fixtures and legacy entry points cannot opt in by policy alone.
func NewNetworkExecutionStateV11(id string, header BlockHeaderV11, state StateRootInputV11, epoch *protocol.EpochEngine) (*ExecutionStateV11, error) {
	s, err := NewExecutionStateV11(header, state, epoch)
	if err != nil {
		return nil, err
	}
	if id == protocol.TechTestnetID {
		b := state.Bonding
		if b.Network != "testnet" || b.Schedule != EpochSchedule(protocol.TechTestnetPhaseDurations()) || protocol.PolicyHashV3(b.Policy, b.SunsetParams) != protocol.PolicyHashV3(protocol.TechTestnetEdgePolicy(), protocol.TechTestnetSunsetPolicyParams()) {
			return nil, ErrInvalidBlock
		}
		s.techTestnet = true
	}
	return s, nil
}

func (s *ExecutionStateV11) IsTechTestnetV11() bool { return s.techTestnet }

func (s *ExecutionStateV11) NoExamStatementV11() (NoExamStatementV11, bool) {
	var msg NoExamStatementV11
	if !s.techTestnet || s.commitTimestamp <= 0 {
		return msg, false
	}
	slot := s.NextExamSlot()
	if slot == nil {
		return msg, false
	}
	copy(msg[:], s.genesis[:])
	binary.BigEndian.PutUint64(msg[32:], slot.Epoch)
	binary.BigEndian.PutUint64(msg[40:], s.Height()+1)
	copy(msg[48:], slot.FutureBlockHash[:])
	binary.BigEndian.PutUint64(msg[80:], uint64(s.commitTimestamp))
	return msg, true
}

func (s *ExecutionStateV11) TipHeader() BlockHeaderV11    { return s.tip }
func (s *ExecutionStateV11) GenesisHash() ncrypto.Hash    { return s.genesis }
func (s *ExecutionStateV11) History() *ncrypto.HistoryMMR { return s.history.Clone() }

// FinalizedWinner returns only the ratchet result of this block. It is a
// replay-derived receipt, not an input to the next block's execution.
func (s *ExecutionStateV11) FinalizedWinner() *protocol.EpochSummary {
	return s.winner.Clone()
}

// CommitTimestamp returns the replay-derived cutoff for the current epoch.
// It also binds technical-testnet reports to the verified publication cutoff.
func (s *ExecutionStateV11) CommitTimestamp() int64 { return s.commitTimestamp }

// NextExamSlot derives the only admissible slot from the verified predecessor.
func (s *ExecutionStateV11) NextExamSlot() *ExamSlotV11 {
	epoch := s.Epoch.Epoch()
	_, _, exam, _, _ := s.Schedule().Bounds(epoch)
	if s.tip.Height != exam {
		return nil
	}
	return &ExamSlotV11{Epoch: epoch, FutureBlockHash: s.tip.Hash(), TechTestnet: s.techTestnet}
}

func (s *ExecutionStateV11) Height() uint64          { return s.tip.Height }
func (s *ExecutionStateV11) Schedule() EpochSchedule { return s.State.Bonding.Schedule }

func (s *ExecutionStateV11) HasSlashedOffenderV11(offender ncrypto.Address) bool {
	return s != nil && hasSlashedOffenderV11(s.State.Bonding.SlashedEquivocations, offender)
}

func (s *ExecutionStateV11) ValidateEvidenceV11(ev *EquivocationEvidence, mode EvidenceValidationModeV11, height uint64) error {
	if s == nil || ev == nil || s.State.Committee == nil || s.State.Committee.SoloProposer != (ncrypto.Address{}) {
		return ErrInvalidEvidence
	}
	switch mode {
	case EvidenceValidatePool:
		height = s.Height() + 1
	case EvidenceValidateBlock:
	default:
		return ErrInvalidEvidence
	}
	set, _ := s.State.Committee.ValidatorSetAtHeight(ev.Height)
	return validateEvidenceAgainstStateV11(ev, height, s.genesis, s.Schedule().EpochDuration(), set, s.State.Bonding.SlashedEquivocations, nil)
}

// ApplyCertifiedBlockV11 authenticates the block and advances the history
// only after the executed state matches the signed header. The same checks
// apply to a peer's block and to a block recovered from local storage.
func (s *ExecutionStateV11) ApplyCertifiedBlockV11(h BlockHeaderV11, body BlockBodyV11, proposerKey, signature []byte, qc *QuorumCertificate) (*ExecutionStateV11, error) {
	if s == nil || s.history == nil || s.State.Committee == nil {
		return nil, ErrInvalidBlock
	}
	com := s.State.Committee
	if com.SoloProposer != (ncrypto.Address{}) {
		if qc != nil {
			return nil, ErrInvalidBlock
		}
	} else if err := VerifyQuorumCertificateV11(com.Validators, s.genesis, h, qc); err != nil {
		return nil, err
	}
	if ncrypto.AddressFromPublicKey(proposerKey) != h.Proposer {
		return nil, ErrUnexpectedProposer
	}
	if err := ncrypto.Verify(proposerKey, ContextBlock, h.Encode(), signature); err != nil {
		return nil, err
	}
	next, err := s.PrepareBlockV11(h, body)
	if err != nil {
		return nil, err
	}
	if next.State.BaselineArchHash != h.BaselineArchHash || next.State.BaselineWeightRoot != h.BaselineWeightRoot ||
		ComputeStateRootV11(next.State) != h.StateRoot {
		return nil, ErrStateRootMismatch
	}
	next.tip = h
	next.history = s.history.Clone()
	if err := next.history.Append(h.Hash()); err != nil {
		return nil, err
	}
	return next, nil
}

// BuildProposalHeaderV11 derives all commitments from the predecessor and
// body. A failed dry run returns no header for the signer to authorize.
func (s *ExecutionStateV11) BuildProposalHeaderV11(proposer ncrypto.Address, round uint32, timestamp int64, body BlockBodyV11) (BlockHeaderV11, error) {
	var empty BlockHeaderV11
	if s == nil || s.history == nil || s.Epoch == nil || s.State.Committee == nil {
		return empty, ErrEmptyValidatorSet
	}
	if len(body.Txs) > MaxBlockTxs || len(body.Evidence) > MaxBlockEvidenceCount {
		return empty, ErrBlockTooLarge
	}
	for _, ev := range body.Evidence {
		if ev == nil {
			return empty, ErrInvalidEvidence
		}
	}
	root, err := ComputeTxRootV11(body.Txs)
	if err != nil {
		return empty, err
	}
	com := s.State.Committee
	h := BlockHeaderV11{
		Height: s.tip.Height + 1, Epoch: s.Epoch.Epoch(), PrevHash: s.tip.Hash(),
		Proposer: proposer, Round: round, TimestampUnix: timestamp,
		HistoryRoot: s.history.Root(), TxRoot: root, TxCount: uint32(len(body.Txs)),
		EvidenceHash: ComputeEvidenceRootV11(body.Evidence), LastCommitHash: ComputeLastCommitHashV11(body.LastCommit),
		ExamRoot: s.Epoch.ExamRoot(),
	}
	if com.SoloProposer == (ncrypto.Address{}) {
		if com.Validators == nil || com.NextValidators == nil {
			return empty, ErrEmptyValidatorSet
		}
		h.ValidatorsHash = com.Validators.Hash()
		h.NextValidatorsHash = com.NextValidators.Hash()
	}
	if len(body.NoExamCertificate) > 0 {
		h.ExamRoot, err = NoExamRootV11(body.NoExamCertificate)
		if err != nil {
			return empty, err
		}
	} else if body.ExamPayload != nil {
		h.ExamRoot, err = body.ExamPayload.CanonicalExamRootV11(h.Epoch, h.PrevHash)
		if err != nil {
			return empty, err
		}
	}
	next, err := s.PrepareBlockV11(h, body)
	if err != nil {
		return empty, err
	}
	h.StateRoot = ComputeStateRootV11(next.State)
	h.BaselineArchHash = next.State.BaselineArchHash
	h.BaselineWeightRoot = next.State.BaselineWeightRoot
	return h, nil
}

// PrepareBlockV11 validates the predecessor and runs an unpublished
// transition. The proposer can compute the post-state before signing.
func (s *ExecutionStateV11) PrepareBlockV11(h BlockHeaderV11, body BlockBodyV11) (*ExecutionStateV11, error) {
	if s == nil || s.history == nil || s.State.Committee == nil {
		return nil, ErrEmptyValidatorSet
	}
	if h.Height != s.tip.Height+1 || h.PrevHash != s.tip.Hash() {
		return nil, ErrChainLinkBroken
	}
	if err := ValidateBlockTimestamp(s.tip.TimestampUnix, h.TimestampUnix); err != nil {
		return nil, err
	}
	com := s.State.Committee
	if com.SoloProposer != (ncrypto.Address{}) {
		if h.Proposer != com.SoloProposer || h.Round != 0 || body.LastCommit != nil || len(body.Evidence) != 0 ||
			h.LastCommitHash != EmptyLastCommitHashV11() || h.ValidatorsHash != (ncrypto.Hash{}) ||
			h.NextValidatorsHash != (ncrypto.Hash{}) || h.HistoryRoot != s.history.Root() || s.history.Count() != h.Height {
			return nil, ErrInvalidBlock
		}
		return s.executeBodyV11(h, body)
	}
	if err := VerifyChainCommitmentsV11(h, s.history, com); err != nil {
		return nil, err
	}
	if h.Round > MaxBFTRound {
		return nil, ErrInvalidBlock
	}
	proposer, err := com.Validators.ProposerForRound(h.Height, h.Round, h.PrevHash)
	if err != nil || proposer.Address != h.Proposer {
		return nil, ErrUnexpectedProposer
	}
	prev, _ := com.ValidatorSetAtHeight(s.tip.Height)
	if err := ValidateLastCommitForHeaderV11(h, s.tip, s.genesis, prev, body.LastCommit); err != nil {
		return nil, err
	}
	return s.executeBodyV11(h, body)
}

func (s *ExecutionStateV11) executeBodyV11(h BlockHeaderV11, body BlockBodyV11) (*ExecutionStateV11, error) {
	if s == nil || s.State.Bonding == nil || s.State.Committee == nil || s.Epoch == nil {
		return nil, ErrInvalidBlock
	}
	com := s.State.Committee
	solo := com.SoloProposer != (ncrypto.Address{})
	if !solo && (com.Validators == nil || com.NextValidators == nil) {
		return nil, ErrEmptyValidatorSet
	}
	if h.Height == 0 || h.Height != com.Tip+1 || h.Epoch != s.Epoch.Epoch() {
		return nil, ErrChainLinkBroken
	}
	schedule := s.State.Bonding.Schedule
	start, commit, exam, reveal, final := schedule.Bounds(h.Epoch)
	if h.Height < start || h.Height > final {
		return nil, ErrChainLinkBroken
	}
	if len(body.Txs) > MaxBlockTxs || len(body.Evidence) > MaxBlockEvidenceCount {
		return nil, ErrBlockTooLarge
	}
	if _, err := CheckBlockTxBytesV11(body.Txs); err != nil {
		return nil, err
	}
	slot := s.NextExamSlot()
	if err := VerifyBodyCommitmentsV11(h, body, slot); err != nil {
		return nil, err
	}
	if len(body.NoExamCertificate) > 0 {
		msg, ok := s.NoExamStatementV11()
		if !ok {
			return nil, ErrNoExamCertificate
		}
		if err := msg.VerifyCertificate(com.Validators, body.NoExamCertificate); err != nil {
			return nil, err
		}
	}
	dry := *s
	dry.winner = nil
	var minimum int64
	switch h.Height {
	case start:
		dry.commitTimestamp = 0
		dry.phaseStarted = h.TimestampUnix
	case commit:
		dry.commitTimestamp = h.TimestampUnix
		minimum = schedule.MinCommitDurationSec
	case exam:
		minimum = schedule.MinExamDurationSec
	case reveal:
		minimum = schedule.MinRevealDurationSec
	case final:
		minimum = schedule.MinChallengeDurationSec
	}
	if minimum > 0 && h.TimestampUnix-s.phaseStarted < minimum {
		return nil, ErrPhaseDurationTooShort
	}
	if h.Height == commit || h.Height == exam || h.Height == reveal {
		dry.phaseStarted = h.TimestampUnix
	}
	dry.State.Bonding = s.State.Bonding.Clone()
	dry.State.Committee = com.Clone()
	dry.Epoch = s.Epoch.CloneForDryRun(dry.State.Bonding.Ledger)
	dry.State.FreeSlotBanUntilEpoch = make(map[ncrypto.Address]uint64, len(s.State.FreeSlotBanUntilEpoch))
	for _, addr := range ncrypto.SortedAddressKeys(s.State.FreeSlotBanUntilEpoch) {
		dry.State.FreeSlotBanUntilEpoch[addr] = s.State.FreeSlotBanUntilEpoch[addr]
	}
	bond := dry.State.Bonding
	if !solo {
		if err := beginCommitteeBlockV11(bond, dry.State.Committee, h.Height, body.LastCommit); err != nil {
			return nil, err
		}
	}
	var evidenceBytes uint64
	for _, ev := range body.Evidence {
		evidenceBytes += EstimateEvidenceBytes(ev)
		if evidenceBytes > MaxBlockEvidenceBytes {
			return nil, ErrBlockTooLarge
		}
		if err := dry.ValidateEvidenceV11(ev, EvidenceValidateBlock, h.Height); err != nil {
			return nil, err
		}
		if _, err := bond.ApplyEvidence(ev, h.Proposer); err != nil {
			return nil, err
		}
	}
	if len(body.NoExamCertificate) > 0 {
		if err := dry.Epoch.MarkCertifiedNoExamV11(h.PrevHash, h.ExamRoot); err != nil {
			return nil, err
		}
	} else if slot != nil {
		if s.techTestnet && (len(body.ExamPayload.CanaryTokens) != 192 || len(body.ExamPayload.FullTokens) != 1536) {
			return nil, ErrExamPayloadInvalid
		}
		canary, full := body.ExamPayload.CanaryExam(), body.ExamPayload.FullExam()
		if err := dry.Epoch.CheckExamVocabularyV11(canary, full); err != nil {
			return nil, err
		}
		if err := dry.Epoch.FinalizeFutureRealityV11(h.PrevHash, canary, full); err != nil {
			return nil, err
		}
	}
	if h.ExamRoot != dry.Epoch.ExamRoot() {
		return nil, ErrExamRootMismatch
	}
	// Reuse the existing epoch transaction rules, including free-slot bans,
	// fees and challenge bonds. Staking and transfers use the v11 rules.
	epochTx := Chain{
		ledger: bond.Ledger, policy: bond.Policy, activeEpoch: dry.Epoch,
		nonces: dry.State.Nonces, freeSlotBanUntilEpoch: dry.State.FreeSlotBanUntilEpoch,
	}
	for i, tx := range body.Txs {
		if dry.Epoch.NoExamV11() && tx != nil && (tx.Type == TxReveal || tx.Type == TxChallenge) {
			return nil, ErrInvalidTxPayload
		}
		if solo && tx != nil && (tx.Type == TxValidatorStake || tx.Type == TxValidatorUnstake) {
			return nil, ErrInvalidTxPayload
		}
		if err := VerifyTxV11(tx); err != nil {
			return nil, fmt.Errorf("block %d tx %d: %w", h.Height, i, err)
		}
		if tx.Nonce != epochTx.NextNonce(tx.Sender) || tx.Nonce == ^uint64(0) {
			return nil, ErrInvalidNonce
		}
		// The shared epoch rules collect fees after locking the bond. Check
		// the combined cost without overflowing before either operation.
		var locked uint64
		switch tx.Type {
		case TxCommit, TxBootstrapCommit:
			locked = tx.Commitment.Bond
		case TxChallenge:
			locked = bond.Policy.ChallengeBondNoets
		}
		balance := bond.Ledger.BalanceOf(tx.Sender)
		if tx.Fee > balance || locked > balance-tx.Fee {
			return nil, ErrInsufficientFunds
		}
		switch tx.Type {
		case TxTransfer, TxValidatorStake, TxValidatorUnstake:
			if err := bond.ApplyTx(tx, h.Proposer, h.Height); err != nil {
				return nil, err
			}
			epochTx.nonces = epochTx.nonces.Set(tx.Sender, tx.Nonce+1)
		default:
			if err := epochTx.applyTxValidated(tx, h.Proposer, h.Height, commit, exam, reveal, final); err != nil {
				return nil, err
			}
		}
	}
	dry.State.Nonces = epochTx.nonces
	if err := bond.ReleaseMaturedUnbondings(h.Height); err != nil {
		return nil, err
	}
	if h.Height == reveal {
		if err := dry.Epoch.RunCanaryScreening(); err != nil {
			return nil, err
		}
		if err := dry.Epoch.RunDeterministicRanking(); err != nil {
			return nil, err
		}
	}
	if h.Height == final {
		summary, err := dry.Epoch.FinalizeRatchetAndMint()
		if err != nil {
			return nil, err
		}
		if summary.Ratcheted {
			dry.winner = summary
		}
		for _, addr := range summary.SlashedFreeSlotMiners {
			until := h.Epoch + bond.Policy.FreeSlotFraudCooldownEpochs
			if until > dry.State.FreeSlotBanUntilEpoch[addr] {
				dry.State.FreeSlotBanUntilEpoch[addr] = until
			}
		}
		baseline := dry.Epoch.Baseline()
		dry.State.BaselineArchHash = baseline.ArchHash()
		dry.State.BaselineWeightRoot = baseline.WeightRoot()
		dry.Epoch, err = protocol.NewEpochEngineV11(h.Epoch+1, bond.Policy, bond.Ledger, baseline)
		if err != nil {
			return nil, err
		}
	}
	if solo {
		dry.State.Committee.Tip = h.Height
	} else if err := finishCommitteeBlockV11(bond, dry.State.Committee, h.Height); err != nil {
		return nil, err
	}
	if err := bond.Ledger.CheckConservation(); err != nil {
		return nil, err
	}
	return &dry, nil
}
