// Package ledger implements Noegesis's Fast Layer post-quantum minimalist
// blockchain (FIPS 204 ML-DSA-65 + SHA-256), providing fast micropayments,
// replay-protected transaction ordering, canonical block-height epoch clocks,
// and causal future-blockhash exam seeding for the Slow Layer evolutionary engine.
package ledger

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

const (
	DomainTx          = "noegesis/v0/tx"
	DomainBlockHeader = "noegesis/v0/block-header"
	DomainStateRoot   = "noegesis/v0/state-root"

	ContextTx    = "noegesis/v0/sig/tx"
	ContextBlock = "noegesis/v0/sig/block"
)

// TxType identifies a fast-layer or slow-layer-bridging transaction.
type TxType uint8

const (
	TxTransfer             TxType = 0x01 // Fast-layer NOE micropayment (50% proposer fee / 50% burn)
	TxCommit               TxType = 0x02 // Stage 1 blind commitment anchor (H <= H_commit)
	TxReveal               TxType = 0x03 // Stage 3 open-source brain reveal (H_exam < H <= H_reveal)
	TxChallenge            TxType = 0x04 // Stage 6 O(log T) bisection fraud challenge (H_reveal < H <= H_final)
	TxBootstrapCommit      TxType = 0x05 // Zero-premine Genesis micro-PoW blind commitment (bounded free-entry slot)
	TxValidatorStake       TxType = 0x06 // Permissionless BFT validator stake registration / top-up
	TxValidatorUnstake     TxType = 0x07 // Permissionless BFT validator unstake / committee exit (enters unbonding)
	TxEquivocationEvidence TxType = 0x08 // Phase A8 (E2): BFT double-sign evidence slashing 100% of stake + unbonding
)

// DefaultBootstrapDifficultyBits is the default leading-zero SHA-256 bit target
// for anti-Sybil GenesisTicket micro-PoW during zero-premine chain launch.
const DefaultBootstrapDifficultyBits uint8 = 12

// MinValidatorStakeNoets is the minimum bonded NOE (100 NOE) required to enter
// or remain inside the Fast Layer post-quantum BFT validator committee.
const MinValidatorStakeNoets uint64 = 100 * protocol.NoetsPerNOE

// FeeBurnBps is the share of Fast Layer transaction fees permanently burned
// (50% burned for deflation, 50% paid directly to the rotating block proposer).
const FeeBurnBps uint64 = 5_000

func (t TxType) String() string {
	switch t {
	case TxTransfer:
		return "TRANSFER"
	case TxCommit:
		return "COMMIT"
	case TxReveal:
		return "REVEAL"
	case TxChallenge:
		return "CHALLENGE"
	case TxBootstrapCommit:
		return "BOOTSTRAP_COMMIT"
	case TxValidatorStake:
		return "VALIDATOR_STAKE"
	case TxValidatorUnstake:
		return "VALIDATOR_UNSTAKE"
	case TxEquivocationEvidence:
		return "EQUIVOCATION_EVIDENCE"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint8(t))
	}
}

const (
	ErrNilTx                    = ncrypto.SentinelError("ledger: nil transaction")
	ErrInvalidTxPayload         = ncrypto.SentinelError("ledger: invalid transaction payload for type")
	ErrInvalidNonce             = ncrypto.SentinelError("ledger: transaction nonce mismatch")
	ErrInsufficientFunds        = ncrypto.SentinelError("ledger: insufficient balance for transfer + fee")
	ErrTxWindowClosed           = ncrypto.SentinelError("ledger: transaction outside valid epoch height window")
	ErrInvalidBlock             = ncrypto.SentinelError("ledger: invalid block header or signature")
	ErrInvalidTimestamp         = ncrypto.SentinelError("ledger: block timestamp violates strict monotonicity")
	ErrPhaseDurationTooShort    = ncrypto.SentinelError("ledger: epoch phase elapsed duration below consensus minimum")
	ErrChainLinkBroken          = ncrypto.SentinelError("ledger: block prev hash or height mismatch")
	ErrStateRootMismatch        = ncrypto.SentinelError("ledger: independently replayed state/baseline root disagrees with block header")
	ErrExamRootMismatch         = ncrypto.SentinelError("ledger: consensus block header ExamRoot disagrees with block exam payload or locked epoch root")
	ErrExamPayloadInvalid       = ncrypto.SentinelError("ledger: missing, unexpected, or oversized block exam payload")
	ErrInvalidEpochSchedule     = ncrypto.SentinelError("ledger: epoch schedule windows must be > 0")
	ErrInsufficientStake        = ncrypto.SentinelError("ledger: validator stake below MinValidatorStakeNoets")
	ErrInsufficientStakedAmount = ncrypto.SentinelError("ledger: unstake amount exceeds validator bonded stake")
	ErrLastValidatorCannotLeave = ncrypto.SentinelError("ledger: cannot unstake the final active BFT validator")
	ErrInvalidEvidence          = ncrypto.SentinelError("ledger: invalid BFT equivocation evidence")
	ErrDuplicateEvidence        = ncrypto.SentinelError("ledger: equivocation evidence already slashed for validator and height")
	ErrStaleEvidence            = ncrypto.SentinelError("ledger: equivocation evidence outside slashing window")
	ErrNothingToSlash           = ncrypto.SentinelError("ledger: offending validator has zero active or unbonding stake")
	ErrSelfReportForbidden      = ncrypto.SentinelError("ledger: offending validator cannot self-report equivocation")
	ErrFreeSlotBanned           = ncrypto.SentinelError("ledger: address is in free-slot fraud cooldown")
	ErrMempoolFull              = ncrypto.SentinelError("ledger: mempool capacity exceeded")
	ErrSenderMempoolFull        = ncrypto.SentinelError("ledger: per-sender mempool limit exceeded")
	ErrFeeTooLow                = ncrypto.SentinelError("ledger: transaction fee below mempool minimum")
	ErrReplacementUnderpriced   = ncrypto.SentinelError("ledger: replacement transaction fee bump below RBF minimum")
	ErrBlockTooLarge            = ncrypto.SentinelError("ledger: block exceeds maximum transaction count or byte size")
)

// EquivocationReporterBps caps the equivocation reporter bounty at 10% (90% burned).
const EquivocationReporterBps uint64 = 1_000

// EquivocationEvidence proves that a validator signed two conflicting BFT votes
// with distinct BlockHashes at the exact same (GenesisHash, Height, Round, VoteType)
// under Tendermint Wire v8 (SPEC-003 §3.6 & §4.5). Voting for a different block
// in a higher round after a valid POL unlock is legal and NOT equivocation.
type EquivocationEvidence struct {
	GenesisHash    ncrypto.Hash
	Height         uint64
	Round          uint32 // Round of both VoteA and VoteB
	RoundB         uint32 // Must equal Round (or 0 when Round == 0) in Wire v8
	VoteType       VoteType
	BlockHashA     ncrypto.Hash
	BlockHashB     ncrypto.Hash
	OffenderPubKey []byte
	VoteA          CommitVote
	VoteB          CommitVote
}

// Tx is an authenticated fast-layer transaction signed with FIPS 204 ML-DSA-65.
type Tx struct {
	Type         TxType
	Sender       ncrypto.Address
	SenderPubKey []byte
	Nonce        uint64 // Monotonic per-account replay protection nonce (0, 1, 2, ...)
	Fee          uint64 // Base fee in noets (permanently burned on inclusion)

	// Payload for TxTransfer
	To     ncrypto.Address
	Amount uint64

	// Payload for TxCommit / TxBootstrapCommit
	Commitment    *ncrypto.SignedCommitment
	GenesisTicket *protocol.GenesisTicket

	// Payload for TxReveal
	Reveal *protocol.RevealSubmission

	// Payload for TxChallenge
	ChallengeEpoch uint64
	ChallengeTier  uint32

	// Payload for TxEquivocationEvidence (Phase A8 / E2)
	Evidence *EquivocationEvidence

	Signature []byte
}

// Clone returns a deep copy of Tx so external callers inspecting snapshots
// cannot mutate consensus-owned blocks or mempool entries (Consensus Invariant #5).
func (tx *Tx) Clone() *Tx {
	if tx == nil {
		return nil
	}
	cp := *tx
	if tx.SenderPubKey != nil {
		cp.SenderPubKey = append([]byte(nil), tx.SenderPubKey...)
	}
	if tx.Signature != nil {
		cp.Signature = append([]byte(nil), tx.Signature...)
	}
	if tx.Commitment != nil {
		cc := *tx.Commitment
		if tx.Commitment.MinerPubKey != nil {
			cc.MinerPubKey = append([]byte(nil), tx.Commitment.MinerPubKey...)
		}
		if tx.Commitment.Signature != nil {
			cc.Signature = append([]byte(nil), tx.Commitment.Signature...)
		}
		cp.Commitment = &cc
	}
	if tx.GenesisTicket != nil {
		gt := *tx.GenesisTicket
		cp.GenesisTicket = &gt
	}
	if tx.Reveal != nil {
		rc := *tx.Reveal
		if tx.Reveal.MinerPubKey != nil {
			rc.MinerPubKey = append([]byte(nil), tx.Reveal.MinerPubKey...)
		}
		if tx.Reveal.Signature != nil {
			rc.Signature = append([]byte(nil), tx.Reveal.Signature...)
		}
		if tx.Reveal.ClaimedSteps != nil {
			rc.ClaimedSteps = append([]ncrypto.Hash(nil), tx.Reveal.ClaimedSteps...)
		}
		rc.Brain = tx.Reveal.Brain.Clone()
		cp.Reveal = &rc
	}
	if tx.Evidence != nil {
		ec := *tx.Evidence
		if tx.Evidence.OffenderPubKey != nil {
			ec.OffenderPubKey = append([]byte(nil), tx.Evidence.OffenderPubKey...)
		}
		if tx.Evidence.VoteA.Signature != nil {
			ec.VoteA.Signature = append([]byte(nil), tx.Evidence.VoteA.Signature...)
		}
		if tx.Evidence.VoteB.Signature != nil {
			ec.VoteB.Signature = append([]byte(nil), tx.Evidence.VoteB.Signature...)
		}
		cp.Evidence = &ec
	}
	return &cp
}

func (tx *Tx) payloadHash() ncrypto.Hash {
	switch tx.Type {
	case TxTransfer:
		var amtBuf [8]byte
		binary.BigEndian.PutUint64(amtBuf[:], tx.Amount)
		return ncrypto.DomainHash("noegesis/v0/tx-transfer", tx.To[:], amtBuf[:])

	case TxCommit:
		if tx.Commitment == nil {
			return ncrypto.Hash{}
		}
		var meta [20]byte
		binary.BigEndian.PutUint32(meta[0:4], tx.Commitment.Tier)
		binary.BigEndian.PutUint64(meta[4:12], tx.Commitment.Epoch)
		binary.BigEndian.PutUint64(meta[12:20], tx.Commitment.Bond)
		return ncrypto.DomainHash("noegesis/v0/tx-commit", tx.Commitment.Commitment[:], meta[:])

	case TxBootstrapCommit:
		if tx.Commitment == nil || tx.GenesisTicket == nil {
			return ncrypto.Hash{}
		}
		th := tx.GenesisTicket.Hash()
		var meta [20]byte
		binary.BigEndian.PutUint32(meta[0:4], tx.Commitment.Tier)
		binary.BigEndian.PutUint64(meta[4:12], tx.Commitment.Epoch)
		binary.BigEndian.PutUint64(meta[12:20], tx.Commitment.Bond)
		return ncrypto.DomainHash("noegesis/v0/tx-bootstrap-commit", tx.Commitment.Commitment[:], th[:], meta[:])

	case TxReveal:
		if tx.Reveal == nil || tx.Reveal.Brain == nil {
			return ncrypto.Hash{}
		}
		arch := tx.Reveal.Brain.ArchHash()
		wroot := tx.Reveal.Brain.WeightRoot()
		var meta [28]byte
		binary.BigEndian.PutUint32(meta[0:4], tx.Reveal.Tier)
		binary.BigEndian.PutUint64(meta[4:12], tx.Reveal.Epoch)
		binary.BigEndian.PutUint64(meta[12:20], uint64(tx.Reveal.ClaimedCanaryLoss))
		binary.BigEndian.PutUint64(meta[20:28], uint64(tx.Reveal.ClaimedFullLoss))
		return ncrypto.DomainHash("noegesis/v0/tx-reveal", arch[:], wroot[:], tx.Reveal.ClaimedTraceRoot[:], meta[:])

	case TxChallenge:
		var meta [12]byte
		binary.BigEndian.PutUint64(meta[0:8], tx.ChallengeEpoch)
		binary.BigEndian.PutUint32(meta[8:12], tx.ChallengeTier)
		return ncrypto.DomainHash("noegesis/v0/tx-challenge", meta[:])

	case TxValidatorStake:
		var amtBuf [8]byte
		binary.BigEndian.PutUint64(amtBuf[:], tx.Amount)
		return ncrypto.DomainHash("noegesis/v0/tx-validator-stake", amtBuf[:])

	case TxValidatorUnstake:
		var amtBuf [8]byte
		binary.BigEndian.PutUint64(amtBuf[:], tx.Amount)
		return ncrypto.DomainHash("noegesis/v0/tx-validator-unstake", amtBuf[:])

	case TxEquivocationEvidence:
		if tx.Evidence == nil {
			return ncrypto.Hash{}
		}
		var hBuf [8]byte
		var rABuf [4]byte
		var rBBuf [4]byte
		binary.BigEndian.PutUint64(hBuf[:], tx.Evidence.Height)
		binary.BigEndian.PutUint32(rABuf[:], tx.Evidence.Round)
		binary.BigEndian.PutUint32(rBBuf[:], tx.Evidence.RoundB)
		return ncrypto.DomainHashFields(
			"noegesis/v0/tx-equivocation-evidence",
			tx.Evidence.GenesisHash[:],
			hBuf[:],
			rABuf[:],
			rBBuf[:],
			[]byte{byte(tx.Evidence.VoteType)},
			tx.Evidence.VoteA.ValidatorAddr[:],
			tx.Evidence.BlockHashA[:],
			tx.Evidence.BlockHashB[:],
			tx.Evidence.VoteA.Signature,
			tx.Evidence.VoteB.Signature,
		)

	default:
		return ncrypto.Hash{}
	}
}

func (tx *Tx) signBytes() []byte {
	ph := tx.payloadHash()
	buf := make([]byte, 0, len(DomainTx)+1+1+32+8+8+32)
	buf = append(buf, []byte(DomainTx)...)
	buf = append(buf, 0)
	buf = append(buf, byte(tx.Type))
	buf = append(buf, tx.Sender[:]...)
	buf = binary.BigEndian.AppendUint64(buf, tx.Nonce)
	buf = binary.BigEndian.AppendUint64(buf, tx.Fee)
	buf = append(buf, ph[:]...)
	return buf
}

// ID returns the canonical 32-byte SHA-256 transaction hash.
func (tx *Tx) ID() ncrypto.Hash {
	return ncrypto.DomainHashFields(DomainTx, tx.signBytes(), tx.Signature)
}

func signTx(kp *ncrypto.KeyPair, tx *Tx) (*Tx, error) {
	tx.Sender = kp.Address
	tx.SenderPubKey = kp.PublicKeyBytes()
	sig, err := kp.SignDeterministic(ContextTx, tx.signBytes())
	if err != nil {
		return nil, err
	}
	tx.Signature = sig
	return tx, nil
}

// NewTransferTx builds and signs a fast-layer NOE micropayment transaction.
func NewTransferTx(kp *ncrypto.KeyPair, to ncrypto.Address, amount, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:   TxTransfer,
		To:     to,
		Amount: amount,
		Fee:    fee,
		Nonce:  nonce,
	})
}

// NewCommitTx wraps a Stage 1 SignedCommitment into an authenticated ledger tx.
func NewCommitTx(kp *ncrypto.KeyPair, sc *ncrypto.SignedCommitment, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:       TxCommit,
		Commitment: sc,
		Fee:        fee,
		Nonce:      nonce,
	})
}

// NewBootstrapCommitTx wraps a zero-premine Stage 1 SignedCommitment + CPU micro-PoW
// GenesisTicket into an authenticated ledger tx (fee may be 0 during bootstrap).
func NewBootstrapCommitTx(kp *ncrypto.KeyPair, sc *ncrypto.SignedCommitment, ticket *protocol.GenesisTicket, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:          TxBootstrapCommit,
		Commitment:    sc,
		GenesisTicket: ticket,
		Fee:           fee,
		Nonce:         nonce,
	})
}

// NewRevealTx wraps a Stage 3 RevealSubmission into an authenticated ledger tx.
func NewRevealTx(kp *ncrypto.KeyPair, rev *protocol.RevealSubmission, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:   TxReveal,
		Reveal: rev,
		Fee:    fee,
		Nonce:  nonce,
	})
}

// NewChallengeTx creates an authenticated Stage 6 bisection fraud challenge tx.
func NewChallengeTx(kp *ncrypto.KeyPair, epoch uint64, tier uint32, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:           TxChallenge,
		ChallengeEpoch: epoch,
		ChallengeTier:  tier,
		Fee:            fee,
		Nonce:          nonce,
	})
}

// NewValidatorStakeTx creates a permissionless BFT validator stake/registration tx.
func NewValidatorStakeTx(kp *ncrypto.KeyPair, amount, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:   TxValidatorStake,
		Amount: amount,
		Fee:    fee,
		Nonce:  nonce,
	})
}

// NewValidatorUnstakeTx creates a permissionless BFT validator unstake/exit tx.
func NewValidatorUnstakeTx(kp *ncrypto.KeyPair, amount, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:   TxValidatorUnstake,
		Amount: amount,
		Fee:    fee,
		Nonce:  nonce,
	})
}

// NewEquivocationEvidenceTx submits verifiable ML-DSA-65 BFT double-sign evidence
// to slash 100% of the offending validator's active and unbonding stake.
func NewEquivocationEvidenceTx(kp *ncrypto.KeyPair, ev *EquivocationEvidence, fee, nonce uint64) (*Tx, error) {
	return signTx(kp, &Tx{
		Type:     TxEquivocationEvidence,
		Evidence: ev,
		Fee:      fee,
		Nonce:    nonce,
	})
}

// VerifyTx validates the outer ML-DSA-65 transaction signature and inner payload integrity.
func VerifyTx(tx *Tx) error {
	if tx == nil {
		return ErrNilTx
	}
	if ncrypto.AddressFromPublicKey(tx.SenderPubKey) != tx.Sender {
		return ncrypto.ErrAddressMismatch
	}
	if err := ncrypto.Verify(tx.SenderPubKey, ContextTx, tx.signBytes(), tx.Signature); err != nil {
		return err
	}

	switch tx.Type {
	case TxTransfer:
		if tx.Amount == 0 {
			return fmt.Errorf("%w: transfer amount must be > 0", ErrInvalidTxPayload)
		}
	case TxCommit:
		if tx.Commitment == nil || tx.Commitment.MinerAddr != tx.Sender {
			return fmt.Errorf("%w: commit sender mismatch or nil", ErrInvalidTxPayload)
		}
		if err := ncrypto.VerifySignedCommitment(tx.Commitment); err != nil {
			return err
		}
	case TxBootstrapCommit:
		if tx.Commitment == nil || tx.GenesisTicket == nil || tx.Commitment.MinerAddr != tx.Sender || tx.GenesisTicket.MinerAddr != tx.Sender {
			return fmt.Errorf("%w: bootstrap commit sender/ticket mismatch or nil", ErrInvalidTxPayload)
		}
		if err := ncrypto.VerifySignedCommitment(tx.Commitment); err != nil {
			return err
		}
	case TxReveal:
		if tx.Reveal == nil || tx.Reveal.MinerAddr != tx.Sender {
			return fmt.Errorf("%w: reveal sender mismatch or nil", ErrInvalidTxPayload)
		}
		if err := protocol.VerifyRevealSignature(tx.Reveal); err != nil {
			return err
		}
	case TxChallenge:
		if tx.ChallengeEpoch == 0 {
			return fmt.Errorf("%w: challenge epoch must be >= 1", ErrInvalidTxPayload)
		}
	case TxValidatorStake, TxValidatorUnstake:
		if tx.Amount == 0 {
			return fmt.Errorf("%w: validator stake/unstake amount must be > 0", ErrInvalidTxPayload)
		}
	case TxEquivocationEvidence:
		ev := tx.Evidence
		if ev == nil || ev.Height == 0 || ev.GenesisHash.IsZero() {
			return fmt.Errorf("%w: nil evidence, zero genesis hash, or zero height", ErrInvalidEvidence)
		}
		if ev.VoteType != VoteTypePrevote && ev.VoteType != VoteTypeCommit {
			return fmt.Errorf("%w: invalid vote type %d", ErrInvalidEvidence, ev.VoteType)
		}
		if ev.BlockHashA == ev.BlockHashB {
			return fmt.Errorf("%w: conflicting block hashes must differ", ErrInvalidEvidence)
		}
		if ev.VoteA.ValidatorAddr != ev.VoteB.ValidatorAddr {
			return fmt.Errorf("%w: votes must belong to the same validator", ErrInvalidEvidence)
		}
		if ncrypto.AddressFromPublicKey(ev.OffenderPubKey) != ev.VoteA.ValidatorAddr {
			return fmt.Errorf("%w: offender pubkey does not match vote validator address", ErrInvalidEvidence)
		}
		if err := ncrypto.Verify(ev.OffenderPubKey, ContextBFTCommit, bftVoteSignBytes(ev.GenesisHash, ev.Height, ev.Round, ev.VoteType, ev.BlockHashA), ev.VoteA.Signature); err != nil {
			return fmt.Errorf("%w: vote A signature invalid: %v", ErrInvalidEvidence, err)
		}
		// Wire v8 (Tendermint with POL): voting for a different BlockHash in a
		// higher round after a valid POL unlock is legal. Equivocation requires
		// two conflicting votes at the EXACT SAME (GenesisHash, Height, Round, VoteType).
		if ev.RoundB != 0 && ev.RoundB != ev.Round {
			return fmt.Errorf("%w: cross-round votes (round %d vs %d) are not equivocation in Wire v8", ErrInvalidEvidence, ev.Round, ev.RoundB)
		}
		if err := ncrypto.Verify(ev.OffenderPubKey, ContextBFTCommit, bftVoteSignBytes(ev.GenesisHash, ev.Height, ev.Round, ev.VoteType, ev.BlockHashB), ev.VoteB.Signature); err != nil {
			return fmt.Errorf("%w: vote B signature invalid: %v", ErrInvalidEvidence, err)
		}
	default:
		return fmt.Errorf("%w: unknown tx type 0x%02x", ErrInvalidTxPayload, uint8(tx.Type))
	}
	return nil
}
