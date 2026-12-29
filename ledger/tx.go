// Package ledger implements Noegesis's Fast Layer post-quantum minimalist
// blockchain (FIPS 204 ML-DSA-65 + SHA-256), providing fast micropayments,
// replay-protected transaction ordering, canonical block-height epoch clocks,
// and causal future-blockhash exam seeding for the Slow Layer evolutionary engine.
package ledger

import (
	"encoding/binary"
	"fmt"
	"sync"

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
	TxTransfer         TxType = 0x01 // Fast-layer NOE micropayment (50% proposer fee / 50% burn)
	TxCommit           TxType = 0x02 // Stage 1 blind commitment anchor (H <= H_commit)
	TxReveal           TxType = 0x03 // Stage 3 open-source brain reveal (H_exam < H <= H_reveal)
	TxChallenge        TxType = 0x04 // Stage 6 O(log T) bisection fraud challenge (H_reveal < H <= H_final)
	TxBootstrapCommit  TxType = 0x05 // Zero-premine Genesis micro-PoW blind commitment (bounded free-entry slot)
	TxValidatorStake   TxType = 0x06 // Permissionless BFT validator stake registration / top-up
	TxValidatorUnstake TxType = 0x07 // Permissionless BFT validator unstake / committee exit (enters unbonding)
	// 0x08 (legacy TxEquivocationEvidence) removed in Wire v9; evidence moved to Block.Evidence + EvidencePool.
)

// DefaultBootstrapDifficultyBits is the default leading-zero SHA-256 bit target
// for anti-Sybil GenesisTicket micro-PoW during zero-premine chain launch.
const DefaultBootstrapDifficultyBits uint8 = protocol.DefaultBootstrapDifficultyBits

// MinValidatorStakeNoets is the minimum bonded NOE (100 NOE) required to enter
// or remain inside the Fast Layer post-quantum BFT validator committee.
const MinValidatorStakeNoets uint64 = protocol.MinValidatorStakeNoets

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
	ErrFreeSlotBanned           = ncrypto.SentinelError("ledger: address is in free-slot fraud cooldown")
	ErrMempoolFull              = ncrypto.SentinelError("ledger: mempool capacity exceeded")
	ErrSenderMempoolFull        = ncrypto.SentinelError("ledger: per-sender mempool limit exceeded")
	ErrFeeTooLow                = ncrypto.SentinelError("ledger: transaction fee below mempool minimum")
	ErrReplacementUnderpriced   = ncrypto.SentinelError("ledger: replacement transaction fee bump below RBF minimum")
	ErrBlockTooLarge            = ncrypto.SentinelError("ledger: block exceeds maximum transaction count or byte size")
)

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

// txIDComputeMetrics counts actual (*Tx).ID() hash executions at the real
// execution point (strictly non-consensus diagnostic telemetry, Round-9 P1 #5).
var txIDComputeMetrics struct {
	mu    sync.Mutex
	calls uint64
}

func txIDComputeCount() uint64 {
	txIDComputeMetrics.mu.Lock()
	n := txIDComputeMetrics.calls
	txIDComputeMetrics.mu.Unlock()
	return n
}

// ID returns the canonical 32-byte SHA-256 transaction hash.
func (tx *Tx) ID() ncrypto.Hash {
	txIDComputeMetrics.mu.Lock()
	txIDComputeMetrics.calls++
	txIDComputeMetrics.mu.Unlock()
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

// VerifyTx validates the outer ML-DSA-65 transaction signature and inner payload integrity.
func VerifyTx(tx *Tx) error {
	return VerifyTxV11(tx)
}

func VerifyTxV10(tx *Tx) error {
	return verifyTx(tx, protocol.VerifyRevealSignatureV10)
}

func verifyTx(tx *Tx, verifyReveal func(*protocol.RevealSubmission) error) error {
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
		if err := verifyReveal(tx.Reveal); err != nil {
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
	default:
		return fmt.Errorf("%w: unknown tx type 0x%02x", ErrInvalidTxPayload, uint8(tx.Type))
	}
	return nil
}
