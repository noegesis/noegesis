package ledger

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// checkUnusedTxFieldsV11 enforces the normative Wire v11 stateless unused-field
// zero/nil rule (SPEC-003 §4.1 Cutover Changelog #4, §4.5.8 #1 R4) across all
// 7 transaction types.
//
// Common envelope fields (Type, Sender, SenderPubKey, Nonce, Fee, Signature)
// are outside this check. Unused fields are checked in normative table column
// order (To, Amount, Commitment, GenesisTicket, Reveal, ChallengeEpoch,
// ChallengeTier), returning on the first violation. Non-nil pointers pointing
// to zero-valued structs are rejected as non-zero, matching CanonicalTxBytes
// presence-tag semantics (Plan item 02).
func checkUnusedTxFieldsV11(tx *Tx) error {
	if tx == nil {
		return ErrNilTx
	}

	var (
		allowTo             bool
		allowAmount         bool
		allowCommitment     bool
		allowGenesisTicket  bool
		allowReveal         bool
		allowChallengeEpoch bool
		allowChallengeTier  bool
	)

	switch tx.Type {
	case TxTransfer:
		allowTo, allowAmount = true, true
	case TxCommit:
		allowCommitment = true
	case TxReveal:
		allowReveal = true
	case TxChallenge:
		allowChallengeEpoch, allowChallengeTier = true, true
	case TxBootstrapCommit:
		allowCommitment, allowGenesisTicket = true, true
	case TxValidatorStake:
		allowAmount = true
	case TxValidatorUnstake:
		allowAmount = true
	default:
		return fmt.Errorf("%w: unknown tx type 0x%02x", ErrInvalidTxPayload, uint8(tx.Type))
	}

	if !allowTo && tx.To != (ncrypto.Address{}) {
		return fmt.Errorf("%w: tx type %s: unused field To must be zero", ErrInvalidTxPayload, tx.Type)
	}
	if !allowAmount && tx.Amount != 0 {
		return fmt.Errorf("%w: tx type %s: unused field Amount must be zero", ErrInvalidTxPayload, tx.Type)
	}
	if !allowCommitment && tx.Commitment != nil {
		return fmt.Errorf("%w: tx type %s: unused field Commitment must be zero", ErrInvalidTxPayload, tx.Type)
	}
	if !allowGenesisTicket && tx.GenesisTicket != nil {
		return fmt.Errorf("%w: tx type %s: unused field GenesisTicket must be zero", ErrInvalidTxPayload, tx.Type)
	}
	if !allowReveal && tx.Reveal != nil {
		return fmt.Errorf("%w: tx type %s: unused field Reveal must be zero", ErrInvalidTxPayload, tx.Type)
	}
	if !allowChallengeEpoch && tx.ChallengeEpoch != 0 {
		return fmt.Errorf("%w: tx type %s: unused field ChallengeEpoch must be zero", ErrInvalidTxPayload, tx.Type)
	}
	if !allowChallengeTier && tx.ChallengeTier != 0 {
		return fmt.Errorf("%w: tx type %s: unused field ChallengeTier must be zero", ErrInvalidTxPayload, tx.Type)
	}
	return nil
}

// VerifyTxV11 performs complete Wire v11 stateless transaction validation
// (SPEC-003 §4.1 #4, §4.5.8 #1 R4; docs/WIRE-V11-PLAN.md item 04), executing
// cheap structural and canonical-encoding checks strictly before cryptography:
//  1. tx == nil -> ErrNilTx;
//  2. checkUnusedTxFieldsV11(tx) -> unknown type or non-zero/non-nil unused field -> ErrInvalidTxPayload;
//  3. CanonicalTxBytes(tx) -> unencodable payload (e.g., invalid UTF-8 / BOM in Reveal.Brain) -> ErrInvalidTxPayload;
//  4. Shared sender and used-field checks, with Wire v11 reveal verification (§4.5.9).
//
// Test-only (plus BondingStateV11.ExecuteBlock) until Wire v11 cutover (item 22);
// Wire v10 VerifyTx, Tx.ID(), mempool, chain.go, and goldens remain unchanged.
func VerifyTxV11(tx *Tx) error {
	if tx == nil {
		return ErrNilTx
	}
	if err := checkUnusedTxFieldsV11(tx); err != nil {
		return err
	}
	if _, err := CanonicalTxBytes(tx); err != nil {
		return err
	}
	return verifyTx(tx, protocol.VerifyRevealSignatureV11)
}
