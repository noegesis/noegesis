package ledger

import (
	"bytes"
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// DomainEquivocationEvidenceV1 is the Wire v11 domain-separation tag for
// full-field BFT equivocation evidence leaf commitments (`Header.EvidenceHash`
// leaves; SPEC-003 §3.6 & §4.5.8). Distinct from Wire v10
// `DomainEquivocationEvidence` (`EquivocationEvidence.Hash()`).
const DomainEquivocationEvidenceV1 = "noegesis/v1/equivocation-evidence"

// EvidenceValidationModeV11 selects the calling context for shared Wire v11
// evidence validation (SPEC-003 §3.6 check #2).
type EvidenceValidationModeV11 uint8

const (
	// EvidenceValidatePool validates evidence for admission into the
	// independent EvidencePool (currentHeight = tip + 1; accepts Height <= tip + 1).
	EvidenceValidatePool EvidenceValidationModeV11 = iota
	// EvidenceValidateBlock validates evidence included in a block being
	// executed at blockHeight (currentHeight = blockHeight; accepts Height <= blockHeight).
	EvidenceValidateBlock
)

// HashV11 computes the Wire v11 full-field 32-byte evidence digest committed
// inside BlockHeader.EvidenceHash (SPEC-003 §3.6 & §4.5.8).
//
// Unlike Wire v10 EquivocationEvidence.Hash(), HashV11 serializes all 12
// fields in strict normative order — explicitly including BOTH
// VoteA.ValidatorAddr and VoteB.ValidatorAddr — under domain
// DomainEquivocationEvidenceV1 via DomainHashFields.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05 / item 22);
// Wire v10 EquivocationEvidence.Hash() and ComputeEvidenceRoot remain unchanged.
func (ev *EquivocationEvidence) HashV11() ncrypto.Hash {
	if ev == nil {
		return ncrypto.Hash{}
	}
	var hBuf [8]byte
	var rBuf [4]byte
	var rBBuf [4]byte
	binary.BigEndian.PutUint64(hBuf[:], ev.Height)
	binary.BigEndian.PutUint32(rBuf[:], ev.Round)
	binary.BigEndian.PutUint32(rBBuf[:], ev.RoundB)
	return ncrypto.DomainHashFields(
		DomainEquivocationEvidenceV1,
		ev.GenesisHash[:],
		hBuf[:],
		rBuf[:],
		rBBuf[:],
		[]byte{byte(ev.VoteType)},
		ev.BlockHashA[:],
		ev.BlockHashB[:],
		ev.OffenderPubKey,
		ev.VoteA.ValidatorAddr[:],
		ev.VoteA.Signature,
		ev.VoteB.ValidatorAddr[:],
		ev.VoteB.Signature,
	)
}

// ComputeEvidenceRootV11 computes the Wire v11 binary SHA-256 Merkle root of
// Block.Evidence over [ev.HashV11() ...] using RFC 6962 domain separation
// (SPEC-003 §3.6 & §4.5.8). An empty slice returns DomainMerkleEmpty.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05 / item 22).
func ComputeEvidenceRootV11(evs []*EquivocationEvidence) ncrypto.Hash {
	if len(evs) == 0 {
		return ncrypto.ComputeMerkleRoot(nil)
	}
	leaves := make([]ncrypto.Hash, len(evs))
	for i, ev := range evs {
		leaves[i] = ev.HashV11()
	}
	return ncrypto.ComputeMerkleRoot(leaves)
}

func verifyBFTVoteSigV11(pubKey []byte, msg, sig []byte, verifyCalls *int) error {
	if verifyCalls != nil {
		*verifyCalls++
	}
	return ncrypto.Verify(pubKey, ContextBFTCommit, msg, sig)
}

// validatorSetAtHeightV11 returns the governing historical validator set for
// height h without consulting or mutating current stake tables. For h == tip+1
// (the height currently deciding the next block), c.validators is V_{tip+1};
// for 1 <= h <= tip, c.validatorSetAtHeight[h] holds the retained snapshot
// (at least Schedule.EpochDuration() heights behind tip; SPEC-003 §3.6 & §4.5.1 #4).
func (c *Chain) validatorSetAtHeightV11(h uint64) *ValidatorSet {
	if h == 0 {
		return nil
	}
	tip := c.Height()
	if h == tip+1 {
		return c.validators
	}
	if h <= tip {
		return c.validatorSetAtHeight[h]
	}
	return nil
}

// ValidateEvidenceV11 validates a BFT equivocation proof according to Wire v11
// rules (SPEC-003 §3.6 checks 1–7), shared by EvidencePool admission
// (EvidenceValidatePool) and in-block consensus execution (EvidenceValidateBlock).
//
// Checks execute in strict normative order 1 -> 7, returning the first failure:
//  1. GenesisHash == Block[0].Hash()
//  2. Height > 0, Height <= currentHeight (pool: tip+1; block: blockHeight),
//     and currentHeight - Height < Schedule.EpochDuration()
//  3. RoundB == Round (no RoundB == 0 alias), Round <= MaxBFTRound,
//     BlockHashA != BlockHashB, VoteA.ValidatorAddr == VoteB.ValidatorAddr ==
//     AddressFromPublicKey(OffenderPubKey)
//  4. VoteType is VoteTypePrevote (1) or VoteTypeCommit (2)
//  5. Offender belonged to ValidatorSetAtHeight[Height] with matching PubKey
//  6. Both VoteA and VoteB pass ML-DSA-65 verification under ContextBFTCommit
//     over bftVoteSignBytes
//  7. (Offender, Height) has not already been executed in SlashedEquivocations
//
// All cheap structural/state checks (1–5) complete before any ML-DSA-65
// verification (6). Validity depends exclusively on the evidence itself,
// ValidatorSetAtHeight[Height], age, and deduplication — NEVER on current
// validator stake or balances (ErrNothingToSlash is not a validity error in v11).
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 05 / item 22);
// Wire v10 SubmitEvidence and applyEvidence remain unchanged.
func (c *Chain) ValidateEvidenceV11(ev *EquivocationEvidence, mode EvidenceValidationModeV11, blockHeight uint64) error {
	return c.validateEvidenceV11Counted(ev, mode, blockHeight, nil)
}

func (c *Chain) validateEvidenceV11Counted(ev *EquivocationEvidence, mode EvidenceValidationModeV11, blockHeight uint64, verifyCalls *int) error {
	if c == nil || ev == nil || c.BlockCount() == 0 {
		return fmt.Errorf("%w: nil chain or evidence", ErrInvalidEvidence)
	}

	var currentHeight uint64
	switch mode {
	case EvidenceValidatePool:
		currentHeight = c.Height() + 1
	case EvidenceValidateBlock:
		currentHeight = blockHeight
	default:
		return fmt.Errorf("%w: unknown evidence validation mode %d", ErrInvalidEvidence, mode)
	}

	return validateEvidenceAgainstStateV11(ev, currentHeight, c.GenesisHash(), c.schedule.EpochDuration(), c.validatorSetAtHeightV11(ev.Height), c.slashedEquivocations, verifyCalls)
}

func validateEvidenceAgainstStateV11(ev *EquivocationEvidence, currentHeight uint64, genHash ncrypto.Hash, epDur uint64, vsAtH *ValidatorSet, slashed map[string]bool, verifyCalls *int) error {
	// 1. GenesisHash == Block[0].Hash()
	if ev.GenesisHash.IsZero() || ev.GenesisHash != genHash {
		return fmt.Errorf("%w: evidence genesis %s != chain genesis %s", ErrInvalidEvidence, ev.GenesisHash.Short(), genHash.Short())
	}

	// 2. Height > 0, Height <= currentHeight, and strict age bound currentHeight - Height < EpochDuration
	if ev.Height == 0 {
		return fmt.Errorf("%w: evidence height must be > 0", ErrInvalidEvidence)
	}
	if ev.Height > currentHeight {
		return fmt.Errorf("%w: evidence height %d exceeds current height %d", ErrStaleEvidence, ev.Height, currentHeight)
	}
	if epDur == 0 || currentHeight-ev.Height >= epDur {
		return fmt.Errorf("%w: evidence age %d >= 1-epoch slashing window %d", ErrStaleEvidence, currentHeight-ev.Height, epDur)
	}

	// 3. Canonical unique encoding (strict RoundB == Round, Round <= MaxBFTRound,
	//    distinct block hashes, matching validator addresses and offender pubkey)
	if ev.RoundB != ev.Round {
		return fmt.Errorf("%w: RoundB %d != Round %d (no RoundB==0 alias in Wire v11)", ErrInvalidEvidence, ev.RoundB, ev.Round)
	}
	if ev.Round > MaxBFTRound {
		return fmt.Errorf("%w: evidence round %d exceeds MaxBFTRound %d", ErrInvalidEvidence, ev.Round, MaxBFTRound)
	}
	if ev.BlockHashA == ev.BlockHashB {
		return fmt.Errorf("%w: conflicting block hashes must differ", ErrInvalidEvidence)
	}
	if ev.VoteA.ValidatorAddr != ev.VoteB.ValidatorAddr {
		return fmt.Errorf("%w: votes must belong to the same validator", ErrInvalidEvidence)
	}
	if len(ev.OffenderPubKey) == 0 || ncrypto.AddressFromPublicKey(ev.OffenderPubKey) != ev.VoteA.ValidatorAddr {
		return fmt.Errorf("%w: offender pubkey does not match vote validator address", ErrInvalidEvidence)
	}

	// 4. VoteType is VoteTypePrevote (1) or VoteTypeCommit (2)
	if ev.VoteType != VoteTypePrevote && ev.VoteType != VoteTypeCommit {
		return fmt.Errorf("%w: invalid vote type %d", ErrInvalidEvidence, ev.VoteType)
	}

	// 5. Offender belonged to ValidatorSetAtHeight[Height] with matching PubKey
	offender := ev.VoteA.ValidatorAddr
	if vsAtH == nil || !vsAtH.HasValidator(offender) || !bytes.Equal(vsAtH.byAddr[offender].PubKey, ev.OffenderPubKey) {
		return fmt.Errorf("%w: offender %s was not a committee validator with matching pubkey at height %d", ErrUnknownValidator, offender.Short(), ev.Height)
	}

	// 6. Both ML-DSA-65 signatures verify under ContextBFTCommit over bftVoteSignBytes
	msgA := bftVoteSignBytes(ev.GenesisHash, ev.Height, ev.Round, ev.VoteType, ev.BlockHashA)
	if err := verifyBFTVoteSigV11(ev.OffenderPubKey, msgA, ev.VoteA.Signature, verifyCalls); err != nil {
		return fmt.Errorf("%w: vote A signature invalid: %v", ErrInvalidEvidence, err)
	}
	msgB := bftVoteSignBytes(ev.GenesisHash, ev.Height, ev.Round, ev.VoteType, ev.BlockHashB)
	if err := verifyBFTVoteSigV11(ev.OffenderPubKey, msgB, ev.VoteB.Signature, verifyCalls); err != nil {
		return fmt.Errorf("%w: vote B signature invalid: %v", ErrInvalidEvidence, err)
	}

	// 7. Deduplication: (Offender, Height) has not already been executed in SlashedEquivocations
	if slashed[ev.Key().canonicalKey()] {
		return fmt.Errorf("%w: offender %s height %d", ErrDuplicateEvidence, offender.Short(), ev.Height)
	}

	return nil
}
