package ledger

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// BlockHeaderV11BaseLen excludes the optional ExamRoot and Round suffixes.
	BlockHeaderV11BaseLen = 380

	// ErrBodyCommitmentMismatch marks a body a relay could have altered.
	ErrBodyCommitmentMismatch = ncrypto.SentinelError("ledger: block body does not match header commitment")
	// ErrChainCommitmentMismatch marks disagreement with local pre-execution state.
	ErrChainCommitmentMismatch = ncrypto.SentinelError("ledger: header does not match local chain-state commitment")
)

// BlockHeaderV11 follows SPEC-003 §5.3 in wire order. This file is test-only
// until the Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
type BlockHeaderV11 struct {
	Height             uint64
	PrevHash           ncrypto.Hash
	Epoch              uint64
	TimestampUnix      int64
	TxRoot             ncrypto.Hash
	TxCount            uint32
	EvidenceHash       ncrypto.Hash
	LastCommitHash     ncrypto.Hash
	StateRoot          ncrypto.Hash
	HistoryRoot        ncrypto.Hash
	ValidatorsHash     ncrypto.Hash
	NextValidatorsHash ncrypto.Hash
	BaselineArchHash   ncrypto.Hash
	BaselineWeightRoot ncrypto.Hash
	Proposer           ncrypto.Address
	ExamRoot           ncrypto.Hash
	Round              uint32
}

// Encode appends only nonzero suffixes to the fixed 380-byte prefix.
func (h BlockHeaderV11) Encode() []byte {
	buf := make([]byte, 0, BlockHeaderV11BaseLen+32+5)
	buf = binary.BigEndian.AppendUint64(buf, h.Height)
	buf = append(buf, h.PrevHash[:]...)
	buf = binary.BigEndian.AppendUint64(buf, h.Epoch)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.TimestampUnix))
	buf = append(buf, h.TxRoot[:]...)
	buf = binary.BigEndian.AppendUint32(buf, h.TxCount)
	buf = append(buf, h.EvidenceHash[:]...)
	buf = append(buf, h.LastCommitHash[:]...)
	buf = append(buf, h.StateRoot[:]...)
	buf = append(buf, h.HistoryRoot[:]...)
	buf = append(buf, h.ValidatorsHash[:]...)
	buf = append(buf, h.NextValidatorsHash[:]...)
	buf = append(buf, h.BaselineArchHash[:]...)
	buf = append(buf, h.BaselineWeightRoot[:]...)
	buf = append(buf, h.Proposer[:]...)
	if !h.ExamRoot.IsZero() {
		buf = append(buf, h.ExamRoot[:]...)
	}
	if h.Round > 0 {
		buf = append(buf, 0xFF)
		buf = binary.BigEndian.AppendUint32(buf, h.Round)
	}
	return buf
}

// DecodeBlockHeaderV11 accepts exactly the four canonical layouts in §5.3.
func DecodeBlockHeaderV11(raw []byte) (BlockHeaderV11, error) {
	switch len(raw) {
	case 380, 385, 412, 417:
	default:
		return BlockHeaderV11{}, fmt.Errorf("%w: unexpected v11 header length %d", ErrInvalidBlock, len(raw))
	}
	var h BlockHeaderV11
	h.Height = binary.BigEndian.Uint64(raw[:8])
	copy(h.PrevHash[:], raw[8:40])
	h.Epoch = binary.BigEndian.Uint64(raw[40:48])
	h.TimestampUnix = int64(binary.BigEndian.Uint64(raw[48:56]))
	copy(h.TxRoot[:], raw[56:88])
	h.TxCount = binary.BigEndian.Uint32(raw[88:92])
	copy(h.EvidenceHash[:], raw[92:124])
	copy(h.LastCommitHash[:], raw[124:156])
	copy(h.StateRoot[:], raw[156:188])
	copy(h.HistoryRoot[:], raw[188:220])
	copy(h.ValidatorsHash[:], raw[220:252])
	copy(h.NextValidatorsHash[:], raw[252:284])
	copy(h.BaselineArchHash[:], raw[284:316])
	copy(h.BaselineWeightRoot[:], raw[316:348])
	copy(h.Proposer[:], raw[348:380])

	rest := raw[BlockHeaderV11BaseLen:]
	if len(rest) == 32 || len(rest) == 37 {
		copy(h.ExamRoot[:], rest[:32])
		if h.ExamRoot.IsZero() {
			return BlockHeaderV11{}, fmt.Errorf("%w: explicit zero ExamRoot", ErrInvalidBlock)
		}
		rest = rest[32:]
	}
	if len(rest) == 5 {
		if rest[0] != 0xFF {
			return BlockHeaderV11{}, fmt.Errorf("%w: invalid round marker 0x%02x", ErrInvalidBlock, rest[0])
		}
		h.Round = binary.BigEndian.Uint32(rest[1:])
		if h.Round == 0 {
			return BlockHeaderV11{}, fmt.Errorf("%w: explicit zero Round", ErrInvalidBlock)
		}
	}
	return h, nil
}

// Hash retains the v0 block-header domain, including for genesis (§3.8).
func (h BlockHeaderV11) Hash() ncrypto.Hash {
	return ncrypto.DomainHash(DomainBlockHeader, h.Encode())
}

// VerifyQuorumCertificateV11 checks the current committee against the v11
// header hash. LastCommit, in contrast, is checked against the previous set.
func VerifyQuorumCertificateV11(vs *ValidatorSet, genesisHash ncrypto.Hash, h BlockHeaderV11, qc *QuorumCertificate) error {
	if vs == nil || len(vs.Validators) == 0 {
		return ErrEmptyValidatorSet
	}
	return verifyQuorumCertificate(vs, genesisHash, h.Height, h.Round, h.Hash(), qc)
}

// ComputeTxRootV11 commits to the ordered, complete transaction encodings.
func ComputeTxRootV11(txs []*Tx) (ncrypto.Hash, error) {
	ids := make([]ncrypto.Hash, len(txs))
	for i, tx := range txs {
		if tx == nil {
			return ncrypto.Hash{}, fmt.Errorf("tx[%d]: %w", i, ErrNilTx)
		}
		id, err := tx.WTxID()
		if err != nil {
			return ncrypto.Hash{}, fmt.Errorf("tx[%d]: %w", i, err)
		}
		ids[i] = id
	}
	return ncrypto.ComputeMerkleRoot(ids), nil
}

// BlockBodyV11 contains the relay-supplied inputs to the commitment checks.
type BlockBodyV11 struct {
	Txs               []*Tx
	Evidence          []*EquivocationEvidence
	LastCommit        *QuorumCertificate
	ExamPayload       *BlockExamPayload
	NoExamCertificate []byte
}

// ExamSlotV11 is supplied by the caller only at H_exam + 1.
type ExamSlotV11 struct {
	Epoch           uint64
	FutureBlockHash ncrypto.Hash
	TechTestnet     bool
}

// VerifyBodyCommitmentsV11 checks relay-controlled data in SPEC-003 §4.5.8 #3
// order. LastCommit signatures and quorum are checked separately.
func VerifyBodyCommitmentsV11(h BlockHeaderV11, body BlockBodyV11, examSlot *ExamSlotV11) error {
	if len(body.Txs) != int(h.TxCount) {
		return fmt.Errorf("%w: %w: TxCount %d, got %d transactions", ErrInvalidBlock, ErrBodyCommitmentMismatch, h.TxCount, len(body.Txs))
	}
	root, err := ComputeTxRootV11(body.Txs)
	if err != nil {
		return fmt.Errorf("%w: %w: TxRoot: %w", ErrInvalidBlock, ErrBodyCommitmentMismatch, err)
	}
	if root != h.TxRoot {
		return fmt.Errorf("%w: %w: TxRoot mismatch", ErrInvalidBlock, ErrBodyCommitmentMismatch)
	}
	for i, ev := range body.Evidence {
		if ev == nil {
			return fmt.Errorf("%w: %w: nil evidence at index %d", ErrInvalidBlock, ErrBodyCommitmentMismatch, i)
		}
	}
	if ComputeEvidenceRootV11(body.Evidence) != h.EvidenceHash {
		return fmt.Errorf("%w: %w: EvidenceHash mismatch", ErrInvalidBlock, ErrBodyCommitmentMismatch)
	}
	if ComputeLastCommitHashV11(body.LastCommit) != h.LastCommitHash {
		return fmt.Errorf("%w: %w: LastCommitHash mismatch", ErrInvalidBlock, ErrBodyCommitmentMismatch)
	}
	if len(body.NoExamCertificate) > 0 {
		root, err := NoExamRootV11(body.NoExamCertificate)
		if examSlot == nil || !examSlot.TechTestnet || body.ExamPayload != nil || err != nil || root.IsZero() || root != h.ExamRoot {
			return fmt.Errorf("%w: %w: no-exam branch", ErrInvalidBlock, ErrBodyCommitmentMismatch)
		}
		return nil
	}
	if examSlot == nil {
		if body.ExamPayload != nil {
			return fmt.Errorf("%w: %w: unexpected ExamPayload", ErrInvalidBlock, ErrBodyCommitmentMismatch)
		}
		// ExamRoot may persist in the header through H_final.
		return nil
	}
	if body.ExamPayload == nil {
		return fmt.Errorf("%w: %w: missing ExamPayload", ErrInvalidBlock, ErrBodyCommitmentMismatch)
	}
	examRoot, err := body.ExamPayload.CanonicalExamRootV11(examSlot.Epoch, examSlot.FutureBlockHash)
	if err != nil {
		return fmt.Errorf("%w: %w: ExamRoot: %w", ErrInvalidBlock, ErrBodyCommitmentMismatch, err)
	}
	if examRoot != h.ExamRoot {
		return fmt.Errorf("%w: %w: ExamRoot mismatch", ErrInvalidBlock, ErrBodyCommitmentMismatch)
	}
	return nil
}

// VerifyChainCommitmentsV11 checks the history and BFT committee before
// executing H. History contains headers [0,H). Genesis anchors V_0 twice.
func VerifyChainCommitmentsV11(h BlockHeaderV11, history *ncrypto.HistoryMMR, com *CommitteeStateV11) error {
	if history == nil {
		return fmt.Errorf("%w: %w: history Count=<nil>, Height=%d", ErrInvalidBlock, ErrChainCommitmentMismatch, h.Height)
	}
	if history.Count() != h.Height {
		return fmt.Errorf("%w: %w: history Count=%d, Height=%d", ErrInvalidBlock, ErrChainCommitmentMismatch, history.Count(), h.Height)
	}
	if history.Root() != h.HistoryRoot {
		return fmt.Errorf("%w: %w: HistoryRoot mismatch", ErrInvalidBlock, ErrChainCommitmentMismatch)
	}
	if com == nil || com.Validators == nil || com.NextValidators == nil {
		return fmt.Errorf("%w: %w: missing committee or validator set", ErrInvalidBlock, ErrChainCommitmentMismatch)
	}
	var tip uint64
	if h.Height > 0 {
		tip = h.Height - 1
	}
	if com.Tip != tip {
		return fmt.Errorf("%w: %w: committee Tip=%d, want %d", ErrInvalidBlock, ErrChainCommitmentMismatch, com.Tip, tip)
	}
	current := com.Validators.Hash()
	if h.ValidatorsHash != current {
		return fmt.Errorf("%w: %w: ValidatorsHash mismatch", ErrInvalidBlock, ErrChainCommitmentMismatch)
	}
	next := current
	if h.Height > 0 {
		next = com.NextValidators.Hash()
	}
	if h.NextValidatorsHash != next {
		return fmt.Errorf("%w: %w: NextValidatorsHash mismatch", ErrInvalidBlock, ErrChainCommitmentMismatch)
	}
	return nil
}

// ValidateLastCommitForHeaderV11 binds the explicit inputs of item 11 to
// the previous header before checking votes (§4.5.8 #2).
func ValidateLastCommitForHeaderV11(h, prev BlockHeaderV11, genesisHash ncrypto.Hash, vPrev *ValidatorSet, lc *QuorumCertificate) error {
	if h.Height == 0 {
		return ValidateLastCommitV11(0, h.PrevHash, 0, genesisHash, vPrev, lc)
	}
	if prev.Height != h.Height-1 || prev.Hash() != h.PrevHash {
		return fmt.Errorf("%w: %w: previous header does not link to height %d", ErrInvalidLastCommit, ErrChainLinkBroken, h.Height)
	}
	return ValidateLastCommitV11(h.Height, h.PrevHash, prev.Round, genesisHash, vPrev, lc)
}
