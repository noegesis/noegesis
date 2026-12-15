package ledger

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	maxUint32V11 = uint64(^uint32(0))
	maxIntV11    = uint64(^uint(0) >> 1)
)

// DomainWTxIDV1 is the Wire v11 domain-separation tag for full injective
// canonical transaction commitments (`Header.TxRoot` leaves; SPEC-003 §4.5.8).
// Distinct from Wire v10 `DomainTx` (`Tx.ID()`) and `p2p`'s `WireFrameHash`.
const DomainWTxIDV1 = "noegesis/v1/wtxid"

func addCheckedU64(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	return sum, carry == 0
}

func appendLenBytesV11(buf []byte, b []byte) ([]byte, error) {
	if uint64(len(b)) > maxUint32V11 {
		return nil, fmt.Errorf("%w: byte slice length %d exceeds uint32", ErrInvalidTxPayload, len(b))
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
	buf = append(buf, b...)
	return buf, nil
}

// CanonicalTxBytes produces the full injective deterministic big-endian
// serialization of the ENTIRE Tx struct regardless of tx.Type (SPEC-003 §4.5.8
// item 1). Every scalar field is unconditionally encoded and every optional
// pointer carries an explicit 1-byte presence tag (0x00 = nil, 0x01 = non-nil).
//
// Any unencodable payload (for example, an invalid Reveal.Brain, leading UTF-8
// BOM, or count/length overflow) returns an error wrapping ErrInvalidTxPayload.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 02 / item 22);
// Wire v10 Tx.ID(), VerifyTx, and block TxRoot remain unchanged.
func CanonicalTxBytes(tx *Tx) ([]byte, error) {
	if tx == nil {
		return nil, ErrNilTx
	}

	// Pre-encode optional Reveal.Brain first so encoding failures return cleanly
	// without partial work and the exact byte length is known up front.
	var brainBytes []byte
	if tx.Reveal != nil && tx.Reveal.Brain != nil {
		var err error
		brainBytes, err = evalvm.CanonicalNOEv2Bytes(tx.Reveal.Brain)
		if err != nil {
			return nil, fmt.Errorf("%w: canonical brain encode: %v", ErrInvalidTxPayload, err)
		}
		if uint64(len(brainBytes)) > maxUint32V11 {
			return nil, fmt.Errorf("%w: canonical brain length %d exceeds uint32", ErrInvalidTxPayload, len(brainBytes))
		}
	}

	// Compute exact checked output size matching SPEC-003 §4.5.8 T(tx).
	total := uint64(1 + 32 + 4 + 8 + 8 + 4 + 32 + 8 + 8 + 4)
	var ok bool
	if uint64(len(tx.SenderPubKey)) > maxUint32V11 || uint64(len(tx.Signature)) > maxUint32V11 {
		return nil, fmt.Errorf("%w: tx envelope slice exceeds uint32", ErrInvalidTxPayload)
	}
	if total, ok = addCheckedU64(total, uint64(len(tx.SenderPubKey))); !ok {
		return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
	}
	if total, ok = addCheckedU64(total, uint64(len(tx.Signature))); !ok {
		return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
	}

	if tx.Commitment == nil {
		if total, ok = addCheckedU64(total, 1); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
	} else {
		c := tx.Commitment
		if uint64(len(c.MinerPubKey)) > maxUint32V11 || uint64(len(c.Signature)) > maxUint32V11 {
			return nil, fmt.Errorf("%w: commitment slice exceeds uint32", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, 1+32+4+4+8+8+32+4); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, uint64(len(c.MinerPubKey))); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, uint64(len(c.Signature))); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
	}

	if tx.GenesisTicket == nil {
		if total, ok = addCheckedU64(total, 1); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
	} else {
		if total, ok = addCheckedU64(total, 1+32+8+4+32+8); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
	}

	if tx.Reveal == nil {
		if total, ok = addCheckedU64(total, 1); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
	} else {
		r := tx.Reveal
		if uint64(len(r.MinerPubKey)) > maxUint32V11 ||
			uint64(len(r.ClaimedSteps)) > maxUint32V11 ||
			uint64(len(r.Signature)) > maxUint32V11 {
			return nil, fmt.Errorf("%w: reveal slice exceeds uint32", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, 1+32+4+4+8+ncrypto.NonceSize+8+8+32+4+4); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, uint64(len(r.MinerPubKey))); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
		hi, stepBytes := bits.Mul64(uint64(len(r.ClaimedSteps)), uint64(len(ncrypto.Hash{})))
		if hi != 0 {
			return nil, fmt.Errorf("%w: reveal claimed steps byte length overflow", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, stepBytes); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
		if total, ok = addCheckedU64(total, uint64(len(r.Signature))); !ok {
			return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
		}
		if r.Brain == nil {
			if total, ok = addCheckedU64(total, 1); !ok {
				return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
			}
		} else {
			if total, ok = addCheckedU64(total, 1+4); !ok {
				return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
			}
			if total, ok = addCheckedU64(total, uint64(len(brainBytes))); !ok {
				return nil, fmt.Errorf("%w: tx byte length overflow", ErrInvalidTxPayload)
			}
		}
	}

	if total > maxIntV11 {
		return nil, fmt.Errorf("%w: tx byte length exceeds int", ErrInvalidTxPayload)
	}

	buf := make([]byte, 0, int(total))
	var err error
	buf = append(buf, byte(tx.Type))
	buf = append(buf, tx.Sender[:]...)
	if buf, err = appendLenBytesV11(buf, tx.SenderPubKey); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, tx.Nonce)
	buf = binary.BigEndian.AppendUint64(buf, tx.Fee)
	if buf, err = appendLenBytesV11(buf, tx.Signature); err != nil {
		return nil, err
	}
	buf = append(buf, tx.To[:]...)
	buf = binary.BigEndian.AppendUint64(buf, tx.Amount)

	// optCommitment(tx.Commitment)
	if tx.Commitment == nil {
		buf = append(buf, 0x00)
	} else {
		c := tx.Commitment
		buf = append(buf, 0x01)
		buf = append(buf, c.MinerAddr[:]...)
		if buf, err = appendLenBytesV11(buf, c.MinerPubKey); err != nil {
			return nil, err
		}
		buf = binary.BigEndian.AppendUint32(buf, c.Tier)
		buf = binary.BigEndian.AppendUint64(buf, c.Epoch)
		buf = binary.BigEndian.AppendUint64(buf, c.Bond)
		buf = append(buf, c.Commitment[:]...)
		if buf, err = appendLenBytesV11(buf, c.Signature); err != nil {
			return nil, err
		}
	}

	// optGenesisTicket(tx.GenesisTicket)
	if tx.GenesisTicket == nil {
		buf = append(buf, 0x00)
	} else {
		g := tx.GenesisTicket
		buf = append(buf, 0x01)
		buf = append(buf, g.MinerAddr[:]...)
		buf = binary.BigEndian.AppendUint64(buf, g.Epoch)
		buf = binary.BigEndian.AppendUint32(buf, g.Tier)
		buf = append(buf, g.CommitHash[:]...)
		buf = binary.BigEndian.AppendUint64(buf, g.PowNonce)
	}

	// optReveal(tx.Reveal)
	if tx.Reveal == nil {
		buf = append(buf, 0x00)
	} else {
		r := tx.Reveal
		buf = append(buf, 0x01)
		buf = append(buf, r.MinerAddr[:]...)
		if buf, err = appendLenBytesV11(buf, r.MinerPubKey); err != nil {
			return nil, err
		}
		buf = binary.BigEndian.AppendUint32(buf, r.Tier)
		buf = binary.BigEndian.AppendUint64(buf, r.Epoch)
		buf = append(buf, r.Nonce[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(r.ClaimedCanaryLoss))
		buf = binary.BigEndian.AppendUint64(buf, uint64(r.ClaimedFullLoss))
		buf = append(buf, r.ClaimedTraceRoot[:]...)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(r.ClaimedSteps)))
		for _, step := range r.ClaimedSteps {
			buf = append(buf, step[:]...)
		}
		if buf, err = appendLenBytesV11(buf, r.Signature); err != nil {
			return nil, err
		}
		if r.Brain == nil {
			buf = append(buf, 0x00)
		} else {
			buf = append(buf, 0x01)
			if buf, err = appendLenBytesV11(buf, brainBytes); err != nil {
				return nil, err
			}
		}
	}

	buf = binary.BigEndian.AppendUint64(buf, tx.ChallengeEpoch)
	buf = binary.BigEndian.AppendUint32(buf, tx.ChallengeTier)
	return buf, nil
}

// WTxID computes the Wire v11 full injective transaction commitment
// `DomainHash("noegesis/v1/wtxid", CanonicalTxBytes(tx))` (SPEC-003 §4.5.8).
//
// Test-only until Wire v11 cutover (plan item 22); Tx.ID() remains unchanged.
func (tx *Tx) WTxID() (ncrypto.Hash, error) {
	raw, err := CanonicalTxBytes(tx)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	return ncrypto.DomainHash(DomainWTxIDV1, raw), nil
}
