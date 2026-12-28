package ledger

import (
	"bytes"
	"encoding/binary"
	"slices"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// SPEC-003 §3.9.1. Keep the v11 transaction structure and type switch closed.
const (
	TxAvailabilityAttest  TxType = 0x08
	ErrInvalidAttestation        = ncrypto.SentinelError("ledger: invalid availability attestation")
	ErrWeightsPending            = ncrypto.SentinelError("ledger: verified candidate weights unavailable")
	ErrEvaluationPending         = ncrypto.SentinelError("ledger: local evaluation unavailable")
)

type AvailabilityAttest struct {
	Epoch      uint64
	Candidates []ncrypto.Hash
}

type AttestationTxV12 struct {
	Envelope Tx
	Attest   *AvailabilityAttest
}

func (a *AvailabilityAttest) encode(max uint32) ([]byte, error) {
	if a == nil || a.Epoch == 0 || len(a.Candidates) == 0 || uint64(len(a.Candidates)) > uint64(max) || uint64(len(a.Candidates)) > (MaxBlockTxBytes-13)/32 {
		return nil, ErrInvalidAttestation
	}
	b := binary.BigEndian.AppendUint64([]byte{1}, a.Epoch)
	b = binary.BigEndian.AppendUint32(b, uint32(len(a.Candidates)))
	for i, k := range a.Candidates {
		if i > 0 && bytes.Compare(a.Candidates[i-1][:], k[:]) >= 0 {
			return nil, ErrInvalidAttestation
		}
		b = append(b, k[:]...)
	}
	return b, nil
}

func (tx *AttestationTxV12) EstimateBytes(max uint32) (uint64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	e := &tx.Envelope
	if e.Type != TxAvailabilityAttest || e.To != (ncrypto.Address{}) || e.Amount != 0 || e.Commitment != nil ||
		e.GenesisTicket != nil || e.Reveal != nil || e.ChallengeEpoch != 0 || e.ChallengeTier != 0 ||
		len(e.SenderPubKey) != ncrypto.PublicKeySize || len(e.Signature) > ncrypto.SignatureSize {
		return 0, ErrInvalidTxPayload
	}
	if tx.Attest == nil || len(tx.Attest.Candidates) == 0 || uint64(len(tx.Attest.Candidates)) > uint64(max) {
		return 0, ErrInvalidAttestation
	}
	n, err := EstimateTxBytesV11(e)
	if err != nil {
		return 0, err
	}
	n += 13 + 32*uint64(len(tx.Attest.Candidates))
	if n > MaxBlockTxBytes {
		return 0, ErrBlockTooLarge
	}
	return n, nil
}

func (tx *AttestationTxV12) signBytes(max uint32) ([]byte, error) {
	if _, err := tx.EstimateBytes(max); err != nil {
		return nil, err
	}
	opt, err := tx.Attest.encode(max)
	if err != nil {
		return nil, err
	}
	hash := ncrypto.DomainHash("noegesis/v1/tx-avail-attest", opt[1:])
	e := &tx.Envelope
	b := append([]byte(DomainTx), 0, byte(TxAvailabilityAttest))
	b = append(b, e.Sender[:]...)
	b = binary.BigEndian.AppendUint64(b, e.Nonce)
	b = binary.BigEndian.AppendUint64(b, e.Fee)
	return append(b, hash[:]...), nil
}

func (tx *AttestationTxV12) Verify(max uint32) error {
	b, err := tx.signBytes(max)
	if err != nil {
		return err
	}
	e := &tx.Envelope
	if ncrypto.AddressFromPublicKey(e.SenderPubKey) != e.Sender {
		return ncrypto.ErrAddressMismatch
	}
	return ncrypto.Verify(e.SenderPubKey, ContextTx, b, e.Signature)
}

func (tx *AttestationTxV12) CanonicalBytes(max uint32) ([]byte, error) {
	if _, err := tx.EstimateBytes(max); err != nil {
		return nil, err
	}
	opt, err := tx.Attest.encode(max)
	if err != nil {
		return nil, err
	}
	b, err := CanonicalTxBytes(&tx.Envelope)
	if err != nil {
		return nil, err
	}
	return append(b, opt...), nil
}

func (tx *AttestationTxV12) WTxIDV12(max uint32) (ncrypto.Hash, error) {
	b, err := tx.CanonicalBytes(max)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	return ncrypto.DomainHash(DomainWTxIDV1, b), nil
}

// Match the complete locally assembled brain to its admitted manifest. A
// different download is a local fault, never evidence against the miner.
func (c *availabilityRecord) match(b *evalvm.Brain) error {
	m := c.manifest
	if b == nil || b.Program == nil || b.Weights == nil || b.Name != m.Name || !bytes.Equal(b.Program.Encode(), m.Program) || uint64(len(b.Weights.Tensors)) != uint64(m.NumTensors) {
		return ErrWeightsPending
	}
	var size, chunks uint64
	for _, t := range b.Weights.Tensors {
		words := uint64(t.Rows) * uint64(t.Cols)
		if words == 0 || words > maxUint32V11 || words != uint64(len(t.Values)) {
			return ErrWeightsPending
		}
		size += 4 * words
		chunks += uint64(t.NumChunks())
	}
	if size != m.TotalPayloadBytes || chunks != m.TotalChunks || b.WeightRoot() != m.WeightRoot {
		return ErrWeightsPending
	}
	return nil
}

// SignAttestation verifies every local tensor before signing. Consensus
// verification deliberately has no way to consult this node's downloads.
func (s *AvailabilityStateV12) SignAttestation(k *ncrypto.KeyPair, keys []ncrypto.Hash, brains map[ncrypto.Hash]*evalvm.Brain, fee uint64) (*AttestationTxV12, error) {
	if k == nil || s == nil || s.snapshot == nil || s.height+1 >= s.window.Avail || !s.snapshot.HasValidator(k.Address) || uint64(len(keys)) > uint64(s.policy.MaxCandidatesPerEpoch) {
		return nil, ErrInvalidAttestation
	}
	nonce, _ := s.common.Nonces.Get(k.Address)
	if nonce == ^uint64(0) {
		return nil, ErrInvalidNonce
	}
	if fee > s.common.Bonding.Ledger.BalanceOf(k.Address) {
		return nil, ErrInsufficientFunds
	}
	tx := &AttestationTxV12{Envelope: Tx{Type: TxAvailabilityAttest, Sender: k.Address, SenderPubKey: k.PublicKeyBytes(), Fee: fee, Nonce: nonce}, Attest: &AvailabilityAttest{Epoch: s.epoch.Epoch(), Candidates: slices.Clone(keys)}}
	b, err := tx.signBytes(s.policy.MaxCandidatesPerEpoch)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		rec := s.find(key)
		if rec == nil || slices.Contains(rec.attesters, k.Address) {
			return nil, ErrInvalidAttestation
		}
		brain := brains[key]
		if err := rec.match(brain); err != nil {
			return nil, err
		}
		if err := evalvm.ValidateBrainStrictV11(brain); err != nil {
			return nil, err
		}
		if _, err := brain.ValidateForV11(s.epoch.Policy().Tier); err != nil {
			return nil, err
		}
	}
	tx.Envelope.Signature, err = k.SignDeterministic(ContextTx, b)
	if err != nil {
		return nil, err
	}
	if _, err = tx.EstimateBytes(s.policy.MaxCandidatesPerEpoch); err != nil {
		return nil, err
	}
	return tx, nil
}
