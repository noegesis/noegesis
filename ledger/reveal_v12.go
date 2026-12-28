package ledger

import (
	"encoding/binary"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

const (
	domainManifestV1         = "noegesis/v1/brain-manifest"
	domainManifestRevealV12  = "noegesis/v1/reveal-tx-manifest"
	contextManifestRevealV12 = "noegesis/v1/sig/reveal-manifest"
	domainManifestPayloadV12 = "noegesis/v1/tx-reveal-manifest"
	ErrAvailabilityBudget    = ncrypto.SentinelError("ledger: manifest reveal exceeds epoch budget")
)

// ManifestRevealTxV12 is the isolated D5 representation of SPEC-003 §3.9.2.
// A separate type preserves the v11 struct and wire codec. Envelope.Reveal.Brain
// must be nil. The attestation field is always absent for this transaction.
type ManifestRevealTxV12 struct {
	Envelope Tx
	Manifest []byte
}

// ManifestPolicyV12 supplies the policy inputs required at reveal, before
// tensor shapes are available. D8 sets the actual values after measurement.
type ManifestPolicyV12 struct {
	TierID                                          uint32
	MaxWeightBytes, MaxRegisterBytes                uint64
	MaxProgramOps, MaxCandidatesPerEpoch            uint32
	MaxEpochWeightBytes, AvailabilityFeeNoetsPerMiB uint64
}

// ManifestBudgetV12 is accumulated in block inclusion order, including free slots.
type ManifestBudgetV12 struct {
	Candidates  uint32
	WeightBytes uint64
}

// ManifestAdmissionV12 supplies the D6 transition with the next counters and
// full availability burn. The normal transaction fee is accounted separately.
type ManifestAdmissionV12 struct {
	CandidateKey, ManifestHash     ncrypto.Hash
	PayloadBytes, AvailabilityBurn uint64
	Next                           ManifestBudgetV12
}

// The two signatures deliberately authenticate different preimages. The
// cryptographic commitment is still to the architecture and weights only.
type revealDigestsV12 struct {
	arch, weights, manifest ncrypto.Hash
	resources               manifestResources
	payloadBytes            uint64
}

func (tx *ManifestRevealTxV12) digests() (revealDigestsV12, error) {
	if tx == nil {
		return revealDigestsV12{}, ErrNilTx
	}
	e := &tx.Envelope
	r := e.Reveal
	if e.Type != TxReveal || checkUnusedTxFieldsV11(e) != nil || r == nil || r.Brain != nil ||
		r.MinerAddr != e.Sender || len(e.SenderPubKey) != ncrypto.PublicKeySize || len(r.MinerPubKey) != ncrypto.PublicKeySize ||
		len(e.Signature) > ncrypto.SignatureSize || len(r.Signature) > ncrypto.SignatureSize {
		return revealDigestsV12{}, ErrInvalidTxPayload
	}
	if _, err := tx.EstimateBytes(); err != nil {
		return revealDigestsV12{}, err
	}
	m, res, err := decodeManifestV12(tx.Manifest)
	if err != nil {
		return revealDigestsV12{}, err
	}
	if m.TierID != r.Tier {
		return revealDigestsV12{}, ErrInvalidManifest
	}
	return revealDigestsV12{
		arch:      ncrypto.DomainHash(evalvm.DomainArch, m.Program),
		weights:   m.WeightRoot,
		manifest:  ncrypto.DomainHash(domainManifestV1, tx.Manifest),
		resources: res, payloadBytes: m.TotalPayloadBytes,
	}, nil
}

func (d revealDigestsV12) inner(r *protocol.RevealSubmission) ([]byte, error) {
	steps, err := protocol.ClaimedStepsHashV1(r.ClaimedSteps)
	if err != nil {
		return nil, err
	}
	out := append([]byte(domainManifestRevealV12), 0)
	out = append(out, r.MinerAddr[:]...)
	out = binary.BigEndian.AppendUint32(out, r.Tier)
	out = binary.BigEndian.AppendUint64(out, r.Epoch)
	out = append(out, d.arch[:]...)
	out = append(out, d.weights[:]...)
	out = append(out, d.manifest[:]...)
	out = append(out, r.Nonce[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(r.ClaimedCanaryLoss))
	out = binary.BigEndian.AppendUint64(out, uint64(r.ClaimedFullLoss))
	out = append(out, r.ClaimedTraceRoot[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(r.ClaimedSteps)))
	return append(out, steps[:]...), nil
}

func (d revealDigestsV12) outer(e *Tx) []byte {
	r := e.Reveal
	var meta [28]byte
	binary.BigEndian.PutUint32(meta[0:4], r.Tier)
	binary.BigEndian.PutUint64(meta[4:12], r.Epoch)
	binary.BigEndian.PutUint64(meta[12:20], uint64(r.ClaimedCanaryLoss))
	binary.BigEndian.PutUint64(meta[20:28], uint64(r.ClaimedFullLoss))
	payload := ncrypto.DomainHash(domainManifestPayloadV12, d.arch[:], d.weights[:], d.manifest[:], r.ClaimedTraceRoot[:], meta[:])
	out := append([]byte(DomainTx), 0, byte(TxReveal))
	out = append(out, e.Sender[:]...)
	out = binary.BigEndian.AppendUint64(out, e.Nonce)
	out = binary.BigEndian.AppendUint64(out, e.Fee)
	return append(out, payload[:]...)
}

// SignManifestRevealV12 signs a copy of the claims and serialized manifest.
func SignManifestRevealV12(kp *ncrypto.KeyPair, m *BrainManifestV1, claims protocol.RevealSubmission, fee, nonce uint64) (*ManifestRevealTxV12, error) {
	if kp == nil || claims.Brain != nil || uint64(len(claims.ClaimedSteps)) > MaxBlockTxBytes/32 {
		return nil, ErrInvalidTxPayload
	}
	raw, err := m.Encode()
	if err != nil {
		return nil, err
	}
	claims.MinerAddr, claims.MinerPubKey, claims.Signature = kp.Address, kp.PublicKeyBytes(), nil
	claims.ClaimedSteps = append([]ncrypto.Hash(nil), claims.ClaimedSteps...)
	tx := &ManifestRevealTxV12{Manifest: raw, Envelope: Tx{
		Type: TxReveal, Sender: kp.Address, SenderPubKey: kp.PublicKeyBytes(), Nonce: nonce, Fee: fee, Reveal: &claims,
	}}
	d, err := tx.digests()
	if err != nil {
		return nil, err
	}
	inner, err := d.inner(&claims)
	if err != nil {
		return nil, err
	}
	claims.Signature, err = kp.SignDeterministic(contextManifestRevealV12, inner)
	if err != nil {
		return nil, err
	}
	tx.Envelope.Signature, err = kp.SignDeterministic(ContextTx, d.outer(&tx.Envelope))
	if err != nil {
		return nil, err
	}
	if _, err := tx.EstimateBytes(); err != nil {
		return nil, err
	}
	return tx, nil
}

// Verify checks the shape, canonical manifest, sender and both signatures.
func (tx *ManifestRevealTxV12) Verify() error {
	d, err := tx.digests()
	if err != nil {
		return err
	}
	return d.verify(&tx.Envelope)
}

func (d revealDigestsV12) verify(e *Tx) error {
	r := e.Reveal
	if ncrypto.AddressFromPublicKey(e.SenderPubKey) != e.Sender || ncrypto.AddressFromPublicKey(r.MinerPubKey) != r.MinerAddr {
		return ncrypto.ErrAddressMismatch
	}
	if err := ncrypto.Verify(e.SenderPubKey, ContextTx, d.outer(e), e.Signature); err != nil {
		return err
	}
	inner, err := d.inner(r)
	if err != nil {
		return err
	}
	return ncrypto.Verify(r.MinerPubKey, contextManifestRevealV12, inner, r.Signature)
}

// EstimateBytes implements SPEC-003 §3.9.1. The v11 reveal size includes
// the old nil brain tag, which becomes the new manifest presence byte.
func (tx *ManifestRevealTxV12) EstimateBytes() (uint64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	e := &tx.Envelope
	if e.Type != TxReveal || e.Reveal == nil || e.Reveal.Brain != nil || checkUnusedTxFieldsV11(e) != nil ||
		len(tx.Manifest) == 0 || len(tx.Manifest) > maxManifestBytes {
		return 0, ErrInvalidTxPayload
	}
	var s txSizeV11
	s.add(1 + 32 + 8 + 8 + 32 + 8 + 1 + 1 + 8 + 4 + 1)
	s.array(uint64(len(e.SenderPubKey)), 1)
	s.array(uint64(len(e.Signature)), 1)
	s.reveal(e.Reveal)
	s.array(uint64(len(tx.Manifest)), 1)
	if s.err != nil {
		return 0, s.err
	}
	if s.n > MaxBlockTxBytes {
		return 0, ErrBlockTooLarge
	}
	return s.n, nil
}

// CanonicalBytes shares v11's encoding up to optBrain, replacing that
// nil tag with optManifest and appending optAttest(nil) after ChallengeTier.
func (tx *ManifestRevealTxV12) CanonicalBytes() ([]byte, error) {
	if _, err := tx.digests(); err != nil {
		return nil, err
	}
	base, err := CanonicalTxBytes(&tx.Envelope)
	if err != nil {
		return nil, err
	}
	const challengeBytes = 8 + 4
	at := len(base) - challengeBytes - 1
	out := make([]byte, 0, len(base)+4+len(tx.Manifest)+1)
	out = append(out, base[:at]...)
	out = append(out, 1)
	out = binary.BigEndian.AppendUint32(out, uint32(len(tx.Manifest)))
	out = append(out, tx.Manifest...)
	out = append(out, base[at+1:]...)
	return append(out, 0), nil
}

// WTxIDV12 commits to the complete manifest transaction, including both signatures.
func (tx *ManifestRevealTxV12) WTxIDV12() (ncrypto.Hash, error) {
	raw, err := tx.CanonicalBytes()
	if err != nil {
		return ncrypto.Hash{}, err
	}
	return ncrypto.DomainHash(DomainWTxIDV1, raw), nil
}

// Admit verifies an already-anchored commitment against a signed reveal and
// returns a pure inclusion result. No caller's state changes on failure.
// The caller supplies the current epoch, its counters and the relevant account
// balance before either fee is paid. No local weight lookup participates.
func (tx *ManifestRevealTxV12) Admit(p ManifestPolicyV12, epoch uint64, commitment ncrypto.Hash, used ManifestBudgetV12, balance uint64) (ManifestAdmissionV12, error) {
	var zero ManifestAdmissionV12
	d, err := tx.digests()
	if err != nil {
		return zero, err
	}
	r := tx.Envelope.Reveal
	if r.Epoch != epoch || epoch == 0 || r.Tier != p.TierID || d.payloadBytes > p.MaxWeightBytes ||
		d.resources.registerBytes > p.MaxRegisterBytes || d.resources.ops > p.MaxProgramOps {
		return zero, ErrInvalidManifest
	}
	if !ncrypto.VerifyCommitment(commitment, ncrypto.CommitmentPayload{
		MinerAddr: r.MinerAddr, Tier: r.Tier, Epoch: r.Epoch, Nonce: r.Nonce,
		ArchHash: d.arch, WeightRoot: d.weights,
	}) {
		return zero, ncrypto.ErrCommitmentMismatch
	}
	total, ok := addCheckedU64(used.WeightBytes, d.payloadBytes)
	if !ok || used.Candidates >= p.MaxCandidatesPerEpoch || total > p.MaxEpochWeightBytes {
		return zero, ErrAvailabilityBudget
	}
	hi, burn := bits.Mul64(1+(d.payloadBytes-1)/(1<<20), p.AvailabilityFeeNoetsPerMiB)
	debit, ok := addCheckedU64(tx.Envelope.Fee, burn)
	if hi != 0 || !ok || debit > balance {
		return zero, ErrInsufficientFunds
	}
	if err := d.verify(&tx.Envelope); err != nil {
		return zero, err
	}
	return ManifestAdmissionV12{
		CandidateKey: CandidateKeyV12(epoch, r.MinerAddr, d.manifest), ManifestHash: d.manifest,
		PayloadBytes: d.payloadBytes, AvailabilityBurn: burn,
		Next: ManifestBudgetV12{Candidates: used.Candidates + 1, WeightBytes: total},
	}, nil
}
