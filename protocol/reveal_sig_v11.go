package protocol

import (
	"encoding/binary"
	"math"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// SPEC-003 §4.5.9. The v10 signing domain and context remain unchanged.
const (
	DomainRevealTxV1       = "noegesis/v1/reveal-tx"
	DomainRevealStepsV1    = "noegesis/v1/reveal-steps"
	ContextRevealV1        = "noegesis/v1/sig/reveal"
	RevealSignBytesV1Len   = 246
	ErrTooManyClaimedSteps = ncrypto.SentinelError("protocol: reveal claims more than 2^32-1 steps")
)

func checkClaimedStepsCountV1(n uint64) error {
	if n > math.MaxUint32 {
		return ErrTooManyClaimedSteps
	}
	return nil
}

// ClaimedStepsHashV1 commits to the count and ordered fixed-width checkpoints.
func ClaimedStepsHashV1(steps []ncrypto.Hash) (ncrypto.Hash, error) {
	if err := checkClaimedStepsCountV1(uint64(len(steps))); err != nil {
		return ncrypto.Hash{}, err
	}
	raw := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(steps)*32), uint32(len(steps)))
	for i := range steps {
		raw = append(raw, steps[i][:]...)
	}
	return ncrypto.DomainHash(DomainRevealStepsV1, raw), nil
}

func checkRevealV11(r *RevealSubmission) error {
	if r == nil || r.Brain == nil || r.Brain.Program == nil || r.Brain.Weights == nil {
		return evalvm.ErrNilBrain
	}
	return checkClaimedStepsCountV1(uint64(len(r.ClaimedSteps)))
}

// RevealSignBytesV1 builds the 246-byte signing preimage, including the step digest.
func RevealSignBytesV1(r *RevealSubmission) ([]byte, error) {
	if err := checkRevealV11(r); err != nil {
		return nil, err
	}
	return revealSignBytesV1Fields(r, r.Brain.ArchHash(), r.Brain.WeightRoot())
}

func revealSignBytesV1Fields(r *RevealSubmission, arch, wroot ncrypto.Hash) ([]byte, error) {
	digest, err := ClaimedStepsHashV1(r.ClaimedSteps)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, RevealSignBytesV1Len)
	buf = append(buf, DomainRevealTxV1...)
	buf = append(buf, 0)
	buf = append(buf, r.MinerAddr[:]...)
	buf = binary.BigEndian.AppendUint32(buf, r.Tier)
	buf = binary.BigEndian.AppendUint64(buf, r.Epoch)
	buf = append(buf, arch[:]...)
	buf = append(buf, wroot[:]...)
	buf = append(buf, r.Nonce[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.ClaimedCanaryLoss))
	buf = binary.BigEndian.AppendUint64(buf, uint64(r.ClaimedFullLoss))
	buf = append(buf, r.ClaimedTraceRoot[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(r.ClaimedSteps)))
	return append(buf, digest[:]...), nil
}

// SignRevealV11 signs a Wire v11 submission. Test-only until item 22.
func SignRevealV11(kp *ncrypto.KeyPair, tier uint32, epoch uint64, brain *evalvm.Brain,
	nonce [ncrypto.NonceSize]byte, claimedCanaryLoss, claimedFullLoss int64,
	claimedTraceRoot ncrypto.Hash, claimedSteps []ncrypto.Hash) (*RevealSubmission, error) {
	r := &RevealSubmission{
		MinerAddr: kp.Address, MinerPubKey: kp.PublicKeyBytes(), Tier: tier, Epoch: epoch,
		Brain: brain, Nonce: nonce, ClaimedCanaryLoss: claimedCanaryLoss, ClaimedFullLoss: claimedFullLoss,
		ClaimedTraceRoot: claimedTraceRoot, ClaimedSteps: claimedSteps,
	}
	raw, err := RevealSignBytesV1(r)
	if err != nil {
		return nil, err
	}
	r.Signature, err = kp.SignDeterministic(ContextRevealV1, raw)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// VerifyRevealSignatureV11 authenticates the identity and all signed fields.
func VerifyRevealSignatureV11(r *RevealSubmission) error {
	if err := checkRevealV11(r); err != nil {
		return err
	}
	if ncrypto.AddressFromPublicKey(r.MinerPubKey) != r.MinerAddr {
		return ncrypto.ErrAddressMismatch
	}
	raw, err := RevealSignBytesV1(r)
	if err != nil {
		return err
	}
	return ncrypto.Verify(r.MinerPubKey, ContextRevealV1, raw, r.Signature)
}

// SubmitRevealV11 shares the epoch state transition with v10, changing only verification.
func (e *EpochEngine) SubmitRevealV11(sub *RevealSubmission) error {
	return e.submitReveal(sub, VerifyRevealSignatureV11)
}
