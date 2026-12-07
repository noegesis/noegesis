package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const NonceSize = 32

var (
	ErrNilCommitment        = errors.New("crypto: nil signed commitment")
	ErrCommitmentMismatch   = errors.New("crypto: revealed payload does not match commitment")
)

// CommitmentPayload holds the exact fields bound into a miner's pre-cutoff
// blind commitment (WHITEPAPER.md Axiom 4):
//
//	C_i = SHA256("noegesis/v0/commit" || 0x00 || addr_i || be32(tier) || be64(epoch) || arch_hash || weight_root || nonce)
type CommitmentPayload struct {
	MinerAddr  Address
	Tier       uint32
	Epoch      uint64
	ArchHash   Hash
	WeightRoot Hash
	Nonce      [NonceSize]byte
}

// RandomNonce generates a cryptographically secure 32-byte commitment nonce.
func RandomNonce() ([NonceSize]byte, error) {
	var n [NonceSize]byte
	if _, err := rand.Read(n[:]); err != nil {
		return n, fmt.Errorf("crypto: read random nonce: %w", err)
	}
	return n, nil
}

// ComputeCommitment hashes a CommitmentPayload into its 32-byte blind commitment.
func ComputeCommitment(p CommitmentPayload) Hash {
	var tierBuf [4]byte
	var epochBuf [8]byte
	binary.BigEndian.PutUint32(tierBuf[:], p.Tier)
	binary.BigEndian.PutUint64(epochBuf[:], p.Epoch)

	return DomainHash(
		DomainCommit,
		p.MinerAddr[:],
		tierBuf[:],
		epochBuf[:],
		p.ArchHash[:],
		p.WeightRoot[:],
		p.Nonce[:],
	)
}

// VerifyCommitment checks that the revealed payload matches the anchored commitment.
func VerifyCommitment(expected Hash, p CommitmentPayload) bool {
	return ComputeCommitment(p) == expected
}

// SignedCommitment is the on-chain commitment transaction posted during Stage 1
// (before H_commit). It hides ArchHash, WeightRoot, and Nonce while proving
// authorship via FIPS 204 ML-DSA-65 and locking the anti-spam bond.
type SignedCommitment struct {
	Commitment  Hash
	MinerAddr   Address
	MinerPubKey []byte
	Tier        uint32
	Epoch       uint64
	Bond        uint64
	Signature   []byte
}

func (sc *SignedCommitment) signBytes() []byte {
	// DomainCommitTx || 0x00 || Commitment(32) || MinerAddr(32) || be32(Tier) || be64(Epoch) || be64(Bond)
	buf := make([]byte, 0, len(DomainCommitTx)+1+32+32+4+8+8)
	buf = append(buf, []byte(DomainCommitTx)...)
	buf = append(buf, 0)
	buf = append(buf, sc.Commitment[:]...)
	buf = append(buf, sc.MinerAddr[:]...)
	buf = binary.BigEndian.AppendUint32(buf, sc.Tier)
	buf = binary.BigEndian.AppendUint64(buf, sc.Epoch)
	buf = binary.BigEndian.AppendUint64(buf, sc.Bond)
	return buf
}

// SignCommitment signs a blind commitment transaction with the miner's ML-DSA-65 key.
func SignCommitment(kp *KeyPair, tier uint32, epoch uint64, bond uint64, commitment Hash) (*SignedCommitment, error) {
	sc := &SignedCommitment{
		Commitment:  commitment,
		MinerAddr:   kp.Address,
		MinerPubKey: kp.PublicKeyBytes(),
		Tier:        tier,
		Epoch:       epoch,
		Bond:        bond,
	}
	sig, err := kp.SignDeterministic(ContextCommit, sc.signBytes())
	if err != nil {
		return nil, err
	}
	sc.Signature = sig
	return sc, nil
}

// VerifySignedCommitment validates that the public key matches MinerAddr and
// that the FIPS 204 ML-DSA-65 signature over the commitment transaction is valid.
func VerifySignedCommitment(sc *SignedCommitment) error {
	if sc == nil {
		return ErrNilCommitment
	}
	if AddressFromPublicKey(sc.MinerPubKey) != sc.MinerAddr {
		return ErrAddressMismatch
	}
	return Verify(sc.MinerPubKey, ContextCommit, sc.signBytes(), sc.Signature)
}
