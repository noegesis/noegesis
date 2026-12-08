// Package crypto provides Noegesis's zero-dependency post-quantum cryptographic
// primitives using Go 1.27 standard library crypto/mldsa (FIPS 204 ML-DSA-65)
// and domain-separated SHA-256 hashing, Merkle trees, and Commit-Reveal schemes.
package crypto

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// SeedSize is the ML-DSA private key seed size in bytes (32).
	SeedSize = mldsa.PrivateKeySize
	// PublicKeySize is the FIPS 204 ML-DSA-65 public key size in bytes (1952).
	PublicKeySize = mldsa.MLDSA65PublicKeySize
	// SignatureSize is the FIPS 204 ML-DSA-65 signature size in bytes (3309).
	SignatureSize = mldsa.MLDSA65SignatureSize

	// Domain separation prefixes.
	DomainAddress    = "noegesis/v0/addr"
	DomainCommit     = "noegesis/v0/commit"
	DomainCommitTx   = "noegesis/v0/commit-tx"
	DomainRevealTx   = "noegesis/v0/reveal-tx"
	DomainChallenge  = "noegesis/v0/challenge-tx"
	DomainMerkleNode = "noegesis/v0/merkle-node"
	DomainMerkleNull = "noegesis/v0/merkle-empty"

	// ML-DSA signature context strings (FIPS 204 ctx, <= 255 bytes).
	ContextCommit    = "noegesis/v0/sig/commit"
	ContextReveal    = "noegesis/v0/sig/reveal"
	ContextChallenge = "noegesis/v0/sig/challenge"
)

var (
	ErrInvalidSeed      = errors.New("crypto: invalid ML-DSA seed length")
	ErrInvalidPublicKey = errors.New("crypto: invalid ML-DSA-65 public key")
	ErrInvalidSignature = errors.New("crypto: invalid ML-DSA-65 signature")
	ErrAddressMismatch  = errors.New("crypto: public key does not match address")
)

// Hash is a 32-byte SHA-256 digest.
type Hash [32]byte

// Hex returns the lowercase hex encoding of the hash.
func (h Hash) Hex() string {
	return hex.EncodeToString(h[:])
}

// Short returns a compact 16-hex-char prefix for human-readable logs.
func (h Hash) Short() string {
	return hex.EncodeToString(h[:8])
}

// String implements fmt.Stringer.
func (h Hash) String() string {
	return h.Hex()
}

// IsZero reports whether all bytes of h are zero.
func (h Hash) IsZero() bool {
	return h == (Hash{})
}

// Address is a 32-byte post-quantum account identifier derived from an
// ML-DSA-65 public key via SHA256("noegesis/v0/addr" || pubkey_bytes).
type Address [32]byte

// Hex returns the lowercase hex encoding of the address.
func (a Address) Hex() string {
	return hex.EncodeToString(a[:])
}

// Short returns a compact 12-hex-char display abbreviation prefixed with "noe1_".
// Do NOT display Short() as a canonical/copyable address; use String() instead.
func (a Address) Short() string {
	return "noe1_" + hex.EncodeToString(a[:6])
}

// String returns the canonical, lossless full address ("noe1_" + 64 lowercase hex chars).
func (a Address) String() string {
	return "noe1_" + hex.EncodeToString(a[:])
}

// ParseAddress parses either canonical "noe1_<64-hex>" or raw 64-char hex.
func ParseAddress(s string) (Address, error) {
	var a Address
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "noe1_")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != len(a) {
		return a, fmt.Errorf("crypto: invalid address %q (expected noe1_<64-hex> or 64-char hex)", s)
	}
	copy(a[:], b)
	return a, nil
}

// DomainHash computes SHA256(domain || parts...) with length-unambiguous
// domain separation (null-byte terminated domain label).
func DomainHash(domain string, parts ...[]byte) Hash {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	for _, p := range parts {
		h.Write(p)
	}
	var out Hash
	h.Sum(out[:0])
	return out
}

// AddressFromPublicKey derives the canonical Noegesis address for an ML-DSA-65
// public key encoding.
func AddressFromPublicKey(pubKeyBytes []byte) Address {
	digest := DomainHash(DomainAddress, pubKeyBytes)
	return Address(digest)
}

// KeyPair holds a FIPS 204 ML-DSA-65 signing key pair and its derived address.
type KeyPair struct {
	PrivateKey *mldsa.PrivateKey
	PublicKey  *mldsa.PublicKey
	Address    Address
}

// GenerateKeyPair generates a fresh random FIPS 204 ML-DSA-65 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("crypto: generate ML-DSA-65 key: %w", err)
	}
	pk := sk.PublicKey()
	return &KeyPair{
		PrivateKey: sk,
		PublicKey:  pk,
		Address:    AddressFromPublicKey(pk.Bytes()),
	}, nil
}

// KeyPairFromSeed deterministically reconstructs an ML-DSA-65 key pair from a
// 32-byte seed. Useful for deterministic test vectors and simulations.
func KeyPairFromSeed(seed [SeedSize]byte) (*KeyPair, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: derive ML-DSA-65 key from seed: %w", err)
	}
	pk := sk.PublicKey()
	return &KeyPair{
		PrivateKey: sk,
		PublicKey:  pk,
		Address:    AddressFromPublicKey(pk.Bytes()),
	}, nil
}

// Seed returns a copy of the 32-byte private key seed.
func (kp *KeyPair) Seed() [SeedSize]byte {
	var out [SeedSize]byte
	copy(out[:], kp.PrivateKey.Bytes())
	return out
}

// PublicKeyBytes returns the canonical 1952-byte ML-DSA-65 public key encoding.
func (kp *KeyPair) PublicKeyBytes() []byte {
	return kp.PublicKey.Bytes()
}

// SignDeterministic signs msg under the given FIPS 204 context string using
// deterministic ML-DSA-65 signing.
func (kp *KeyPair) SignDeterministic(context string, msg []byte) ([]byte, error) {
	sig, err := kp.PrivateKey.SignDeterministic(msg, &mldsa.Options{Context: context})
	if err != nil {
		return nil, fmt.Errorf("crypto: ML-DSA-65 sign: %w", err)
	}
	return sig, nil
}

// Verify checks a FIPS 204 ML-DSA-65 signature against a raw public key encoding.
func Verify(pubKeyBytes []byte, context string, msg, sig []byte) error {
	if len(pubKeyBytes) != PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(sig) != SignatureSize {
		return ErrInvalidSignature
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubKeyBytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}
