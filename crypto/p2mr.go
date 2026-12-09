package crypto

import (
	"encoding/binary"
	"fmt"
)

const (
	// Winternitz WOTS+ parameters (w = 16 -> 4-bit digits):
	//   - 32-byte SHA-256 message digest -> 64 nibbles
	//   - max checksum = 64 * 15 = 960 < 16^3 (4096) -> 3 checksum nibbles
	//   - total chains = 67 (67 * 32 = 2,144 bytes pure-SHA-256 signature!)
	wotsLogW      = 4
	wotsW         = 1 << wotsLogW // 16
	wotsMsgChains = 64
	wotsCsumLen   = 3
	wotsTotalLen  = wotsMsgChains + wotsCsumLen // 67

	DomainWOTSSecret = "noegesis/v0/wots-sk"
	DomainWOTSChain  = "noegesis/v0/wots-chain"
	DomainWOTSPubKey = "noegesis/v0/wots-pk"
	DomainWOTSMsg    = "noegesis/v0/wots-msg"

	DomainP2MRLattice = "noegesis/v0/p2mr-leaf-lattice"
	DomainP2MRHash    = "noegesis/v0/p2mr-leaf-hash"
	DomainP2MRHybrid  = "noegesis/v0/p2mr-leaf-hybrid"
	ContextP2MR       = "noegesis/v0/sig/p2mr"

	// P2MRWOTSTreeHeight is the canonical verifier-committed WOTS+ Merkle tree
	// height (2^4 = 16 one-time slots; SPEC-003 §1.2). Verifiers MUST NEVER infer
	// tree height from prover-supplied len(AuthPath.Siblings).
	P2MRWOTSTreeHeight uint8 = 4
)

const (
	ErrLatticeTripwireTripped    = SentinelError("crypto: ML-DSA lattice leaf disabled by consensus tripwire (use SHA-256 hash leaf)")
	ErrInvalidHashSignature      = SentinelError("crypto: invalid pure-SHA-256 hash-based signature")
	ErrHashSlotsExhausted        = SentinelError("crypto: stateful SHA-256 Merkle signature tree slots exhausted")
	ErrInvalidP2MRProof          = SentinelError("crypto: P2MR leaf Merkle proof does not match account root")
	ErrUnknownP2MRLeaf           = SentinelError("crypto: unknown P2MR leaf version")
	ErrUnsupportedWOTSTreeHeight = SentinelError("crypto: P2MR WOTS+ tree height must equal canonical P2MRWOTSTreeHeight constant")
)

// P2MRLeafVersion enumerates the spending/signing leaf versions committed inside
// a Noegesis P2MR (Pay-to-Merkle-Root) account, inspired by Bitcoin's P2MR + SHRINCS + Tripwire design.
type P2MRLeafVersion uint8

const (
	// P2MRLeafLattice uses fast stateless FIPS 204 ML-DSA-65 (may be disabled by Lattice Tripwire).
	P2MRLeafLattice P2MRLeafVersion = 1
	// P2MRLeafHashOnly uses pure SHA-256 WOTS+ Merkle signatures (unaffected by lattice/ECC breaks).
	P2MRLeafHashOnly P2MRLeafVersion = 2
	// P2MRLeafHybrid requires BOTH ML-DSA-65 and pure SHA-256 WOTS+ to verify simultaneously.
	P2MRLeafHybrid P2MRLeafVersion = 3
)

// P2MRPolicy governs consensus verification rules for P2MR accounts.
// WOTS+ Merkle tree height is fixed to the protocol constant P2MRWOTSTreeHeight (4)
// and is never configurable per-account or inferred from prover proofs.
type P2MRPolicy struct {
	// LatticeTripwireTripped disables Leaf (a) (ML-DSA-65 only) in the event of a
	// lattice cryptanalysis breakthrough, leaving Leaf (b) (pure SHA-256) untouched
	// so zero user funds are ever frozen.
	LatticeTripwireTripped bool
}

func wotsChain(seed Hash, pubSeed Hash, leafIdx uint32, chainIdx uint32, startStep, steps int) Hash {
	cur := seed
	var meta [12]byte
	binary.BigEndian.PutUint32(meta[0:4], leafIdx)
	binary.BigEndian.PutUint32(meta[4:8], chainIdx)
	for s := startStep; s < startStep+steps; s++ {
		binary.BigEndian.PutUint32(meta[8:12], uint32(s))
		cur = DomainHash(DomainWOTSChain, pubSeed[:], meta[:], cur[:])
	}
	return cur
}

func wotsMessageDigits(msgDigest Hash) [wotsTotalLen]uint8 {
	var digits [wotsTotalLen]uint8
	var csum uint32
	for i := 0; i < 32; i++ {
		hi := msgDigest[i] >> 4
		lo := msgDigest[i] & 0x0F
		digits[2*i] = hi
		digits[2*i+1] = lo
		csum += uint32((wotsW - 1) - int(hi))
		csum += uint32((wotsW - 1) - int(lo))
	}
	// Encode checksum in big-endian base-16 (3 nibbles)
	digits[wotsMsgChains] = uint8((csum >> 8) & 0x0F)
	digits[wotsMsgChains+1] = uint8((csum >> 4) & 0x0F)
	digits[wotsMsgChains+2] = uint8(csum & 0x0F)
	return digits
}

// HashSigKeyPair is a pure-SHA-256 stateful Merkle signature tree (XMSS/SHRINCS-style)
// whose security depends EXCLUSIVELY on SHA-256 (zero lattice or ECC assumptions).
type HashSigKeyPair struct {
	SecretSeed [32]byte
	PubSeed    Hash
	Height     uint8 // Tree has 2^Height one-time WOTS+ slots
	Leaves     []Hash
	Root       Hash
	NextIndex  uint32
}

// NewHashSigKeyPair constructs a deterministic pure-SHA-256 Merkle signature keypair
// with 2^height one-time WOTS+ slots (e.g. height=4 -> 16 slots, fast keygen).
func NewHashSigKeyPair(seed [32]byte, height uint8) (*HashSigKeyPair, error) {
	if height == 0 || height > 12 {
		return nil, fmt.Errorf("crypto: hash-sig tree height %d out of range [1, 12]", height)
	}
	pubSeed := DomainHash("noegesis/v0/wots-pubseed", seed[:])
	numLeaves := 1 << height
	leaves := make([]Hash, numLeaves)

	for leafIdx := 0; leafIdx < numLeaves; leafIdx++ {
		pkBuf := make([]byte, 0, wotsTotalLen*32)
		for c := 0; c < wotsTotalLen; c++ {
			var idxBuf [8]byte
			binary.BigEndian.PutUint32(idxBuf[0:4], uint32(leafIdx))
			binary.BigEndian.PutUint32(idxBuf[4:8], uint32(c))
			sk := DomainHash(DomainWOTSSecret, seed[:], idxBuf[:])
			pk := wotsChain(sk, pubSeed, uint32(leafIdx), uint32(c), 0, wotsW-1)
			pkBuf = append(pkBuf, pk[:]...)
		}
		leaves[leafIdx] = DomainHash(DomainWOTSPubKey, pubSeed[:], pkBuf)
	}

	return &HashSigKeyPair{
		SecretSeed: seed,
		PubSeed:    pubSeed,
		Height:     height,
		Leaves:     leaves,
		Root:       ComputeMerkleRoot(leaves),
	}, nil
}

// HashSignature is a compact pure-SHA-256 WOTS+ signature + Merkle auth path.
type HashSignature struct {
	LeafIndex uint32
	PubSeed   Hash
	WOTSSig   [wotsTotalLen]Hash
	AuthPath  *MerkleProof
}

// Sign consumes the next unused WOTS+ slot and produces a pure-SHA-256 signature.
func (k *HashSigKeyPair) Sign(msg []byte) (*HashSignature, error) {
	if int(k.NextIndex) >= len(k.Leaves) {
		return nil, ErrHashSlotsExhausted
	}
	leafIdx := k.NextIndex
	k.NextIndex++

	digest := DomainHash(DomainWOTSMsg, k.PubSeed[:], msg)
	digits := wotsMessageDigits(digest)

	var sig [wotsTotalLen]Hash
	for c := 0; c < wotsTotalLen; c++ {
		var idxBuf [8]byte
		binary.BigEndian.PutUint32(idxBuf[0:4], leafIdx)
		binary.BigEndian.PutUint32(idxBuf[4:8], uint32(c))
		sk := DomainHash(DomainWOTSSecret, k.SecretSeed[:], idxBuf[:])
		sig[c] = wotsChain(sk, k.PubSeed, leafIdx, uint32(c), 0, int(digits[c]))
	}
	proof, err := BuildMerkleProof(k.Leaves, int(leafIdx))
	if err != nil {
		return nil, err
	}
	return &HashSignature{
		LeafIndex: leafIdx,
		PubSeed:   k.PubSeed,
		WOTSSig:   sig,
		AuthPath:  proof,
	}, nil
}

// VerifyHashSignature verifies a pure-SHA-256 WOTS+ Merkle signature against
// hashRoot using the verifier-committed treeHeight (1..12; never inferred from
// prover-supplied len(sig.AuthPath.Siblings), SPEC-003 §1.2).
func VerifyHashSignature(hashRoot Hash, treeHeight uint8, msg []byte, sig *HashSignature) error {
	if sig == nil || sig.AuthPath == nil {
		return ErrInvalidHashSignature
	}
	if treeHeight == 0 || treeHeight > 12 {
		return ErrInvalidHashSignature
	}
	digest := DomainHash(DomainWOTSMsg, sig.PubSeed[:], msg)
	digits := wotsMessageDigits(digest)

	pkBuf := make([]byte, 0, wotsTotalLen*32)
	for c := 0; c < wotsTotalLen; c++ {
		rem := (wotsW - 1) - int(digits[c])
		pk := wotsChain(sig.WOTSSig[c], sig.PubSeed, sig.LeafIndex, uint32(c), int(digits[c]), rem)
		pkBuf = append(pkBuf, pk[:]...)
	}
	leafHash := DomainHash(DomainWOTSPubKey, sig.PubSeed[:], pkBuf)
	if !VerifyMerkleProofAt(hashRoot, leafHash, int(sig.LeafIndex), 1<<treeHeight, sig.AuthPath) {
		return ErrInvalidHashSignature
	}
	return nil
}

// P2MRAccount is a dual-assumption post-quantum account whose 32-byte Address
// commits to a 3-leaf Merkle tree (Lattice fast path + Pure-SHA-256 permanent
// fallback + Hybrid dual-signature path) with zero bare public-key exposure.
type P2MRAccount struct {
	LatticeKey *KeyPair
	HashKey    *HashSigKeyPair
	LeafHashes []Hash // [0]=Lattice, [1]=HashOnly, [2]=Hybrid
	Address    Address
}

// NewP2MRAccount derives a deterministic P2MR account from a single 32-byte master seed.
// hashTreeHeight MUST equal the canonical protocol constant P2MRWOTSTreeHeight (4)
// so verifiers can verify WOTS+ proofs unambiguously from the account address alone.
func NewP2MRAccount(masterSeed [32]byte, hashTreeHeight uint8) (*P2MRAccount, error) {
	if hashTreeHeight != P2MRWOTSTreeHeight {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrUnsupportedWOTSTreeHeight, hashTreeHeight, P2MRWOTSTreeHeight)
	}
	latSeed := DomainHash("noegesis/v0/p2mr-seed-lattice", masterSeed[:])
	hashSeed := DomainHash("noegesis/v0/p2mr-seed-hash", masterSeed[:])

	latKP, err := KeyPairFromSeed(latSeed)
	if err != nil {
		return nil, err
	}
	hashKP, err := NewHashSigKeyPair(hashSeed, hashTreeHeight)
	if err != nil {
		return nil, err
	}

	latPub := latKP.PublicKeyBytes()
	leaves := []Hash{
		DomainHash(DomainP2MRLattice, latPub),
		DomainHash(DomainP2MRHash, hashKP.Root[:]),
		DomainHash(DomainP2MRHybrid, latPub, hashKP.Root[:]),
	}
	root := ComputeMerkleRoot(leaves)
	return &P2MRAccount{
		LatticeKey: latKP,
		HashKey:    hashKP,
		LeafHashes: leaves,
		Address:    Address(root),
	}, nil
}

// P2MRSignature carries the chosen leaf version, its Merkle inclusion proof
// into the account's 32-byte Address root, and the corresponding signature(s).
type P2MRSignature struct {
	LeafVersion P2MRLeafVersion
	LeafProof   *MerkleProof
	LatticePub  []byte
	LatticeSig  []byte
	HashRoot    Hash
	HashSig     *HashSignature
}

// Sign creates a verifiable P2MR signature along the requested leaf path.
func (a *P2MRAccount) Sign(version P2MRLeafVersion, msg []byte) (*P2MRSignature, error) {
	switch version {
	case P2MRLeafLattice:
		proof, err := BuildMerkleProof(a.LeafHashes, 0)
		if err != nil {
			return nil, err
		}
		sig, err := a.LatticeKey.SignDeterministic(ContextP2MR, msg)
		if err != nil {
			return nil, err
		}
		return &P2MRSignature{
			LeafVersion: P2MRLeafLattice,
			LeafProof:   proof,
			LatticePub:  a.LatticeKey.PublicKeyBytes(),
			LatticeSig:  sig,
		}, nil

	case P2MRLeafHashOnly:
		proof, err := BuildMerkleProof(a.LeafHashes, 1)
		if err != nil {
			return nil, err
		}
		hSig, err := a.HashKey.Sign(msg)
		if err != nil {
			return nil, err
		}
		return &P2MRSignature{
			LeafVersion: P2MRLeafHashOnly,
			LeafProof:   proof,
			HashRoot:    a.HashKey.Root,
			HashSig:     hSig,
		}, nil

	case P2MRLeafHybrid:
		proof, err := BuildMerkleProof(a.LeafHashes, 2)
		if err != nil {
			return nil, err
		}
		lSig, err := a.LatticeKey.SignDeterministic(ContextP2MR, msg)
		if err != nil {
			return nil, err
		}
		hSig, err := a.HashKey.Sign(msg)
		if err != nil {
			return nil, err
		}
		return &P2MRSignature{
			LeafVersion: P2MRLeafHybrid,
			LeafProof:   proof,
			LatticePub:  a.LatticeKey.PublicKeyBytes(),
			LatticeSig:  lSig,
			HashRoot:    a.HashKey.Root,
			HashSig:     hSig,
		}, nil

	default:
		return nil, ErrUnknownP2MRLeaf
	}
}

// VerifyP2MRSignature verifies a P2MR signature against accountAddr under policy.
func VerifyP2MRSignature(accountAddr Address, msg []byte, sig *P2MRSignature, policy P2MRPolicy) error {
	if sig == nil || sig.LeafProof == nil {
		return ErrInvalidP2MRProof
	}
	root := Hash(accountAddr)

	switch sig.LeafVersion {
	case P2MRLeafLattice:
		if policy.LatticeTripwireTripped {
			return ErrLatticeTripwireTripped
		}
		leaf := DomainHash(DomainP2MRLattice, sig.LatticePub)
		if !VerifyMerkleProofAt(root, leaf, 0, 3, sig.LeafProof) {
			return ErrInvalidP2MRProof
		}
		return Verify(sig.LatticePub, ContextP2MR, msg, sig.LatticeSig)

	case P2MRLeafHashOnly:
		// Permanent SHA-256 fallback — strictly unaffected by Lattice Tripwire!
		leaf := DomainHash(DomainP2MRHash, sig.HashRoot[:])
		if !VerifyMerkleProofAt(root, leaf, 1, 3, sig.LeafProof) {
			return ErrInvalidP2MRProof
		}
		return VerifyHashSignature(sig.HashRoot, P2MRWOTSTreeHeight, msg, sig.HashSig)

	case P2MRLeafHybrid:
		// Hybrid: BOTH ML-DSA-65 AND pure SHA-256 WOTS+ must verify!
		leaf := DomainHash(DomainP2MRHybrid, sig.LatticePub, sig.HashRoot[:])
		if !VerifyMerkleProofAt(root, leaf, 2, 3, sig.LeafProof) {
			return ErrInvalidP2MRProof
		}
		if err := Verify(sig.LatticePub, ContextP2MR, msg, sig.LatticeSig); err != nil {
			return err
		}
		return VerifyHashSignature(sig.HashRoot, P2MRWOTSTreeHeight, msg, sig.HashSig)

	default:
		return ErrUnknownP2MRLeaf
	}
}
