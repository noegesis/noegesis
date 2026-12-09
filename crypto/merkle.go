package crypto

const (
	ErrMerkleIndexOutOfRange = SentinelError("crypto: merkle leaf index out of range")
)

// MerkleProof proves inclusion of a leaf hash at Index within a Merkle tree.
type MerkleProof struct {
	Index     int
	LeafCount int // Total leaves in tree when built (0 = unknown/legacy; >0 enables exact odd-promotion verification)
	Siblings  []Hash
	IsRight   []bool // true if sibling is on the right (current node is left)
}

// HashMerkleLeaf computes the domain-separated leaf commitment:
//
//	SHA256("noegesis/v0/merkle-leaf" || 0x00 || leaf)
//
// Wrapping leaves with a distinct domain tag prevents second-preimage attacks
// where internal nodes are presented as leaves (RFC 6962-style domain separation).
func HashMerkleLeaf(leaf Hash) Hash {
	return DomainHash(DomainMerkleLeaf, leaf[:])
}

// HashMerkleNode computes the domain-separated internal node commitment:
//
//	SHA256("noegesis/v0/merkle-node" || 0x00 || left || right)
func HashMerkleNode(left, right Hash) Hash {
	return DomainHash(DomainMerkleNode, left[:], right[:])
}

// ComputeMerkleRoot computes the canonical binary SHA-256 Merkle root over leaf
// digests with RFC 6962-style leaf/node domain separation and odd-node promotion:
//   - Empty slice yields DomainHash(DomainMerkleEmpty).
//   - Every leaf is hashed via HashMerkleLeaf before pairing.
//   - Odd trailing nodes on any level are promoted directly to the next level
//     without self-duplication, eliminating CVE-2012-2459 trailing-leaf malleability.
func ComputeMerkleRoot(leaves []Hash) Hash {
	if len(leaves) == 0 {
		return DomainHash(DomainMerkleEmpty)
	}
	level := make([]Hash, len(leaves))
	for i, leaf := range leaves {
		level[i] = HashMerkleLeaf(leaf)
	}

	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([]Hash, nextLen)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next[i/2] = HashMerkleNode(level[i], level[i+1])
			} else {
				// Promote odd trailing node directly (never duplicate).
				next[i/2] = level[i]
			}
		}
		level = next
	}
	return level[0]
}

// BuildMerkleProof constructs an inclusion proof for leaves[index] matching
// ComputeMerkleRoot's leaf wrapping and odd-node promotion rules.
func BuildMerkleProof(leaves []Hash, index int) (*MerkleProof, error) {
	if index < 0 || index >= len(leaves) {
		return nil, ErrMerkleIndexOutOfRange
	}
	level := make([]Hash, len(leaves))
	for i, leaf := range leaves {
		level[i] = HashMerkleLeaf(leaf)
	}

	proof := &MerkleProof{Index: index, LeafCount: len(leaves)}
	idx := index
	for len(level) > 1 {
		if idx%2 == 0 {
			if idx+1 < len(level) {
				proof.Siblings = append(proof.Siblings, level[idx+1])
				proof.IsRight = append(proof.IsRight, true)
			}
			// Else: odd trailing node is promoted without a sibling.
		} else {
			proof.Siblings = append(proof.Siblings, level[idx-1])
			proof.IsRight = append(proof.IsRight, false)
		}

		nextLen := (len(level) + 1) / 2
		next := make([]Hash, nextLen)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next[i/2] = HashMerkleNode(level[i], level[i+1])
			} else {
				next[i/2] = level[i]
			}
		}
		level = next
		idx /= 2
	}
	return proof, nil
}

// VerifyMerkleProofAt verifies that leaf is included at exact expectedIndex in
// a Merkle tree of verifier-committed size expectedLeafCount using the canonical
// RFC 6962 §2.1.1 audit path algorithm (SPEC-003 §1.2, Round-5 P1 #7).
//
// The tree size MUST be supplied by the verifier from a committed header,
// manifest, or fixed protocol constant (NEVER trusted from proof.LeafCount),
// and there is zero LeafCount == 0 fallback. Every sibling direction is uniquely
// determined by (expectedIndex, expectedLeafCount).
func VerifyMerkleProofAt(root, leaf Hash, expectedIndex, expectedLeafCount int, proof *MerkleProof) bool {
	if proof == nil || expectedLeafCount <= 0 || expectedIndex < 0 || expectedIndex >= expectedLeafCount {
		return false
	}
	if proof.Index != expectedIndex {
		return false
	}
	if proof.LeafCount != 0 && proof.LeafCount != expectedLeafCount {
		return false
	}
	if len(proof.IsRight) != 0 && len(proof.IsRight) != len(proof.Siblings) {
		return false
	}

	// RFC 6962 §2.1.1 audit path walk (fn = index, sn = leafCount - 1):
	// bottom-up odd-node promotion produces the exact same tree topology as MTH(D[n]).
	fn := expectedIndex
	sn := expectedLeafCount - 1
	cur := HashMerkleLeaf(leaf)
	step := 0
	for sn > 0 {
		if (fn & 1) == 1 {
			if step >= len(proof.Siblings) {
				return false
			}
			if len(proof.IsRight) > 0 && proof.IsRight[step] {
				return false
			}
			cur = HashMerkleNode(proof.Siblings[step], cur)
			step++
		} else if fn < sn {
			if step >= len(proof.Siblings) {
				return false
			}
			if len(proof.IsRight) > 0 && !proof.IsRight[step] {
				return false
			}
			cur = HashMerkleNode(cur, proof.Siblings[step])
			step++
		}
		// Else: fn == sn and fn is even -> odd trailing node promoted without a sibling.
		fn >>= 1
		sn >>= 1
	}
	if step != len(proof.Siblings) {
		return false
	}
	return cur == root
}

// VerifyMerkleProof verifies that leaf is included at proof.Index within a
// Merkle tree of verifier-committed size expectedLeafCount via RFC 6962 §2.1.1.
func VerifyMerkleProof(root, leaf Hash, expectedLeafCount int, proof *MerkleProof) bool {
	if proof == nil {
		return false
	}
	return VerifyMerkleProofAt(root, leaf, proof.Index, expectedLeafCount, proof)
}
