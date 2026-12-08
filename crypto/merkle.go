package crypto

import "errors"

var (
	ErrMerkleIndexOutOfRange = errors.New("crypto: merkle leaf index out of range")
)

// MerkleProof proves inclusion of a leaf hash at Index within a Merkle tree.
type MerkleProof struct {
	Index    int
	Siblings []Hash
	IsRight  []bool // true if sibling is on the right (current node is left)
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
//   - Empty slice yields DomainHash(DomainMerkleNull).
//   - Every leaf is hashed via HashMerkleLeaf before pairing.
//   - Odd trailing nodes on any level are promoted directly to the next level
//     without self-duplication, eliminating CVE-2012-2459 trailing-leaf malleability.
func ComputeMerkleRoot(leaves []Hash) Hash {
	if len(leaves) == 0 {
		return DomainHash(DomainMerkleNull)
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

	proof := &MerkleProof{Index: index}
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

// VerifyMerkleProof verifies that leaf belongs to the Merkle tree with root.
func VerifyMerkleProof(root, leaf Hash, proof *MerkleProof) bool {
	if proof == nil || len(proof.Siblings) != len(proof.IsRight) {
		return false
	}
	cur := HashMerkleLeaf(leaf)
	for i := range proof.Siblings {
		if proof.IsRight[i] {
			cur = HashMerkleNode(cur, proof.Siblings[i])
		} else {
			cur = HashMerkleNode(proof.Siblings[i], cur)
		}
	}
	return cur == root
}
