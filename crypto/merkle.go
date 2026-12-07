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

// HashMerkleNode computes SHA256("noegesis/v0/merkle-node" || 0x00 || left || right).
func HashMerkleNode(left, right Hash) Hash {
	return DomainHash(DomainMerkleNode, left[:], right[:])
}

// ComputeMerkleRoot computes the canonical binary SHA-256 Merkle root over leaf
// digests. Odd levels duplicate their final element. An empty slice yields
// DomainHash(DomainMerkleNull).
func ComputeMerkleRoot(leaves []Hash) Hash {
	if len(leaves) == 0 {
		return DomainHash(DomainMerkleNull)
	}
	level := make([]Hash, len(leaves))
	copy(level, leaves)

	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([]Hash, nextLen)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			next[i/2] = HashMerkleNode(left, right)
		}
		level = next
	}
	return level[0]
}

// BuildMerkleProof constructs an inclusion proof for leaves[index].
func BuildMerkleProof(leaves []Hash, index int) (*MerkleProof, error) {
	if index < 0 || index >= len(leaves) {
		return nil, ErrMerkleIndexOutOfRange
	}
	level := make([]Hash, len(leaves))
	copy(level, leaves)

	proof := &MerkleProof{Index: index}
	idx := index
	for len(level) > 1 {
		var sib Hash
		var isRight bool
		if idx%2 == 0 {
			if idx+1 < len(level) {
				sib = level[idx+1]
			} else {
				sib = level[idx]
			}
			isRight = true
		} else {
			sib = level[idx-1]
			isRight = false
		}
		proof.Siblings = append(proof.Siblings, sib)
		proof.IsRight = append(proof.IsRight, isRight)

		nextLen := (len(level) + 1) / 2
		next := make([]Hash, nextLen)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			next[i/2] = HashMerkleNode(left, right)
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
	cur := leaf
	for i := range proof.Siblings {
		if proof.IsRight[i] {
			cur = HashMerkleNode(cur, proof.Siblings[i])
		} else {
			cur = HashMerkleNode(proof.Siblings[i], cur)
		}
	}
	return cur == root
}
