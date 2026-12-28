// Package brainfetch implements the inactive Wire v12 download path. It is
// intentionally not registered with any live v11 peer or consensus handler.
package brainfetch

import (
	"encoding/binary"
	"errors"
	"math"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	maxLevel           = 10
	chunkBytes         = evalvm.WeightChunkBytes
	maxTensors         = 1 << 16
	maxChunksPerTensor = 1 << 22
)

var (
	ErrInvalidNode = errors.New("brainfetch: invalid response")
	ErrManifest    = errors.New("brainfetch: invalid manifest or committed table")
	ErrUnavailable = errors.New("brainfetch: no source for requested node")
	ErrLocal       = errors.New("brainfetch: stored tensor does not match its commitment")
)

// Manifest is the subset of an admitted manifest needed by the downloader.
// Tier and epoch limits are checked by the caller at admission.
type Manifest struct {
	WeightRoot                     ncrypto.Hash
	NumTensors                     uint32
	TotalPayloadBytes, TotalChunks uint64
}

func (m Manifest) valid() bool {
	n := uint64(m.NumTensors)
	return n > 0 && n <= maxTensors &&
		m.TotalPayloadBytes%4 == 0 && m.TotalPayloadBytes >= 4*n &&
		m.TotalPayloadBytes <= 256<<30 && m.TotalChunks >= n &&
		m.TotalChunks <= m.TotalPayloadBytes/4 &&
		m.TotalChunks <= (m.TotalPayloadBytes+chunkBytes-1)/chunkBytes+n-1
}

type Tensor struct {
	evalvm.TensorLeafFields
	ChunkRoot ncrypto.Hash
}

func (t Tensor) count() uint64     { return (t.ByteLen + chunkBytes - 1) / chunkBytes }
func (t Tensor) size(c uint64) int { return int(min(chunkBytes, t.ByteLen-c*chunkBytes)) }
func (t Tensor) valid() bool {
	words := uint64(t.Rows) * uint64(t.Cols)
	return words > 0 && words <= math.MaxUint32 && t.ByteLen == words*4 &&
		evalvm.ValidateTensorFormatAlignmentV11(evalvm.WeightTensor{Cols: t.Cols, Format: t.Format}) == nil
}

// SPEC-003 §4.7. Keep the echoed fields flat in gob messages.
type TableRequest struct {
	WeightRoot ncrypto.Hash
	Level      uint8
	Index      uint32
}
type TableNode struct {
	WeightRoot ncrypto.Hash
	Level      uint8
	Index      uint32
	Found      bool
	Entries    [][53]byte
	Proof      []ncrypto.Hash
}
type WeightRequest struct {
	WeightRoot  ncrypto.Hash
	TensorIndex uint32
	Level       uint8
	Index       uint32
}
type WeightNode struct {
	WeightRoot  ncrypto.Hash
	TensorIndex uint32
	Level       uint8
	Index       uint32
	Found       bool
	Chunks      [][]byte
	Proof       []ncrypto.Hash
}

// span derives the only admissible response length from the local commitment.
func span(level uint8, index uint32, n uint64) (uint64, int) {
	start := uint64(index) << level
	if level > maxLevel || start >= n || n > maxChunksPerTensor {
		return 0, 0
	}
	return start, int(min(uint64(1)<<level, n-start))
}

// VerifyNodeProof implements SPEC-006 §6.4.2. The subtree value already
// contains the leaf wrapping. Odd trailing nodes consume no sibling.
func VerifyNodeProof(root, value ncrypto.Hash, level uint8, index uint32, n uint64, proof []ncrypto.Hash) bool {
	if _, count := span(level, index, n); count == 0 || len(proof) > 22 {
		return false
	}
	fn, sn := uint64(index), (n-1)>>level
	for sn > 0 {
		if fn&1 != 0 || fn < sn {
			if len(proof) == 0 {
				return false
			}
			if fn&1 != 0 {
				value = ncrypto.HashMerkleNode(proof[0], value)
			} else {
				value = ncrypto.HashMerkleNode(value, proof[0])
			}
			proof = proof[1:]
		}
		fn >>= 1
		sn >>= 1
	}
	return len(proof) == 0 && value == root
}

func verifyTable(m Manifest, q TableRequest, r TableNode) ([]Tensor, error) {
	start, count := span(q.Level, q.Index, uint64(m.NumTensors))
	if count == 0 || q.WeightRoot != m.WeightRoot || (TableRequest{r.WeightRoot, r.Level, r.Index}) != q || len(r.Proof) > 16 {
		return nil, ErrInvalidNode
	}
	if !r.Found && len(r.Entries) == 0 && len(r.Proof) == 0 {
		return nil, ErrUnavailable
	}
	if !r.Found || len(r.Entries) != count {
		return nil, ErrInvalidNode
	}
	leaves := make([]ncrypto.Hash, count)
	entries := make([]Tensor, count)
	be := binary.BigEndian
	for i, b := range r.Entries {
		t := Tensor{evalvm.TensorLeafFields{Index: be.Uint32(b[:4]), Rows: be.Uint32(b[4:8]), Cols: be.Uint32(b[8:12]), Format: evalvm.TensorFormat(b[12]), ByteLen: be.Uint64(b[13:21])}, ncrypto.Hash(b[21:])}
		if uint64(t.Index) != start+uint64(i) {
			return nil, ErrInvalidNode
		}
		leaves[i] = evalvm.ComputeTensorLeaf(t.TensorLeafFields, t.ChunkRoot)
		entries[i] = t
	}
	if !VerifyNodeProof(m.WeightRoot, ncrypto.ComputeMerkleRoot(leaves), q.Level, q.Index, uint64(m.NumTensors), r.Proof) {
		return nil, ErrInvalidNode
	}
	// A faithful response can prove an unusable table. Do not blame the
	// serving peer for a candidate's committed shape or format.
	for _, t := range entries {
		if !t.valid() {
			return nil, ErrManifest
		}
	}
	return entries, nil
}

func verifyWeight(t Tensor, q WeightRequest, r WeightNode) error {
	start, count := span(q.Level, q.Index, t.count())
	if count == 0 || t.Index != q.TensorIndex || (WeightRequest{r.WeightRoot, r.TensorIndex, r.Level, r.Index}) != q || len(r.Proof) > 22 {
		return ErrInvalidNode
	}
	if !r.Found && len(r.Chunks) == 0 && len(r.Proof) == 0 {
		return ErrUnavailable
	}
	if !r.Found || len(r.Chunks) != count {
		return ErrInvalidNode
	}
	leaves := make([]ncrypto.Hash, count)
	for i, data := range r.Chunks {
		c := start + uint64(i)
		if len(data) != t.size(c) {
			return ErrInvalidNode
		}
		leaves[i] = evalvm.HashWeightChunk(c, data)
	}
	if !VerifyNodeProof(t.ChunkRoot, ncrypto.ComputeMerkleRoot(leaves), q.Level, q.Index, t.count(), r.Proof) {
		return ErrInvalidNode
	}
	return nil
}
