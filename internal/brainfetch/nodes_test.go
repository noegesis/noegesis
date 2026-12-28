package brainfetch

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// Independent proof generation uses the existing leaf audit path, dropping
// siblings consumed strictly below the requested node.
func proof(leaves []ncrypto.Hash, level uint8, index uint32) []ncrypto.Hash {
	start := int(index) << level
	p, err := ncrypto.BuildMerkleProof(leaves, start)
	if err != nil {
		panic(err)
	}
	lower := 0
	for i, n := start, len(leaves); level > 0; level-- {
		if i^1 < n {
			lower++
		}
		i >>= 1
		n = (n + 1) >> 1
	}
	return p.Siblings[lower:]
}

type fixture struct {
	m       Manifest
	tensors []evalvm.WeightTensor
	entries [][53]byte
	leaves  []ncrypto.Hash
}

func newFixture(tensors ...evalvm.WeightTensor) *fixture {
	f := &fixture{tensors: tensors}
	for i, t := range tensors {
		idx := uint32(i)
		fields := t.LeafFields(idx)
		var entry [53]byte
		be := binary.BigEndian
		be.PutUint32(entry[:4], idx)
		be.PutUint32(entry[4:8], fields.Rows)
		be.PutUint32(entry[8:12], fields.Cols)
		entry[12] = byte(fields.Format)
		be.PutUint64(entry[13:21], fields.ByteLen)
		root := t.ChunkRoot()
		copy(entry[21:], root[:])
		f.entries = append(f.entries, entry)
		f.leaves = append(f.leaves, t.LeafHash(idx))
		f.m.TotalPayloadBytes += fields.ByteLen
		f.m.TotalChunks += uint64(t.NumChunks())
	}
	f.m.WeightRoot = ncrypto.ComputeMerkleRoot(f.leaves)
	f.m.NumTensors = uint32(len(tensors))
	return f
}
func goldenFixture() *fixture {
	tensors := []evalvm.WeightTensor{
		{Rows: 16, Cols: 64, Format: evalvm.TensorFormatDenseQ16},
		{Rows: 25, Cols: 90, Format: evalvm.TensorFormatQ8B32},
		{Rows: 27, Cols: 50, Format: evalvm.TensorFormatQ4B32},
	}
	for i := range tensors {
		t := &tensors[i]
		for j := uint32(0); j < t.Rows*t.Cols; j++ {
			t.Values = append(t.Values, int32(uint32(i+1)*101*2654435761+j*2246822519))
		}
	}
	return newFixture(tensors...)
}
func (f *fixture) Table(_ context.Context, q TableRequest) (TableNode, error) {
	first := int(q.Index) << q.Level
	end := min(first+1<<q.Level, len(f.entries))
	return TableNode{q.WeightRoot, q.Level, q.Index, true, append([][53]byte(nil), f.entries[first:end]...), proof(f.leaves, q.Level, q.Index)}, nil
}
func (f *fixture) Weight(_ context.Context, q WeightRequest) (WeightNode, error) {
	t := f.tensors[q.TensorIndex]
	first := int(q.Index) << q.Level
	end := min(first+1<<q.Level, t.NumChunks())
	r := WeightNode{q.WeightRoot, q.TensorIndex, q.Level, q.Index, true, nil, proof(t.ChunkLeaves(), q.Level, q.Index)}
	for i := first; i < end; i++ {
		b, err := t.ChunkBytes(uint64(i))
		if err != nil {
			return WeightNode{}, err
		}
		r.Chunks = append(r.Chunks, b)
	}
	return r, nil
}
func (f *fixture) Penalize() { panic("unexpected penalty on honest source") }

func TestGoldenNodes(t *testing.T) {
	f := goldenFixture()
	if f.m.WeightRoot.Hex() != "dbc7dc4fa4ab1dcdf4400454caf923514c3de9605e047038dc4c2e16dc6f1af8" ||
		hex.EncodeToString(f.entries[1][:]) != "00000001000000190000005a020000000000002328fa4890c66c1d6f1b6e69de8d707cf4b2ac9ff8c4367f4bd2bf44ed1fe11c3524" {
		t.Fatal("G2")
	}
	for _, g := range []struct {
		leaves      []ncrypto.Hash
		left, right string
	}{
		{f.leaves, "a2f1fc4d3ca7f669e058417163323b995010ecb03afe4370369db81b53555910", "d4161e13e3230fdfed97f98bc2043bdc22e0c5be602d6ccb457b1d66f62f2e8a"},
		{f.tensors[1].ChunkLeaves(), "efd570fd63ef9ac848f008d4e385a40ad8d8ccd0650470b9b7ac5bab22cce331", "7a33995c82a4946d44aca99c3ae9c6d3ae5f600f0f24c1530f5a28afa2ed6133"},
	} {
		left, right := ncrypto.ComputeMerkleRoot(g.leaves[:2]), ncrypto.ComputeMerkleRoot(g.leaves[2:])
		root := ncrypto.ComputeMerkleRoot(g.leaves)
		if left.Hex() != g.left || right.Hex() != g.right || !VerifyNodeProof(root, left, 1, 0, 3, []ncrypto.Hash{right}) ||
			!VerifyNodeProof(root, right, 1, 1, 3, []ncrypto.Hash{left}) || !VerifyNodeProof(root, right, 0, 2, 3, []ncrypto.Hash{left}) {
			t.Fatal("G3/G4")
		}
		for _, x := range []struct {
			level uint8
			index uint32
		}{{1, 0}, {1, 2}, {0, 1}, {11, 1}, {255, 1}} {
			if VerifyNodeProof(root, right, x.level, x.index, 3, []ncrypto.Hash{left}) {
				t.Fatalf("accepted wrong position %+v", x)
			}
		}
		if VerifyNodeProof(root, right, 1, 1, 3, []ncrypto.Hash{left, left}) || VerifyNodeProof(root, right, 1, 1, 3, nil) {
			t.Fatal("unused or missing sibling")
		}
	}
}

func TestNodeGeometryAndFaults(t *testing.T) {
	f := goldenFixture()
	tq := TableRequest{f.m.WeightRoot, 1, 0}
	table, _ := f.Table(t.Context(), tq)
	ts, err := verifyTable(f.m, tq, table)
	if err != nil {
		t.Fatal(err)
	}
	for i, bad := range []func(*TableNode){
		func(r *TableNode) { r.WeightRoot[0] ^= 1 }, func(r *TableNode) { r.Index++ }, func(r *TableNode) { r.Level++ },
		func(r *TableNode) { r.Found = false }, func(r *TableNode) { r.Entries = r.Entries[:1] },
		func(r *TableNode) { r.Proof = make([]ncrypto.Hash, 17) }, func(r *TableNode) { r.Entries[0][3] = 1 },
		func(r *TableNode) { r.Entries[1][50] ^= 1 }, func(r *TableNode) { r.Proof[0][3] ^= 1 },
	} {
		r, _ := f.Table(t.Context(), tq)
		bad(&r)
		if _, err := verifyTable(f.m, tq, r); !errors.Is(err, ErrInvalidNode) {
			t.Fatalf("table fault %d: %v", i, err)
		}
	}
	q := WeightRequest{f.m.WeightRoot, 1, 1, 1}
	good, _ := f.Weight(t.Context(), q)
	if err := verifyWeight(ts[1], q, good); err != nil {
		t.Fatal(err)
	}
	for i, bad := range []func(*WeightNode){
		func(r *WeightNode) { r.WeightRoot[0] ^= 1 }, func(r *WeightNode) { r.Index++ }, func(r *WeightNode) { r.Level++ }, func(r *WeightNode) { r.TensorIndex++ },
		func(r *WeightNode) { r.Found = false }, func(r *WeightNode) { r.Chunks = nil },
		func(r *WeightNode) { r.Proof = make([]ncrypto.Hash, 23) }, func(r *WeightNode) { r.Chunks[0][0] ^= 1 },
		func(r *WeightNode) { r.Chunks[0] = make([]byte, 4096) }, func(r *WeightNode) { r.Proof[0][3] ^= 1 },
	} {
		r, _ := f.Weight(t.Context(), q)
		bad(&r)
		if err := verifyWeight(ts[1], q, r); !errors.Is(err, ErrInvalidNode) {
			t.Fatalf("weight fault %d: %v", i, err)
		}
	}
	if _, count := span(10, math.MaxUint32, 1); count != 0 {
		t.Fatal("wrapped index")
	}
	if _, count := span(0, 0, 0); count != 0 {
		t.Fatal("empty tree")
	}
	if _, count := span(10, 4095, maxChunksPerTensor); count != 1024 {
		t.Fatal("max tensor")
	}
	if _, count := span(10, 4096, maxChunksPerTensor); count != 0 {
		t.Fatal("past end")
	}
}

func TestProofAcrossOddWidths(t *testing.T) {
	leaves := make([]ncrypto.Hash, 37)
	for i := range leaves {
		leaves[i][0] = byte(i)
	}
	for n := 1; n <= len(leaves); n++ {
		root := ncrypto.ComputeMerkleRoot(leaves[:n])
		for level := uint8(0); level <= maxLevel; level++ {
			for first := 0; first < n; first += 1 << level {
				idx := uint32(first) >> level
				value := ncrypto.ComputeMerkleRoot(leaves[first:min(n, first+1<<level)])
				if !VerifyNodeProof(root, value, level, idx, uint64(n), proof(leaves[:n], level, idx)) {
					t.Fatalf("n=%d level=%d index=%d", n, level, idx)
				}
			}
		}
	}
}
