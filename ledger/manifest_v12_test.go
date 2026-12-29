package ledger

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func d5Golden(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/distribution_v12.json")
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]string
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func d5Manifest(t *testing.T) *BrainManifestV1 {
	t.Helper()
	raw, err := hex.DecodeString(d5Golden(t)["Manifest"])
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeBrainManifestV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// SPEC-006 §6.4.12 G1–G6. Rebuild the tensor digests from the independent
// golden-v2 input, including the short final chunk and odd-node promotion.
// G6 is a vector check only. No attestation transaction is enabled here.
func TestD5DistributionGoldens(t *testing.T) {
	g := d5Golden(t)
	check := func(name string, data []byte) {
		t.Helper()
		if hex.EncodeToString(data) != g[name] {
			t.Fatalf("%s: got %x", name, data)
		}
	}
	var tensors []ncrypto.Hash
	var total, chunks uint64
	for i, shape := range [][4]uint32{{16, 64, 1, 101}, {25, 90, 2, 202}, {27, 50, 3, 303}} {
		rows, cols, format, seed := shape[0], shape[1], shape[2], shape[3]
		tensor := evalvm.WeightTensor{Rows: rows, Cols: cols, Format: evalvm.TensorFormat(format), Values: make([]int32, rows*cols)}
		for j := range tensor.Values {
			tensor.Values[j] = int32(seed*2654435761 + uint32(j)*2246822519)
		}
		fields := tensor.LeafFields(uint32(i))
		root := tensor.ChunkRoot()
		tensors = append(tensors, evalvm.ComputeTensorLeaf(fields, root))
		total += fields.ByteLen
		chunks += uint64(tensor.NumChunks())
		if i == 1 {
			var entry []byte
			for _, v := range []uint32{1, rows, cols} {
				entry = binary.BigEndian.AppendUint32(entry, v)
			}
			entry = append(entry, byte(format))
			entry = binary.BigEndian.AppendUint64(entry, fields.ByteLen)
			check("TensorEntry", append(entry, root[:]...))
			leaves := tensor.ChunkLeaves()
			l, r := ncrypto.ComputeMerkleRoot(leaves[:2]), ncrypto.ComputeMerkleRoot(leaves[2:])
			check("WeightLeft", l[:])
			check("WeightRight", r[:])
			if ncrypto.HashMerkleNode(l, r) != root {
				t.Fatal("weight node root")
			}
		}
	}
	l, r := ncrypto.ComputeMerkleRoot(tensors[:2]), ncrypto.ComputeMerkleRoot(tensors[2:])
	check("TableLeft", l[:])
	check("TableRight", r[:])
	prog := evalvm.Program{VocabSize: 4, RegisterDims: []uint32{4}, Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias}}}
	m := &BrainManifestV1{Name: "golden-v2", Program: prog.Encode(), NumTensors: 3, TotalPayloadBytes: total, TotalChunks: chunks, WeightRoot: ncrypto.HashMerkleNode(l, r)}
	raw, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	check("Manifest", raw)
	mh := ncrypto.DomainHash(domainManifestV1, raw)
	check("ManifestHash", mh[:])
	got, err := DecodeBrainManifestV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	if !reflect.DeepEqual(m, got) {
		t.Fatalf("manifest did not round-trip or aliased input: %+v", got)
	}
	a := CandidateKeyV12(7, ncrypto.Address(bytes.Repeat([]byte{0x11}, 32)), mh)
	b := CandidateKeyV12(7, ncrypto.Address(bytes.Repeat([]byte{0x22}, 32)), mh)
	check("CandidateA", a[:])
	check("CandidateB", b[:])
	attest := binary.BigEndian.AppendUint64([]byte{1}, 7)
	attest = binary.BigEndian.AppendUint32(attest, 2)
	attest = append(attest, a[:]...)
	attest = append(attest, b[:]...)
	check("Attest", attest)
	h := ncrypto.DomainHash("noegesis/v1/tx-avail-attest", attest[1:])
	check("AttestHash", h[:])
}

func TestD5ManifestBounds(t *testing.T) {
	m := d5Manifest(t)
	raw, _ := m.Encode()
	reject := func(b []byte) {
		t.Helper()
		if _, err := DecodeBrainManifestV1(b); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("accepted malformed manifest, len=%d, err=%v", len(b), err)
		}
	}
	for end := 0; end < len(raw); end++ {
		reject(raw[:end])
	}
	reject(append(bytes.Clone(raw), 0))
	for _, off := range []int{0, 8, 16, 29, 33 + 4, 33 + 12, 33 + 18, 73} {
		bad := bytes.Clone(raw)
		binary.BigEndian.PutUint32(bad[off:], ^uint32(0))
		reject(bad)
	}
	for _, badName := range []string{"\xef\xbb\xbfhidden", "bad\xff", strings.Repeat("x", 1025)} {
		cp := *m
		cp.Name = badName
		if _, err := cp.Encode(); err == nil {
			t.Fatal("bad name")
		}
	}
	for _, mutate := range []func(*BrainManifestV1){
		func(m *BrainManifestV1) { m.Program = nil },
		func(m *BrainManifestV1) { m.Program = append(m.Program, 0) },
		func(m *BrainManifestV1) { m.Program[22] = 0xff },
		func(m *BrainManifestV1) { m.NumTensors = 0 },
		func(m *BrainManifestV1) { m.NumTensors = 65537 },
		func(m *BrainManifestV1) { m.TotalPayloadBytes = 8 },
		func(m *BrainManifestV1) { m.TotalPayloadBytes++ },
		func(m *BrainManifestV1) { m.TotalChunks = 2 },
		func(m *BrainManifestV1) { m.TotalChunks = m.TotalPayloadBytes/4 + 1 },
	} {
		cp := d5Manifest(t)
		mutate(cp)
		if _, err := cp.Encode(); err == nil {
			t.Fatalf("accepted malformed metadata: %+v", cp)
		}
	}
	// A malicious instruction may index the first entry past the table.
	for _, op := range []evalvm.Opcode{evalvm.OpEmbedLookup, evalvm.OpMatVec, evalvm.OpAddBias, evalvm.OpQMatVecQ8, evalvm.OpQMatVecQ4, evalvm.OpRMSNormQ16, evalvm.OpSSMScanStep, evalvm.OpRoPEQ16} {
		cp := d5Manifest(t)
		cp.Program[22] = byte(op)
		binary.BigEndian.PutUint16(cp.Program[29:], 3)
		if _, err := cp.Encode(); err == nil {
			t.Fatalf("op %x: out-of-range tensor accepted", op)
		}
	}
	// Exact protocol encoding ceiling, not a runnable model. Register
	// semantics and instruction/shape compatibility belong to Brain.Validate.
	m.Name = strings.Repeat("x", 1024)
	m.Program = (&evalvm.Program{StateRegs: make([]uint16, (MaxManifestProgramBytes-18)/2)}).Encode()
	raw, err := m.Encode()
	if err != nil || len(raw) != 263244 {
		t.Fatalf("maximum manifest: %d %v", len(raw), err)
	}
	if _, err := DecodeBrainManifestV1(raw); err != nil {
		t.Fatal(err)
	}
	m.Program = append(m.Program, 0)
	if _, err := m.Encode(); err == nil {
		t.Fatal("oversize program")
	}
}

func FuzzD5Manifest(f *testing.F) {
	f.Add([]byte{})
	p := evalvm.Program{VocabSize: 4, RegisterDims: []uint32{4}, Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias}}}
	m := BrainManifestV1{Program: p.Encode(), NumTensors: 1, TotalPayloadBytes: 16, TotalChunks: 1}
	raw, err := m.Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := DecodeBrainManifestV1(b)
		if err != nil {
			return
		}
		encoded, err := m.Encode()
		if err != nil || !bytes.Equal(encoded, b) {
			t.Fatal("noncanonical accepted encoding")
		}
	})
}
