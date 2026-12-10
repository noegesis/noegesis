package storage

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// A brain the VM accepts (unused Q8_B32 tensor with Cols not a multiple of 9)
// is stored fine by PutBrain but now FAILS the manifest/DAS audit -> in
// protocol.RunCanaryScreening that is a full-bond DataWithholding slash.
func TestAuditR10EManifestStricterThanVM(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format evalvm.TensorFormat
		cols   uint32
	}{{"q8_cols4", evalvm.TensorFormatQ8B32, 4}, {"q8_cols9", evalvm.TensorFormatQ8B32, 9}, {"q4_cols4", evalvm.TensorFormatQ4B32, 4}} {
		b := buildMultiTensorBrainForDASTest()
		b.Weights.Tensors = append(b.Weights.Tensors, evalvm.WeightTensor{Rows: 1, Cols: tc.cols, Format: tc.format, Values: make([]int32, tc.cols)})
		_, verr := b.Validate(evalvm.TierDesktop())
		store := NewCASStore()
		man, _, perr := store.PutBrain(b)
		var aerr error = errors.New("putbrain failed")
		if perr == nil {
			aerr = RunDASAuditAgainstRoot(store, b.WeightRoot(), man, ncrypto.DomainHash("r10e", nil), 6)
		}
		t.Logf("%s: VM.Validate=%v PutBrain=%v DASAudit=%v", tc.name, verr, perr, aerr)
		if verr == nil && perr == nil && aerr != nil {
			t.Errorf("%s: VM-valid, stored brain fails DAS audit (honest miner slashed): %v", tc.name, aerr)
		}
	}
}

func TestAuditR10EManifestAnchor(t *testing.T) {
	b := buildMultiTensorBrainForDASTest()
	store := NewCASStore()
	man, _, err := store.PutBrain(b)
	if err != nil {
		t.Fatal(err)
	}
	if man.Validate(ncrypto.Hash{}) == nil {
		t.Errorf("zero anchor accepted")
	}
	if err := man.Validate(b.WeightRoot()); err != nil {
		t.Errorf("honest anchor rejected: %v", err)
	}
	other := b.WeightRoot()
	other[0] ^= 1
	if man.Validate(other) == nil {
		t.Errorf("wrong anchor accepted")
	}
	// Legacy wrappers still self-anchor: a self-consistent forgery passes them.
	f := man.Clone()
	f.TensorMeta[1].Rows = 1
	f.TensorMeta[1].ByteLen = uint64(evalvm.WeightChunkWords) * 4
	f.TensorChunkRoots[1] = ncrypto.DomainHash("fake", nil)
	f.ChunkHashes[1] = evalvm.ComputeTensorLeaf(f.TensorMeta[1], f.TensorChunkRoots[1])
	f.WeightRoot = ncrypto.ComputeMerkleRoot(f.ChunkHashes)
	f.ChunkMerkleRoot = f.WeightRoot
	t.Logf("forgery: Validate(self)=%v Validate(committed)=%v", f.Validate(f.WeightRoot), f.Validate(b.WeightRoot()))
	if f.Validate(b.WeightRoot()) == nil {
		t.Errorf("forgery accepted against committed root")
	}
}
