package storage_test

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/storage"
)

// Documents that the r11 guard invariant (Brain.Validate ok => PutBrain && DAS
// ok) is FALSE for a zero-tensor brain: Brain.Validate and PutBrain both accept
// it, DAS fails. Only miner.DecodeBrain's numTensors==0 reject keeps it off-chain.
// Incorporated verbatim from r12repro/D/storage/audit_r12D_dasfuzz2_test.go::TestAuditR12D_ZeroTensorVMValidBreaksR11Invariant.
func TestAuditR12D_ZeroTensorVMValidBreaksR11Invariant(t *testing.T) {
	b := &evalvm.Brain{Name: "z", Program: &evalvm.Program{VocabSize: 4, RegisterDims: []uint32{4}, OutputReg: 0}, Weights: &evalvm.Weights{}}
	_, verr := b.Validate(evalvm.TierDesktop())
	cas := storage.NewCASStore()
	m, _, perr := cas.PutBrain(b)
	var derr error = storage.ErrManifestMismatch
	if perr == nil {
		derr = storage.RunDASAuditAgainstRoot(cas, b.WeightRoot(), m, ncrypto.Hash{1}, 4)
	}
	raw, eerr := miner.EncodeBrain(b)
	var decErr error
	if eerr == nil {
		_, decErr = miner.DecodeBrain(raw)
	}
	t.Logf("zero-tensor: Brain.Validate=%v PutBrain=%v DAS=%v Encode=%v Decode=%v", verr, perr, derr, eerr, decErr)
	if decErr == nil && eerr == nil {
		t.Fatalf("HALT: zero-tensor brain survives codec")
	}
	if verr == nil && perr == nil && derr != nil {
		t.Errorf("r11 guard invariant violated (VM-valid zero-tensor brain: PutBrain ok, DAS fails) -- reachable only if codec reject is removed")
	}
}
