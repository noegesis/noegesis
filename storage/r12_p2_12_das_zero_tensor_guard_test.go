package storage_test

import (
	"errors"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

// TestR12_P2_12_ZeroTensorRejectedAtBrainValidateAndPutBrain covers the n == 0
// tensor boundary omitted by the Round-11 fuzz generator (`n := 1 + rng.Intn(6)`):
// both evalvm.Brain.Validate and storage.CASStore.PutBrain MUST reject zero-tensor
// brains independently of the wire codec so a future codec change can never
// admit a brain that triggers fatal ErrInternalDASInvariant during canary screening.
func TestR12_P2_12_ZeroTensorRejectedAtBrainValidateAndPutBrain(t *testing.T) {
	b := &evalvm.Brain{
		Name: "zero-tensor-brain",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
		},
		Weights: &evalvm.Weights{Tensors: nil},
	}

	if _, err := b.Validate(evalvm.TierDesktop()); !errors.Is(err, evalvm.ErrEmptyTensor) {
		t.Fatalf("Brain.Validate must reject zero-tensor brain with ErrEmptyTensor, got %v", err)
	}
	if _, err := b.Validate(evalvm.TierEdge()); !errors.Is(err, evalvm.ErrEmptyTensor) {
		t.Fatalf("Brain.Validate(Edge) must reject zero-tensor brain with ErrEmptyTensor, got %v", err)
	}

	cas := storage.NewCASStore()
	if _, _, err := cas.PutBrain(b); !errors.Is(err, evalvm.ErrEmptyTensor) {
		t.Fatalf("CASStore.PutBrain must reject zero-tensor brain with ErrEmptyTensor, got %v", err)
	}
	if _, _, err := cas.NewOverlay().PutBrain(b); !errors.Is(err, evalvm.ErrEmptyTensor) {
		t.Fatalf("CASStore overlay PutBrain must reject zero-tensor brain with ErrEmptyTensor, got %v", err)
	}
}
