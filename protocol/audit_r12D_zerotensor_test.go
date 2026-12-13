package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

// Round-12 auditor D, PR #56: documents that the "local DAS failure can only be
// a node bug" premise is enforced OUTSIDE the epoch engine. A miner-signed
// reveal whose Brain has zero weight tensors passes SubmitReveal (PutBrain
// accepts it) and then makes RunCanaryScreening return ErrInternalDASInvariant
// for every node -> the H_reveal block cannot be built or verified anywhere.
// Today the only thing preventing this from being a remote chain halt is
// miner/codec.go DecodeBrainReader's `numTensors == 0` reject (wire ingress).
// This test is EXPECTED to fail (i.e. report the halt) while SubmitReveal/
// PutBrain do not themselves reject such a brain.
func TestAuditR12D_ZeroTensorRevealMustNotHaltCanary(t *testing.T) {
	policy := DefaultEdgePolicy()
	led := NewLedger()
	evil := testKey(t, 0xE7)
	led.CreditGenesis(evil.Address, 500*NoetsPerNOE)
	eng, err := NewEpochEngine(1, policy, led, makeTestBaseline(4))
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.EnableDAS(storage.NewCASStore(), 4); err != nil {
		t.Fatal(err)
	}
	b := makeTestGoodBrain()
	b.Weights = &evalvm.Weights{} // zero tensors
	nonce := [ncrypto.NonceSize]byte{0x5a}
	c := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: evil.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: b.ArchHash(), WeightRoot: b.WeightRoot(), Nonce: nonce})
	sc, _ := ncrypto.SignCommitment(evil, policy.Tier.TierID, 1, policy.MinBondNoets, c)
	if err := eng.SubmitCommitment(sc); err != nil {
		t.Fatal(err)
	}
	canary := &evalvm.Exam{Name: "c", Tokens: []uint32{0, 1, 2, 3}}
	full := &evalvm.Exam{Name: "f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	if err := eng.FinalizeFutureReality(ncrypto.DomainHash("bh", []byte("z")), canary, full); err != nil {
		t.Fatal(err)
	}
	rev, err := SignReveal(evil, policy.Tier.TierID, 1, b, nonce, 0, 0, ncrypto.Hash{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitReveal(rev); err != nil {
		t.Logf("SubmitReveal rejected zero-tensor brain (good): %v", err)
		return
	}
	err = eng.RunCanaryScreening()
	if errors.Is(err, ErrInternalDASInvariant) {
		t.Fatalf("attacker-controlled zero-tensor reveal accepted by SubmitReveal then turned into node-fatal ErrInternalDASInvariant: %v", err)
	}
	t.Logf("RunCanaryScreening err=%v status=%s", err, eng.candidates[evil.Address].Status)
}
