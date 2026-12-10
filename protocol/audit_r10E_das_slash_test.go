package protocol

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/storage"
)

// End-to-end: an honest, VM-valid brain carrying an unused Q8_B32 tensor whose
// Cols is not a multiple of 9 is full-bond slashed as DATA_WITHHOLDING by the
// new format-aware Manifest.Validate (8580621) — a new slashing rule on the
// node path (node.go EnableDAS unconditional).
func TestAuditR10EVMValidBrainSlashedByManifestRule(t *testing.T) {
	for _, cols := range []uint32{9, 4} {
		pol := makeTestPolicy()
		miner := makeMinerKey(t, "r10e-miner")
		futureHash := ncrypto.DomainHash("r10e", []byte("h"))
		var nonce [ncrypto.NonceSize]byte
		nonce[0] = 0x42
		led := NewLedger()
		led.CreditGenesis(miner.Address, 1_000*NoetsPerNOE)
		eng, err := NewEpochEngine(1, pol, led, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.EnableDAS(storage.NewCASStore(), 2); err != nil {
			t.Fatal(err)
		}
		brain := testfixtures.NewBigramBrain()
		brain.Weights.Tensors = append(brain.Weights.Tensors, evalvm.WeightTensor{Rows: 1, Cols: cols, Format: evalvm.TensorFormatQ8B32, Values: make([]int32, cols)})
		if _, err := brain.Validate(pol.Tier); err != nil {
			t.Fatalf("cols=%d: VM rejects brain: %v", cols, err)
		}
		ch := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: miner.Address, Tier: pol.Tier.TierID, Epoch: 1, ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(), Nonce: nonce})
		sc, err := ncrypto.SignCommitment(miner, pol.Tier.TierID, 1, pol.MinBondNoets, ch)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.SubmitCommitment(sc); err != nil {
			t.Fatal(err)
		}
		canary, full := makeCyclicExam("canary", 64), makeCyclicExam("full", 256)
		if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
			t.Fatal(err)
		}
		ce, err1 := evalvm.Evaluate(brain, canary, pol.Tier)
		fe, err2 := evalvm.Evaluate(brain, full, pol.Tier)
		if err1 != nil || err2 != nil {
			t.Fatalf("cols=%d: VM eval failed %v %v", cols, err1, err2)
		}
		rev, err := SignReveal(miner, pol.Tier.TierID, 1, brain, nonce, ce.LossInt64, fe.LossInt64, fe.TraceRoot, fe.StepCheckpoints)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.SubmitReveal(rev); err != nil {
			t.Fatalf("cols=%d: SubmitReveal: %v", cols, err)
		}
		if err := eng.RunCanaryScreening(); err != nil {
			t.Fatal(err)
		}
		rec := eng.candidates[miner.Address]
		t.Logf("cols=%d status=%s slashed=%d reason=%q", cols, rec.Status, rec.BondSlashed, rec.Reason)
		if rec.Status == StatusDataWithholdingSlash {
			t.Errorf("cols=%d: VM-valid honest reveal full-bond slashed as data withholding", cols)
		}
	}
}

func TestAuditR10EMaxDocBytesSingleSource(t *testing.T) {
	p := DefaultExamOracleParams()
	if p.MaxDocBytes != 65536 {
		t.Fatalf("default MaxDocBytes %d", p.MaxDocBytes)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("default rejected: %v", err)
	}
	p.MaxDocBytes = evalvm.MaxDocBytes + 1
	if p.Validate() == nil {
		t.Fatalf("MaxDocBytes > evalvm cap accepted")
	}
}
