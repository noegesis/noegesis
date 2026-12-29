package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func TestV11_22_EpochGasAndRevealDomain(t *testing.T) {
	policy := DefaultEdgePolicy()
	policy.Tier.MaxGasPerToken = 12
	baseline := makeTestBaseline(4)
	candidate := baseline.Clone()
	candidate.Program.Instructions = append(candidate.Program.Instructions, candidate.Program.Instructions[0])
	balances := NewLedger()
	if _, err := NewEpochEngine(1, policy, balances, candidate); !errors.Is(err, evalvm.ErrGasLimitExceed) {
		t.Fatalf("default accepted over-budget baseline: %v", err)
	}
	if _, err := NewEpochEngineV11(1, policy, balances, candidate); !errors.Is(err, evalvm.ErrGasLimitExceed) {
		t.Fatalf("v11 accepted an over-budget baseline: %v", err)
	}
	engine, err := NewEpochEngineV11(1, policy, balances, baseline)
	if err != nil {
		t.Fatal(err)
	}
	miner := testKey(t, 1)
	balances.CreditGenesis(miner.Address, policy.MinBondNoets)
	tier := policy.Tier.TierID
	nonce := [ncrypto.NonceSize]byte{1}
	commitment := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: miner.Address, Tier: tier, Epoch: 1, Nonce: nonce,
		ArchHash: candidate.ArchHash(), WeightRoot: candidate.WeightRoot(),
	})
	signed, err := ncrypto.SignCommitment(miner, tier, 1, policy.MinBondNoets, commitment)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.SubmitCommitment(signed); err != nil {
		t.Fatal(err)
	}
	exam := &evalvm.Exam{Tokens: []uint32{0, 1, 2, 3}}
	if err := engine.FinalizeFutureReality(ncrypto.Hash{1}, exam, exam); err != nil {
		t.Fatal(err)
	}
	// Score off-chain with a generous limit. On-chain the narrower v11 budget must still apply.
	score, err := evalvm.Evaluate(candidate, exam, evalvm.TierEdge())
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := SignRevealV10(miner, tier, 1, candidate, nonce, score.LossInt64, score.LossInt64, score.TraceRoot, score.StepCheckpoints)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.SubmitReveal(legacy); err == nil {
		t.Fatal("v11 accepted a legacy signature")
	}
	reveal, err := SignRevealV11(miner, tier, 1, candidate, nonce, score.LossInt64, score.LossInt64, score.TraceRoot, score.StepCheckpoints)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.SubmitReveal(reveal); err != nil {
		t.Fatal(err)
	}
	dryRun := engine.CloneForDryRun(balances.Clone())
	for _, run := range []*EpochEngine{dryRun, engine} {
		if err := run.RunCanaryScreening(); err != nil {
			t.Fatal(err)
		}
		record := run.candidates[miner.Address]
		if record.Status != StatusCanarySlash || record.BondSlashed != policy.MinBondNoets || run.ledger.LockedBondOf(miner.Address) != 0 {
			t.Fatalf("over-budget reveal survived: status=%v slash=%d", record.Status, record.BondSlashed)
		}
		if run == dryRun && balances.LockedBondOf(miner.Address) != policy.MinBondNoets {
			t.Fatal("dry run spent the live bond")
		}
	}
}
