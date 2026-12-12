package protocol

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func makeA7Key(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("a7-test-key", []byte(label)))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func makeA7UniformBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Name: "a7-uniform-base",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, 4)}},
		},
	}
}

func makeA7StrongBrain() *evalvm.Brain {
	// Predicts token (prev+1)%4 strongly via 4x4 embedding lookup
	vals := make([]int32, 16)
	for prev := 0; prev < 4; prev++ {
		next := (prev + 1) % 4
		vals[prev*4+next] = 3 * evalvm.Scale
	}
	return &evalvm.Brain{
		Name: "a7-strong-honest",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: vals}},
		},
	}
}

// TestA7AdversarialBondedWinnerLiarSlashedWithoutChallenger verifies Phase A7 (E1):
// Even with NO third-party challenger during Stage 6, a bonded miner who passes
// Canary honestly but lies about ClaimedFullLoss (or ClaimedTraceRoot) is caught
// unconditionally by Stage 7 full re-verification, slashed 100% of its bond,
// receives 0 minted NOE, and yields to the honest runner-up.
func TestA7AdversarialBondedWinnerLiarSlashedWithoutChallenger(t *testing.T) {
	policy := DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2
	canary := &evalvm.Exam{Name: "a7-canary", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1}}
	full := &evalvm.Exam{Name: "a7-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3}}

	liar := makeA7Key(t, "bonded-liar")
	traceLiar := makeA7Key(t, "bonded-trace-liar")
	honest := makeA7Key(t, "honest-runnerup")

	led := NewLedger()
	led.CreditGenesis(liar.Address, 500*NoetsPerNOE)
	led.CreditGenesis(traceLiar.Address, 500*NoetsPerNOE)
	led.CreditGenesis(honest.Address, 500*NoetsPerNOE)

	base := makeA7UniformBrain()
	liarBrain := makeA7UniformBrain()
	liarBrain.Name = "a7-liar-copy"
	strongBrain := makeA7StrongBrain()

	eng, err := NewEpochEngine(1, policy, led, base)
	if err != nil {
		t.Fatal(err)
	}

	nonceLiar := ncrypto.DomainHash("a7-nonce", []byte("liar"))
	nonceTrace := ncrypto.DomainHash("a7-nonce", []byte("trace"))
	nonceHonest := ncrypto.DomainHash("a7-nonce", []byte("honest"))

	commitFor := func(kp *ncrypto.KeyPair, b *evalvm.Brain, nonce ncrypto.Hash) {
		ch := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			ArchHash:   b.ArchHash(),
			WeightRoot: b.WeightRoot(),
			MinerAddr:  kp.Address,
			Tier:       policy.Tier.TierID,
			Epoch:      1,
			Nonce:      nonce,
		})
		sc, err := ncrypto.SignCommitment(kp, policy.Tier.TierID, 1, policy.MinBondNoets, ch)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.SubmitCommitment(sc); err != nil {
			t.Fatal(err)
		}
	}
	commitFor(liar, liarBrain, nonceLiar)
	commitFor(traceLiar, strongBrain, nonceTrace)
	commitFor(honest, strongBrain, nonceHonest)

	if err := eng.FinalizeFutureReality(ncrypto.DomainHash("a7-seed", []byte("1")), canary, full); err != nil {
		t.Fatal(err)
	}

	// Evaluate honest canary/full results
	liarCanary, err := evalvm.Evaluate(liarBrain, canary, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	strongCanary, err := evalvm.Evaluate(strongBrain, canary, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	strongFull, err := evalvm.Evaluate(strongBrain, full, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}

	// Attack 1: Bonded liar reports honest canary loss, but lies that FullLoss = 1 (claiming max reward!)
	revLiar, err := SignReveal(liar, policy.Tier.TierID, 1, liarBrain, nonceLiar,
		liarCanary.LossInt64, 1, ncrypto.DomainHash("fake-trace", []byte("1")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitReveal(revLiar); err != nil {
		t.Fatal(err)
	}

	// Attack 2: Bonded trace-liar reports true FullLoss-1 and corrupted TraceRoot
	badTrace := strongFull.TraceRoot
	badTrace[0] ^= 0xFF
	revTrace, err := SignReveal(traceLiar, policy.Tier.TierID, 1, strongBrain, nonceTrace,
		strongCanary.LossInt64, strongFull.LossInt64-1, badTrace, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitReveal(revTrace); err != nil {
		t.Fatal(err)
	}

	// Honest runner-up reports exact true FullLoss and TraceRoot
	revHonest, err := SignReveal(honest, policy.Tier.TierID, 1, strongBrain, nonceHonest,
		strongCanary.LossInt64, strongFull.LossInt64, strongFull.TraceRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitReveal(revHonest); err != nil {
		t.Fatal(err)
	}

	if err := eng.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}

	// Verify that BEFORE Stage 7, the bonded liar is provisionally #1 (and NOBODY challenges!)
	if pw := eng.ProvisionalWinner(); pw == nil || pw.Commitment.MinerAddr != liar.Address {
		t.Fatalf("expected bonded liar to be provisional #1 before Stage 7, got %+v", pw)
	}

	// Skip Stage 6 completely (ZERO challengers!) -> run Stage 7 FinalizeRatchetAndMint!
	summary, err := eng.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatalf("FinalizeRatchetAndMint: %v", err)
	}

	// 1. Both bonded liars MUST be slashed 100% of their 100 NOE bond with 0 reward
	for _, addr := range []ncrypto.Address{liar.Address, traceLiar.Address} {
		rec := eng.candidates[addr]
		if rec.Status != StatusFraudSlash {
			t.Fatalf("bonded liar %s status = %s, want StatusFraudSlash", addr.Short(), rec.Status)
		}
		if rec.BondSlashed != policy.MinBondNoets || rec.RewardMinted != 0 {
			t.Fatalf("bonded liar %s slashed=%d reward=%d, want slashed=%d reward=0",
				addr.Short(), rec.BondSlashed, rec.RewardMinted, policy.MinBondNoets)
		}
		if led.BalanceOf(addr) != 400*NoetsPerNOE {
			t.Fatalf("bonded liar %s balance=%d, want 400 NOE (100 NOE slashed)", addr.Short(), led.BalanceOf(addr))
		}
	}

	// 2. Honest runner-up MUST be promoted, awarded minted NOE, and bond returned
	if !summary.Breakthrough || summary.WinnerAddr == nil || *summary.WinnerAddr != honest.Address {
		t.Fatalf("expected honest runner-up promoted as winner, got summary=%+v", summary)
	}
	if summary.WinnerFullLoss != strongFull.LossInt64 {
		t.Fatalf("summary.WinnerFullLoss = %d, want verified %d", summary.WinnerFullLoss, strongFull.LossInt64)
	}
	if summary.MintedNoets == 0 {
		t.Fatalf("expected positive reward minted to honest runner-up")
	}
	if led.BalanceOf(honest.Address) != 500*NoetsPerNOE+summary.MintedNoets {
		t.Fatalf("honest winner balance mismatch: got %d, want %d", led.BalanceOf(honest.Address), 500*NoetsPerNOE+summary.MintedNoets)
	}
	if err := led.CheckConservation(); err != nil {
		t.Fatalf("ledger conservation failed after Stage 7 bonded slash: %v", err)
	}
}
