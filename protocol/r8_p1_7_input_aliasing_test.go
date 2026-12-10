package protocol

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/storage"
)

func makeCyclicExam(name string, length int) *evalvm.Exam {
	toks := make([]uint32, length)
	for i := range toks {
		toks[i] = uint32(i % 4)
	}
	return &evalvm.Exam{Name: name, Tokens: toks}
}

func makeTestPolicy() NichePolicy {
	p := DefaultEdgePolicy().WithPhaseDurations(TestnetPhaseDurations())
	p.SignificanceBatchBytes = 16
	p.SignificanceMinBatches = 4
	return p
}

func makeMinerKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := ncrypto.DomainHash("test/r8-p1-7-protocol", []byte(label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func mutateBrainAggressively(b *evalvm.Brain) {
	b.Name = "MUTATED-CALLER-BRAIN"
	if b.Program != nil {
		if len(b.Program.RegisterDims) > 0 {
			b.Program.RegisterDims[0] = 9999
		}
		if len(b.Program.Instructions) > 0 {
			b.Program.Instructions[0].Dst = 99
		}
	}
	if b.Weights != nil && len(b.Weights.Tensors) > 0 && len(b.Weights.Tensors[0].Values) > 0 {
		b.Weights.Tensors[0].Values[0] ^= 0x12345678
	}
}

// TestR8_P1_7_NewEpochEngineAndProtocolInputsCloneOnEntry verifies Round-8 P1 #7
// by behavior: mutating caller-owned baseline, SignedCommitment, canary/full exams,
// RevealSubmission (including Brain), and returned EpochSummary after handing them
// to EpochEngine leaves consensus baseline, summary, and ledger balances identical
// to an unmutated control engine.
func TestR8_P1_7_NewEpochEngineAndProtocolInputsCloneOnEntry(t *testing.T) {
	pol := makeTestPolicy()
	miner := makeMinerKey(t, "miner-1")
	futureHash := ncrypto.DomainHash("test/r8-p1-7-future", []byte("h-exam"))
	var nonce [ncrypto.NonceSize]byte
	nonce[0] = 0x42

	runEngine := func(mutateCaller bool) (*EpochEngine, *EpochSummary, *Ledger) {
		led := NewLedger()
		led.CreditGenesis(miner.Address, 1_000*NoetsPerNOE)

		baseBrain := testfixtures.NewGenesisUniformBrain()
		eng, err := NewEpochEngine(1, pol, led, baseBrain)
		if err != nil {
			t.Fatalf("NewEpochEngine: %v", err)
		}
		if mutateCaller {
			mutateBrainAggressively(baseBrain)
		}

		winnerBrain := testfixtures.NewBigramBrain()
		commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr:  miner.Address,
			Tier:       pol.Tier.TierID,
			Epoch:      1,
			ArchHash:   winnerBrain.ArchHash(),
			WeightRoot: winnerBrain.WeightRoot(),
			Nonce:      nonce,
		})
		sc, err := ncrypto.SignCommitment(miner, pol.Tier.TierID, 1, pol.MinBondNoets, commitHash)
		if err != nil {
			t.Fatalf("SignCommitment: %v", err)
		}
		if err := eng.SubmitCommitment(sc); err != nil {
			t.Fatalf("SubmitCommitment: %v", err)
		}
		if mutateCaller {
			sc.Bond = 999_999
			sc.Signature[0] ^= 0xFF
			sc.MinerPubKey[0] ^= 0xFF
		}

		canary := makeCyclicExam("canary", 64)
		full := makeCyclicExam("full", 256)
		if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
			t.Fatalf("FinalizeFutureReality: %v", err)
		}
		if mutateCaller {
			canary.Name = "MUTATED"
			canary.Tokens[0] = 3
			full.Name = "MUTATED"
			full.Tokens[0] = 3
		}

		canaryEval, err := evalvm.Evaluate(winnerBrain, makeCyclicExam("canary", 64), pol.Tier)
		if err != nil {
			t.Fatalf("eval canary: %v", err)
		}
		fullEval, err := evalvm.Evaluate(winnerBrain, makeCyclicExam("full", 256), pol.Tier)
		if err != nil {
			t.Fatalf("eval full: %v", err)
		}
		rev, err := SignReveal(miner, pol.Tier.TierID, 1, winnerBrain, nonce,
			canaryEval.LossInt64, fullEval.LossInt64, fullEval.TraceRoot, fullEval.StepCheckpoints)
		if err != nil {
			t.Fatalf("SignReveal: %v", err)
		}
		if err := eng.SubmitReveal(rev); err != nil {
			t.Fatalf("SubmitReveal: %v", err)
		}
		if mutateCaller {
			mutateBrainAggressively(winnerBrain)
			rev.ClaimedFullLoss = -999999
			rev.ClaimedCanaryLoss = -999999
			rev.Signature[0] ^= 0xFF
			if len(rev.ClaimedSteps) > 0 {
				rev.ClaimedSteps[0][0] ^= 0xFF
			}
		}

		if err := eng.RunCanaryScreening(); err != nil {
			t.Fatalf("RunCanaryScreening: %v", err)
		}
		if err := eng.RunDeterministicRanking(); err != nil {
			t.Fatalf("RunDeterministicRanking: %v", err)
		}
		sum, err := eng.FinalizeRatchetAndMint()
		if err != nil {
			t.Fatalf("FinalizeRatchetAndMint: %v", err)
		}
		if !sum.Breakthrough || !sum.Ratcheted || sum.MintedNoets == 0 {
			t.Fatalf("expected breakthrough ratchet mint, got %+v", sum)
		}
		if mutateCaller {
			sum.WinnerBrainName = "MUTATED-SUMMARY"
			sum.MintedNoets = 0
			if sum.WinnerAddr != nil {
				(*sum.WinnerAddr)[0] ^= 0xFF
			}
		}
		return eng, eng.Summary(), led
	}

	ctrlEng, ctrlSum, ctrlLed := runEngine(false)
	mutEng, mutSum, mutLed := runEngine(true)

	if ctrlEng.Baseline().ArchHash() != mutEng.Baseline().ArchHash() ||
		ctrlEng.Baseline().WeightRoot() != mutEng.Baseline().WeightRoot() ||
		ctrlEng.Baseline().Name != mutEng.Baseline().Name {
		t.Fatalf("caller mutation altered ratcheted baseline: ctrl=(%s,%s,%s) mut=(%s,%s,%s)",
			ctrlEng.Baseline().Name, ctrlEng.Baseline().ArchHash().Short(), ctrlEng.Baseline().WeightRoot().Short(),
			mutEng.Baseline().Name, mutEng.Baseline().ArchHash().Short(), mutEng.Baseline().WeightRoot().Short())
	}
	if ctrlSum.MintedNoets != mutSum.MintedNoets ||
		ctrlSum.WinnerFullLoss != mutSum.WinnerFullLoss ||
		ctrlSum.DeltaLMicroNats != mutSum.DeltaLMicroNats ||
		ctrlSum.WinnerBrainName != mutSum.WinnerBrainName ||
		*ctrlSum.WinnerAddr != *mutSum.WinnerAddr {
		t.Fatalf("caller mutation altered EpochSummary: ctrl=%+v mut=%+v", ctrlSum, mutSum)
	}
	if ctrlLed.BalanceOf(miner.Address) != mutLed.BalanceOf(miner.Address) ||
		ctrlLed.TotalMinted() != mutLed.TotalMinted() {
		t.Fatalf("caller mutation altered Ledger balances/supply: ctrl=(%d,%d) mut=(%d,%d)",
			ctrlLed.BalanceOf(miner.Address), ctrlLed.TotalMinted(),
			mutLed.BalanceOf(miner.Address), mutLed.TotalMinted())
	}
}

// TestR8_P1_7_RatchetBaselineAssignmentIsolatesFromWinnerReveal verifies Round-8
// P1 #7: during FinalizeRatchetAndMint, e.baseline and e.baselineManifest are
// deep-cloned from winner.Reveal.Brain and winner.Manifest so mutating the
// winning candidate's stored Reveal.Brain or Manifest afterwards leaves
// e.baseline, e.baselineManifest, and subsequent evaluations completely intact.
func TestR8_P1_7_RatchetBaselineAssignmentIsolatesFromWinnerReveal(t *testing.T) {
	pol := makeTestPolicy()
	miner := makeMinerKey(t, "ratchet-miner")
	futureHash := ncrypto.DomainHash("test/r8-p1-7-ratchet", []byte("h-exam"))
	var nonce [ncrypto.NonceSize]byte
	nonce[0] = 0x77

	led := NewLedger()
	led.CreditGenesis(miner.Address, 1_000*NoetsPerNOE)
	eng, err := NewEpochEngine(1, pol, led, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatalf("NewEpochEngine: %v", err)
	}
	store := storage.NewCASStore()
	if err := eng.EnableDAS(store, 2); err != nil {
		t.Fatalf("EnableDAS: %v", err)
	}

	winnerBrain := testfixtures.NewBigramBrain()
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  miner.Address,
		Tier:       pol.Tier.TierID,
		Epoch:      1,
		ArchHash:   winnerBrain.ArchHash(),
		WeightRoot: winnerBrain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(miner, pol.Tier.TierID, 1, pol.MinBondNoets, commitHash)
	if err != nil {
		t.Fatalf("SignCommitment: %v", err)
	}
	if err := eng.SubmitCommitment(sc); err != nil {
		t.Fatalf("SubmitCommitment: %v", err)
	}
	canary := makeCyclicExam("canary", 64)
	full := makeCyclicExam("full", 256)
	if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
		t.Fatalf("FinalizeFutureReality: %v", err)
	}
	canaryEval, _ := evalvm.Evaluate(winnerBrain, canary, pol.Tier)
	fullEval, _ := evalvm.Evaluate(winnerBrain, full, pol.Tier)
	rev, err := SignReveal(miner, pol.Tier.TierID, 1, winnerBrain, nonce,
		canaryEval.LossInt64, fullEval.LossInt64, fullEval.TraceRoot, fullEval.StepCheckpoints)
	if err != nil {
		t.Fatalf("SignReveal: %v", err)
	}
	if err := eng.SubmitReveal(rev); err != nil {
		t.Fatalf("SubmitReveal: %v", err)
	}
	if err := eng.RunCanaryScreening(); err != nil {
		t.Fatalf("RunCanaryScreening: %v", err)
	}
	if err := eng.RunDeterministicRanking(); err != nil {
		t.Fatalf("RunDeterministicRanking: %v", err)
	}
	sum, err := eng.FinalizeRatchetAndMint()
	if err != nil || !sum.Ratcheted {
		t.Fatalf("FinalizeRatchetAndMint: err=%v sum=%+v", err, sum)
	}

	wantArch := eng.Baseline().ArchHash()
	wantWeightRoot := eng.Baseline().WeightRoot()
	wantManifestRoot := eng.BaselineManifest().WeightRoot
	wantEval, err := evalvm.Evaluate(eng.Baseline(), full, pol.Tier)
	if err != nil {
		t.Fatalf("eval ratcheted baseline before mutation: %v", err)
	}

	// Mutate the winning candidate's stored Reveal.Brain AND Manifest in place.
	winRec := eng.candidates[miner.Address]
	mutateBrainAggressively(winRec.Reveal.Brain)
	if winRec.Manifest != nil {
		winRec.Manifest.WeightRoot[0] ^= 0xFF
		if len(winRec.Manifest.ChunkHashes) > 0 {
			winRec.Manifest.ChunkHashes[0][0] ^= 0xFF
		}
	}

	if gotArch := eng.Baseline().ArchHash(); gotArch != wantArch {
		t.Fatalf("ratcheted baseline aliased winner.Reveal.Brain.Program: got %s want %s", gotArch.Short(), wantArch.Short())
	}
	if gotWR := eng.Baseline().WeightRoot(); gotWR != wantWeightRoot {
		t.Fatalf("ratcheted baseline aliased winner.Reveal.Brain.Weights: got %s want %s", gotWR.Short(), wantWeightRoot.Short())
	}
	if gotMR := eng.BaselineManifest().WeightRoot; gotMR != wantManifestRoot {
		t.Fatalf("ratcheted baselineManifest aliased winner.Manifest: got %s want %s", gotMR.Short(), wantManifestRoot.Short())
	}
	afterEval, err := evalvm.Evaluate(eng.Baseline(), full, pol.Tier)
	if err != nil || afterEval.LossInt64 != wantEval.LossInt64 || afterEval.TraceRoot != wantEval.TraceRoot {
		t.Fatalf("ratcheted baseline evaluation drifted after mutating winner record: before=%+v after=%+v err=%v", wantEval, afterEval, err)
	}
}
