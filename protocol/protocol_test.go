package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

func TestMonetaryPolicyProperties(t *testing.T) {
	policy := DefaultEdgePolicy()
	flagship := DefaultFlagshipPolicy()

	// 1. Zero / sub-threshold breakthrough => strictly zero issuance
	if r := ComputeEpochReward(MaxSupplyNoets, policy, RMinQ16-1); r != 0 {
		t.Fatalf("expected 0 reward below RMinQ16, got %d", r)
	}
	if r := ComputeEpochReward(MaxSupplyNoets, policy, 0); r != 0 {
		t.Fatalf("expected 0 reward for r_q16=0, got %d", r)
	}
	if r := ComputeEpochReward(MaxSupplyNoets, policy, -100_000); r != 0 {
		t.Fatalf("expected 0 reward for negative r_q16, got %d", r)
	}

	// 2. Path independence (SPEC-005 §2.3): splitting r = r1 + r2 across two epochs
	// MUST NOT yield more than one-shot reveal + 100 noets rounding bound.
	u0 := MaxSupplyNoets
	r1 := int64(2_000)
	r2 := int64(3_500)
	rOnce := ComputeEpochReward(u0, policy, r1+r2)

	rSplit1 := ComputeEpochReward(u0, policy, r1)
	rSplit2 := ComputeEpochReward(u0-rSplit1, policy, r2)
	if rSplit1+rSplit2 > rOnce+100 {
		t.Fatalf("path independence violated: split(%d + %d = %d) > once(%d) + 100", rSplit1, rSplit2, rSplit1+rSplit2, rOnce)
	}

	// 3. Monotone & reserve-safe without a cap: larger breakthroughs earn strictly more
	// while remaining strictly below remainingReserve.
	rAtUnit := ComputeEpochReward(u0, policy, RUnitQ16)
	rHuge := ComputeEpochReward(u0, policy, RUnitQ16*20)
	if rHuge <= rAtUnit || rHuge >= u0 {
		t.Fatalf("expected rAtUnit(%d) < rHuge(%d) < u0(%d)", rAtUnit, rHuge, u0)
	}

	// 4. Asymptotic cap: repeated unit-release minting can NEVER reach or exceed MaxSupplyNoets
	rem := MaxSupplyNoets
	var totalMinted uint64
	for epoch := 0; epoch < 5000; epoch++ {
		minted := ComputeEpochReward(rem, flagship, RUnitQ16)
		if minted == 0 {
			break
		}
		rem -= minted
		totalMinted += minted
	}
	if totalMinted >= MaxSupplyNoets {
		t.Fatalf("asymptotic cap breached: totalMinted=%d >= MaxSupplyNoets=%d", totalMinted, MaxSupplyNoets)
	}
}

func testKey(t *testing.T, tag byte) *ncrypto.KeyPair {
	t.Helper()
	var seed [ncrypto.SeedSize]byte
	seed[0] = tag
	seed[31] = tag ^ 0x5A
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func makeTestBaseline(vocab uint32) *evalvm.Brain {
	return &evalvm.Brain{
		Name: "baseline-uniform",
		Program: &evalvm.Program{
			VocabSize:    vocab,
			RegisterDims: []uint32{vocab},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: vocab, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, vocab)},
			},
		},
	}
}

func makeTestGoodBrain() *evalvm.Brain {
	// Predicts cyclic next token 0->1->2->3->0 accurately
	return &evalvm.Brain{
		Name: "honest-cyclic-v1",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					0, 196608, 0, 0,
					0, 0, 196608, 0,
					0, 0, 0, 196608,
					196608, 0, 0, 0,
				}},
			},
		},
	}
}

func TestBisectionChallengeCatchesFraudAndPenalizesFalseChallenge(t *testing.T) {
	policy := DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2
	ledger := NewLedger()
	alice := testKey(t, 0x01)
	mallory := testKey(t, 0x02)
	bob := testKey(t, 0x03)
	troll := testKey(t, 0x04)

	ledger.CreditGenesis(alice.Address, 1000*NoetsPerNOE)
	ledger.CreditGenesis(mallory.Address, 1000*NoetsPerNOE)
	ledger.CreditGenesis(bob.Address, 1000*NoetsPerNOE)
	ledger.CreditGenesis(troll.Address, 1000*NoetsPerNOE)

	baseline := makeTestBaseline(4)
	goodBrain := makeTestGoodBrain()
	weakBrain := makeTestBaseline(4)
	weakBrain.Name = "mallory-weak-fraud"

	eng, err := NewEpochEngine(1, policy, ledger, baseline)
	if err != nil {
		t.Fatal(err)
	}

	aliceNonce := [ncrypto.NonceSize]byte{0x11}
	malloryNonce := [ncrypto.NonceSize]byte{0x22}

	aliceCommit := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  alice.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   goodBrain.ArchHash(),
		WeightRoot: goodBrain.WeightRoot(),
		Nonce:      aliceNonce,
	})
	malloryCommit := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  mallory.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   weakBrain.ArchHash(),
		WeightRoot: weakBrain.WeightRoot(),
		Nonce:      malloryNonce,
	})

	scAlice, _ := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, policy.MinBondNoets, aliceCommit)
	scMallory, _ := ncrypto.SignCommitment(mallory, policy.Tier.TierID, 1, policy.MinBondNoets, malloryCommit)
	if err := eng.SubmitCommitment(scAlice); err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitCommitment(scMallory); err != nil {
		t.Fatal(err)
	}

	canary := &evalvm.Exam{Name: "c1", Tokens: []uint32{0, 1, 2, 3, 0}}
	full := &evalvm.Exam{Name: "f1", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0}}
	futureHash := ncrypto.DomainHash("blockhash", []byte("height-1010"))
	if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
		t.Fatal(err)
	}

	aliceCanary, _ := evalvm.Evaluate(goodBrain, canary, policy.Tier)
	aliceFull, _ := evalvm.Evaluate(goodBrain, full, policy.Tier)
	revAlice, _ := SignReveal(alice, policy.Tier.TierID, 1, goodBrain, aliceNonce, aliceCanary.LossInt64, aliceFull.LossInt64, aliceFull.TraceRoot, aliceFull.StepCheckpoints)
	if err := eng.SubmitReveal(revAlice); err != nil {
		t.Fatal(err)
	}

	// Mallory passes Canary honestly, then forges FullLoss and mutates step 9 checkpoint!
	malloryCanary, _ := evalvm.Evaluate(weakBrain, canary, policy.Tier)
	malloryFull, _ := evalvm.Evaluate(weakBrain, full, policy.Tier)
	forgedSteps := append([]ncrypto.Hash(nil), malloryFull.StepCheckpoints...)
	for i := 9; i < len(forgedSteps); i++ {
		forgedSteps[i][0] ^= 0xFF
	}
	revMallory, _ := SignReveal(mallory, policy.Tier.TierID, 1, weakBrain, malloryNonce, malloryCanary.LossInt64, 1_000, forgedSteps[len(forgedSteps)-1], forgedSteps)
	if err := eng.SubmitReveal(revMallory); err != nil {
		t.Fatal(err)
	}

	if err := eng.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}

	// Optimistically, Mallory is ranked #1 due to forged low ClaimedFullLoss = 1000
	if eng.ProvisionalWinner().Commitment.MinerAddr != mallory.Address {
		t.Fatalf("expected Mallory as optimistic provisional winner before challenge")
	}

	// Honest verifier Bob runs O(log T) bisection challenge -> isolates exact step 9 in 4 rounds!
	chRes, err := eng.ChallengeProvisionalWinner(bob)
	if err != nil {
		t.Fatal(err)
	}
	if !chRes.ClaimantDishonest || chRes.DisputedStep != 9 || chRes.Rounds != 4 {
		t.Fatalf("unexpected bisection result: %+v", chRes)
	}
	if chRes.BurnedAmount != policy.MinBondNoets/2 || chRes.ChallengerRewarded != policy.MinBondNoets/2 {
		t.Fatalf("expected 50/50 burn/reward split on fraud slash, got burned=%d rewarded=%d", chRes.BurnedAmount, chRes.ChallengerRewarded)
	}

	// Alice must now be promoted to ProvisionalWinner!
	if eng.ProvisionalWinner() == nil || eng.ProvisionalWinner().Commitment.MinerAddr != alice.Address {
		t.Fatalf("expected Alice to be promoted after Mallory's fraud slash")
	}

	// Now Troll submits a false challenge against honest Alice -> Troll gets slashed!
	falseRes, err := eng.ChallengeProvisionalWinner(troll)
	if err != nil {
		t.Fatal(err)
	}
	if falseRes.ClaimantDishonest {
		t.Fatalf("expected false challenge against honest Alice to fail")
	}
	if falseRes.SlashedAmount != policy.ChallengeBondNoets {
		t.Fatalf("expected troll challenge bond slashed")
	}

	summary, err := eng.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Breakthrough || !summary.Ratcheted || *summary.WinnerAddr != alice.Address || summary.MintedNoets == 0 {
		t.Fatalf("unexpected final epoch summary: %+v", summary)
	}
	if err := ledger.CheckConservation(); err != nil {
		t.Fatal(err)
	}
}

func TestStageEnforcementAndPlagiarismRejected(t *testing.T) {
	policy := DefaultEdgePolicy()
	ledger := NewLedger()
	alice := testKey(t, 0x0A)
	eve := testKey(t, 0x0E)
	ledger.CreditGenesis(alice.Address, 500*NoetsPerNOE)
	ledger.CreditGenesis(eve.Address, 500*NoetsPerNOE)

	eng, _ := NewEpochEngine(1, policy, ledger, makeTestBaseline(4))
	goodBrain := makeTestGoodBrain()
	aliceNonce := [ncrypto.NonceSize]byte{0x42}

	cAlice := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  alice.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   goodBrain.ArchHash(),
		WeightRoot: goodBrain.WeightRoot(),
		Nonce:      aliceNonce,
	})
	scAlice, _ := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, policy.MinBondNoets, cAlice)
	if err := eng.SubmitCommitment(scAlice); err != nil {
		t.Fatal(err)
	}

	// Eve commits a dummy brain before cutoff
	dummy := makeTestBaseline(4)
	cEve := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  eve.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   dummy.ArchHash(),
		WeightRoot: dummy.WeightRoot(),
		Nonce:      [ncrypto.NonceSize]byte{0x99},
	})
	scEve, _ := ncrypto.SignCommitment(eve, policy.Tier.TierID, 1, policy.MinBondNoets, cEve)
	if err := eng.SubmitCommitment(scEve); err != nil {
		t.Fatal(err)
	}

	canary := &evalvm.Exam{Name: "c", Tokens: []uint32{0, 1, 2, 3}}
	full := &evalvm.Exam{Name: "f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	_ = eng.FinalizeFutureReality(ncrypto.DomainHash("bh", []byte("1")), canary, full)

	cRes, _ := evalvm.Evaluate(goodBrain, canary, policy.Tier)
	fRes, _ := evalvm.Evaluate(goodBrain, full, policy.Tier)

	// Eve tries to copy Alice's goodBrain and Alice's nonce under Eve's key -> MUST fail with ErrPlagiarismDetected!
	revEveCopy, _ := SignReveal(eve, policy.Tier.TierID, 1, goodBrain, aliceNonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err := eng.SubmitReveal(revEveCopy); !errors.Is(err, ErrPlagiarismDetected) {
		t.Fatalf("expected ErrPlagiarismDetected for Eve copying Alice's brain, got %v", err)
	}
}

func TestEpochDASLocalSelfCheckInvariantAndEpochGC(t *testing.T) {
	policy := DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 2
	policy.SignificanceMinBatches = 2
	alice := testKey(t, 0xA1)
	withholder := testKey(t, 0xB2)
	baseline := makeTestBaseline(4)

	honestBrain := makeTestGoodBrain()
	withheldBrain := makeTestGoodBrain()
	withheldBrain.Name = "Withheld-Brain"
	// Slightly tweak one weight so its chunk hash is unique and doesn't collide with Alice's
	withheldBrain.Weights.Tensors[0].Values[0] += 7

	nonceA := [ncrypto.NonceSize]byte{0x11}
	nonceW := [ncrypto.NonceSize]byte{0x22}
	canary := &evalvm.Exam{Name: "c", Tokens: []uint32{0, 1, 2, 3}}
	full := &evalvm.Exam{Name: "f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	cResA, _ := evalvm.Evaluate(honestBrain, canary, policy.Tier)
	fResA, _ := evalvm.Evaluate(honestBrain, full, policy.Tier)
	cResW, _ := evalvm.Evaluate(withheldBrain, canary, policy.Tier)
	fResW, _ := evalvm.Evaluate(withheldBrain, full, policy.Tier)

	newRevealedEngine := func() (*EpochEngine, *Ledger, *storage.CASStore) {
		led := NewLedger()
		led.CreditGenesis(alice.Address, 500*NoetsPerNOE)
		led.CreditGenesis(withholder.Address, 500*NoetsPerNOE)
		cas := storage.NewCASStore()
		eng, err := NewEpochEngine(1, policy, led, baseline)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.EnableDAS(cas, 4); err != nil {
			t.Fatal(err)
		}
		cA := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr: alice.Address, Tier: policy.Tier.TierID, Epoch: 1,
			ArchHash: honestBrain.ArchHash(), WeightRoot: honestBrain.WeightRoot(), Nonce: nonceA,
		})
		scA, _ := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, policy.MinBondNoets, cA)
		if err := eng.SubmitCommitment(scA); err != nil {
			t.Fatal(err)
		}
		cW := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr: withholder.Address, Tier: policy.Tier.TierID, Epoch: 1,
			ArchHash: withheldBrain.ArchHash(), WeightRoot: withheldBrain.WeightRoot(), Nonce: nonceW,
		})
		scW, _ := ncrypto.SignCommitment(withholder, policy.Tier.TierID, 1, policy.MinBondNoets, cW)
		if err := eng.SubmitCommitment(scW); err != nil {
			t.Fatal(err)
		}
		if err := eng.FinalizeFutureReality(ncrypto.DomainHash("bh-das", []byte("1")), canary, full); err != nil {
			t.Fatal(err)
		}
		revA, _ := SignReveal(alice, policy.Tier.TierID, 1, honestBrain, nonceA, cResA.LossInt64, fResA.LossInt64, fResA.TraceRoot, fResA.StepCheckpoints)
		if err := eng.SubmitReveal(revA); err != nil {
			t.Fatal(err)
		}
		revW, _ := SignReveal(withholder, policy.Tier.TierID, 1, withheldBrain, nonceW, cResW.LossInt64, fResW.LossInt64, fResW.TraceRoot, fResW.StepCheckpoints)
		if err := eng.SubmitReveal(revW); err != nil {
			t.Fatal(err)
		}
		return eng, led, cas
	}

	// Part 1 (Round-11 P1 #4): corrupting the local CASStore after SubmitReveal
	// triggers fatal ErrInternalDASInvariant and MUST NEVER slash the miner's bond.
	corruptEng, corruptLed, corruptCAS := newRevealedEngine()
	wManifest := corruptEng.candidates[withholder.Address].Manifest
	bondBefore := corruptLed.LockedBondOf(withholder.Address)
	missingChunk := wManifest.ChunkHashes[0]
	if _, _, hasSaved := corruptCAS.GetChunkWithIndex(missingChunk); !hasSaved {
		t.Fatalf("precondition: expected chunk %s in CASStore", missingChunk.Short())
	}
	corruptCAS.DeleteChunk(missingChunk)

	if err := corruptEng.RunCanaryScreening(); !errors.Is(err, ErrInternalDASInvariant) {
		t.Fatalf("expected ErrInternalDASInvariant when local CAS chunk is missing, got %v", err)
	}
	if rec := corruptEng.candidates[withholder.Address]; rec.Status == StatusDataWithholdingSlash || rec.BondSlashed != 0 || rec.BondBurned != 0 {
		t.Fatalf("local DAS self-check failure must never slash miner: status=%s slashed=%d burned=%d",
			rec.Status, rec.BondSlashed, rec.BondBurned)
	}
	if gotBond := corruptLed.LockedBondOf(withholder.Address); gotBond != bondBefore {
		t.Fatalf("miner locked bond mutated on internal DAS error: got %d want %d", gotBond, bondBefore)
	}

	// Part 2 (Round-12 P2 #12): verify intact CASStore on a fresh EpochEngine
	// (never mutating stage on a partially mutated engine) passes canary, ranking,
	// ratchet, and epoch-end CAS GC cleanly.
	cleanEng, cleanLed, cleanCAS := newRevealedEngine()
	if err := cleanEng.RunCanaryScreening(); err != nil {
		t.Fatalf("RunCanaryScreening with intact CASStore: %v", err)
	}
	if cleanEng.candidates[alice.Address].Status != StatusPassedCanary {
		t.Fatalf("expected honest Alice to pass DAS + Canary, got %s", cleanEng.candidates[alice.Address].Status)
	}

	if err := cleanEng.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	summary, err := cleanEng.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Ratcheted {
		t.Fatalf("expected ratchet with intact CASStore, got %+v", summary)
	}
	if summary.GCReclaimedChunks == 0 {
		t.Fatalf("expected epoch-end GC to reclaim superseded baseline chunk, got 0")
	}
	if _, err := cleanCAS.GetBrain(cleanEng.baselineManifest); err != nil {
		t.Fatalf("pinned winning baseline must remain intact after GC: %v", err)
	}
	if err := cleanLed.CheckConservation(); err != nil {
		t.Fatal(err)
	}
}

// TestAdversarialLockedExamCannotBeReplaced verifies Consensus Invariant #5:
// once FinalizeFutureReality locks the epoch exam and canonical ExamRoot,
// any attempt to re-finalize or replace the exam is rejected and leaves the
// locked exam and ExamRoot unchanged.
func TestAdversarialLockedExamCannotBeReplaced(t *testing.T) {
	policy := DefaultEdgePolicy()
	led := NewLedger()
	eng, err := NewEpochEngine(1, policy, led, makeTestBaseline(4))
	if err != nil {
		t.Fatal(err)
	}

	bh := ncrypto.DomainHash("bh-lock", []byte("1"))
	canary := &evalvm.Exam{Name: "c1", Tokens: []uint32{0, 1, 2, 3}}
	full := &evalvm.Exam{Name: "f1", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	if err := eng.FinalizeFutureReality(bh, canary, full); err != nil {
		t.Fatalf("first FinalizeFutureReality: %v", err)
	}
	lockedRoot := eng.examRoot
	if lockedRoot.IsZero() {
		t.Fatalf("expected non-zero canonical ExamRoot")
	}

	// Adversarial second call trying to swap in a different exam during StageReveal.
	evilCanary := &evalvm.Exam{Name: "evil-c", Tokens: []uint32{3, 2, 1, 0}}
	evilFull := &evalvm.Exam{Name: "evil-f", Tokens: []uint32{3, 2, 1, 0, 3, 2, 1, 0}}
	if err := eng.FinalizeFutureReality(bh, evilCanary, evilFull); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("expected ErrWrongStage on second FinalizeFutureReality, got %v", err)
	}
	if eng.canaryExam == canary || eng.fullExam == full {
		t.Fatalf("FinalizeFutureReality must clone exams on entry instead of aliasing caller pointers")
	}
	if eng.examRoot != lockedRoot || eng.canaryExam.Hash() != canary.Hash() || eng.fullExam.Hash() != full.Hash() {
		t.Fatalf("locked epoch exam/root was mutated by rejected FinalizeFutureReality call")
	}
}
