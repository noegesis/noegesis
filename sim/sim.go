// Package sim provides two distinct verification & modeling tools for Noegesis:
//
//  1. Deterministic Scenario / Regression Harness (RunFullScenario):
//     A fixed 3-epoch scripted regression suite using toy VocabSize=4 models
//     (from internal/testfixtures) and pre-funded test accounts (6,000 NOE
//     genesis balances) to verify protocol invariants end to end:
//       - Breakthrough & NOE minting
//       - Irreversible Open-Source Baseline Ratchet (M_0 -> M_1 -> M_2)
//       - Architectural evolution without hard forks (Linear -> Recurrent Gated)
//       - Plagiarism / front-running zero reward
//       - Garbage/spam Canary bond slashing & O(log T) bisection fraud slashing
//       - Stagnation epoch with strictly zero issuance & net deflation
//     NOTE: RunFullScenario is a fixed-script regression scenario, NOT a
//     game-theoretic equilibrium proof.
//
//  2. Parameterized Monte Carlo Economic Simulation (RunMonteCarlo):
//     A seeded multi-epoch, multi-miner stochastic economic simulator driven by
//     the exact SPEC-005 pure-integer issuance and Z=3 batch-means significance
//     functions in package protocol, reporting issuance concentration (Gini /
//     Top-N share), breakthrough false-positive rate, free-slot saturation
//     probability, and early issuance share.
package sim

import (
	"errors"
	"fmt"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// SimulationReport holds auditable telemetry from the 3-epoch regression scenario.
type SimulationReport struct {
	Policy           protocol.NichePolicy
	Ledger           *protocol.Ledger
	Epochs           []*protocol.EpochSummary
	PlagiarismErrors []error
	SpamSlashed      bool
	FraudSlashed     bool
	Miners           map[string]*ncrypto.KeyPair
}

// deterministicKey derives a reproducible ML-DSA-65 keypair from a public label.
//
// WARNING — TEST-ONLY: Do NOT use deterministic label-derived keys on any
// testnet, mainnet, or shared network; anyone who knows the label can recover
// the private key and forge signatures.
func deterministicKey(label string) (*ncrypto.KeyPair, error) {
	seed := ncrypto.DomainHash("noegesis/v0/sim-seed", []byte(label))
	return ncrypto.KeyPairFromSeed(seed)
}

// Toy brain constructors forwarded from internal/testfixtures so sim depends
// only on testfixtures while preserving existing sim.* helper signatures.
func NewGenesisUniformBrain() *evalvm.Brain { return testfixtures.NewGenesisUniformBrain() }
func NewBigramBrain() *evalvm.Brain         { return testfixtures.NewBigramBrain() }
func NewRecurrentGatedBrain() *evalvm.Brain { return testfixtures.NewRecurrentGatedBrain() }
func NewSpamGarbageBrain() *evalvm.Brain    { return testfixtures.NewSpamGarbageBrain() }
func NewTrivialTweakBrain() *evalvm.Brain   { return testfixtures.NewTrivialTweakBrain() }

func commitAndSign(
	kp *ncrypto.KeyPair,
	policy protocol.NichePolicy,
	epoch uint64,
	brain *evalvm.Brain,
	nonceTag string,
) (*ncrypto.SignedCommitment, [ncrypto.NonceSize]byte, error) {
	nonce := ncrypto.DomainHash("noegesis/v0/sim-nonce", []byte(nonceTag))
	c := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      epoch,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(kp, policy.Tier.TierID, epoch, policy.MinBondNoets, c)
	return sc, nonce, err
}

// RunFullScenario executes the deterministic 3-epoch regression scenario on
// toy VocabSize=4 models with pre-funded test balances (6,000 NOE total).
// For zero-premine cold-start testing and statistical economics, see
// TestZeroPremineColdStartFromZeroNOE and RunMonteCarlo.
func RunFullScenario() (*SimulationReport, error) {
	policy := protocol.DefaultEdgePolicy()
	// Synthetic toy scenario runs on compact 16-step exams; scale batch size
	// to exercise real Z=3 batch-means significance on the toy exam length.
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 4
	ledger := protocol.NewLedger()

	minerNames := []string{"Alice", "Carol", "Eve", "Spammer", "Mallory", "VerifierBob"}
	miners := make(map[string]*ncrypto.KeyPair, len(minerNames))
	for _, name := range minerNames {
		kp, err := deterministicKey(name)
		if err != nil {
			return nil, err
		}
		miners[name] = kp
		ledger.CreditGenesis(kp.Address, 1_000*protocol.NoetsPerNOE)
	}

	report := &SimulationReport{
		Policy: policy,
		Ledger: ledger,
		Miners: miners,
	}

	currentBaseline := NewGenesisUniformBrain()

	// =========================================================================
	// EPOCH 1: Breakthrough (Alice M1) + Fraud Bisection (Mallory caught by Bob)
	//          + Copycat Zero-Reward (Eve) + Canary Spam Slash (Spammer)
	// =========================================================================
	ep1, err := protocol.NewEpochEngine(1, policy, ledger, currentBaseline)
	if err != nil {
		return nil, err
	}

	m1 := NewBigramBrain()
	spamBrain := NewSpamGarbageBrain()
	malloryBrain := NewGenesisUniformBrain()
	malloryBrain.Name = "Mallory-Forged-Claim"
	eveDummy := NewGenesisUniformBrain()
	eveDummy.Name = "Eve-PreCommit-Dummy"

	scAlice, nonceAlice, _ := commitAndSign(miners["Alice"], policy, 1, m1, "ep1-alice")
	scMallory, nonceMallory, _ := commitAndSign(miners["Mallory"], policy, 1, malloryBrain, "ep1-mallory")
	scSpam, nonceSpam, _ := commitAndSign(miners["Spammer"], policy, 1, spamBrain, "ep1-spam")
	scEve, _, _ := commitAndSign(miners["Eve"], policy, 1, eveDummy, "ep1-eve")

	for _, sc := range []*ncrypto.SignedCommitment{scAlice, scMallory, scSpam, scEve} {
		if err := ep1.SubmitCommitment(sc); err != nil {
			return nil, fmt.Errorf("epoch 1 commit: %w", err)
		}
	}

	// Stage 2: Synthetic toy exam stream for Epoch 1 (distinct across Ep1/Ep2/Ep3)
	canary1 := &evalvm.Exam{Name: "ep1-toy-canary", Tokens: []uint32{0, 1, 2, 3, 0, 1}}
	full1 := &evalvm.Exam{Name: "ep1-toy-stream", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0}}
	if err := ep1.FinalizeFutureReality(ncrypto.DomainHash("future-blockhash", []byte("epoch-1")), canary1, full1); err != nil {
		return nil, err
	}

	// Stage 3: Reveals
	aliceCanary, _ := evalvm.Evaluate(m1, canary1, policy.Tier)
	aliceFull, _ := evalvm.Evaluate(m1, full1, policy.Tier)
	revAlice, _ := protocol.SignReveal(miners["Alice"], policy.Tier.TierID, 1, m1, nonceAlice, aliceCanary.LossInt64, aliceFull.LossInt64, aliceFull.TraceRoot, aliceFull.StepCheckpoints)
	if err := ep1.SubmitReveal(revAlice); err != nil {
		return nil, err
	}

	// Eve watches Alice's reveal in the mempool and attempts to plagiarize Alice's brain!
	revEvePlagiarize, _ := protocol.SignReveal(miners["Eve"], policy.Tier.TierID, 1, m1, nonceAlice, aliceCanary.LossInt64, aliceFull.LossInt64, aliceFull.TraceRoot, aliceFull.StepCheckpoints)
	plagErr := ep1.SubmitReveal(revEvePlagiarize)
	if !errors.Is(plagErr, protocol.ErrPlagiarismDetected) {
		return nil, fmt.Errorf("expected ErrPlagiarismDetected for Eve, got %v", plagErr)
	}
	report.PlagiarismErrors = append(report.PlagiarismErrors, plagErr)

	// Spammer reveals anti-correlated garbage model
	spamCanary, _ := evalvm.Evaluate(spamBrain, canary1, policy.Tier)
	spamFull, _ := evalvm.Evaluate(spamBrain, full1, policy.Tier)
	revSpam, _ := protocol.SignReveal(miners["Spammer"], policy.Tier.TierID, 1, spamBrain, nonceSpam, spamCanary.LossInt64, spamFull.LossInt64, spamFull.TraceRoot, spamFull.StepCheckpoints)
	if err := ep1.SubmitReveal(revSpam); err != nil {
		return nil, err
	}

	// Mallory reveals honest Canary loss, but lies about FullLoss (forging step 6 onward)
	malCanary, _ := evalvm.Evaluate(malloryBrain, canary1, policy.Tier)
	malFull, _ := evalvm.Evaluate(malloryBrain, full1, policy.Tier)
	forgedTrace := append([]ncrypto.Hash(nil), malFull.StepCheckpoints...)
	for i := 6; i < len(forgedTrace); i++ {
		forgedTrace[i][0] ^= 0xAA
	}
	revMallory, _ := protocol.SignReveal(miners["Mallory"], policy.Tier.TierID, 1, malloryBrain, nonceMallory, malCanary.LossInt64, 5_000, forgedTrace[len(forgedTrace)-1], forgedTrace)
	if err := ep1.SubmitReveal(revMallory); err != nil {
		return nil, err
	}

	// Stage 4: Canary Screening (slashes Spammer immediately + Eve's non-reveal griefing penalty)
	if err := ep1.RunCanaryScreening(); err != nil {
		return nil, err
	}
	st, _ := ep1.CandidateStatus(miners["Spammer"].Address)
	report.SpamSlashed = st == protocol.StatusCanarySlash

	// Stage 5: Deterministic Ranking
	if err := ep1.RunDeterministicRanking(); err != nil {
		return nil, err
	}

	// Stage 6: VerifierBob catches Mallory in O(log T) bisection challenge -> Alice promoted
	chRes, err := ep1.ChallengeProvisionalWinner(miners["VerifierBob"])
	if err != nil {
		return nil, err
	}
	report.FraudSlashed = chRes.ClaimantDishonest

	// Stage 7: Ratchet & Mint -> Alice wins, Baseline ratchets M0 -> M1!
	sum1, err := ep1.FinalizeRatchetAndMint()
	if err != nil {
		return nil, err
	}
	if err := ledger.CheckConservation(); err != nil {
		return nil, err
	}
	report.Epochs = append(report.Epochs, sum1)
	currentBaseline = ep1.Baseline()

	// =========================================================================
	// EPOCH 2: Architectural Evolution (Carol's Recurrent Gated M2 beats M1)
	//          + Copycat resubmitting incumbent M1 earns ZERO
	// =========================================================================
	ep2, err := protocol.NewEpochEngine(2, policy, ledger, currentBaseline)
	if err != nil {
		return nil, err
	}

	m2 := NewRecurrentGatedBrain()
	scCarol, nonceCarol, _ := commitAndSign(miners["Carol"], policy, 2, m2, "ep2-carol")
	scEveCopyM1, nonceEveM1, _ := commitAndSign(miners["Eve"], policy, 2, m1, "ep2-eve-copy-m1")

	if err := ep2.SubmitCommitment(scCarol); err != nil {
		return nil, err
	}
	if err := ep2.SubmitCommitment(scEveCopyM1); err != nil {
		return nil, err
	}

	canary2 := &evalvm.Exam{Name: "ep2-toy-canary", Tokens: []uint32{1, 2, 3, 0, 1, 2}}
	full2 := &evalvm.Exam{Name: "ep2-toy-stream", Tokens: []uint32{1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1}}
	if err := ep2.FinalizeFutureReality(ncrypto.DomainHash("future-blockhash", []byte("epoch-2")), canary2, full2); err != nil {
		return nil, err
	}

	carolC, _ := evalvm.Evaluate(m2, canary2, policy.Tier)
	carolF, _ := evalvm.Evaluate(m2, full2, policy.Tier)
	revCarol, _ := protocol.SignReveal(miners["Carol"], policy.Tier.TierID, 2, m2, nonceCarol, carolC.LossInt64, carolF.LossInt64, carolF.TraceRoot, carolF.StepCheckpoints)
	if err := ep2.SubmitReveal(revCarol); err != nil {
		return nil, err
	}

	// Eve honestly submits copied incumbent M1 -> passes canary, deltaL == 0 => ZERO reward
	eveM1C, _ := evalvm.Evaluate(m1, canary2, policy.Tier)
	eveM1F, _ := evalvm.Evaluate(m1, full2, policy.Tier)
	revEveM1, _ := protocol.SignReveal(miners["Eve"], policy.Tier.TierID, 2, m1, nonceEveM1, eveM1C.LossInt64, eveM1F.LossInt64, eveM1F.TraceRoot, eveM1F.StepCheckpoints)
	if err := ep2.SubmitReveal(revEveM1); err != nil {
		return nil, err
	}

	if err := ep2.RunCanaryScreening(); err != nil {
		return nil, err
	}
	if err := ep2.RunDeterministicRanking(); err != nil {
		return nil, err
	}
	sum2, err := ep2.FinalizeRatchetAndMint()
	if err != nil {
		return nil, err
	}
	if err := ledger.CheckConservation(); err != nil {
		return nil, err
	}
	report.Epochs = append(report.Epochs, sum2)
	currentBaseline = ep2.Baseline()

	// =========================================================================
	// EPOCH 3: Stagnation (No Breakthrough => Strictly 0 NOE Minted + Deflation)
	//          Uses a distinct phase-shifted toy exam stream (not identical to Ep1)
	// =========================================================================
	ep3, err := protocol.NewEpochEngine(3, policy, ledger, currentBaseline)
	if err != nil {
		return nil, err
	}

	tweak := NewTrivialTweakBrain()
	scAliceTweak, nonceAliceTweak, _ := commitAndSign(miners["Alice"], policy, 3, tweak, "ep3-alice-tweak")
	scSpam3, nonceSpam3, _ := commitAndSign(miners["Spammer"], policy, 3, spamBrain, "ep3-spam")

	if err := ep3.SubmitCommitment(scAliceTweak); err != nil {
		return nil, err
	}
	if err := ep3.SubmitCommitment(scSpam3); err != nil {
		return nil, err
	}

	canary3 := &evalvm.Exam{Name: "ep3-toy-canary", Tokens: []uint32{2, 3, 0, 1, 2, 3}}
	full3 := &evalvm.Exam{Name: "ep3-toy-stream", Tokens: []uint32{2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0}}
	if err := ep3.FinalizeFutureReality(ncrypto.DomainHash("future-blockhash", []byte("epoch-3")), canary3, full3); err != nil {
		return nil, err
	}

	tweakC, _ := evalvm.Evaluate(tweak, canary3, policy.Tier)
	tweakF, _ := evalvm.Evaluate(tweak, full3, policy.Tier)
	revTweak, _ := protocol.SignReveal(miners["Alice"], policy.Tier.TierID, 3, tweak, nonceAliceTweak, tweakC.LossInt64, tweakF.LossInt64, tweakF.TraceRoot, tweakF.StepCheckpoints)
	if err := ep3.SubmitReveal(revTweak); err != nil {
		return nil, err
	}

	spam3C, _ := evalvm.Evaluate(spamBrain, canary3, policy.Tier)
	spam3F, _ := evalvm.Evaluate(spamBrain, full3, policy.Tier)
	revSpam3, _ := protocol.SignReveal(miners["Spammer"], policy.Tier.TierID, 3, spamBrain, nonceSpam3, spam3C.LossInt64, spam3F.LossInt64, spam3F.TraceRoot, spam3F.StepCheckpoints)
	if err := ep3.SubmitReveal(revSpam3); err != nil {
		return nil, err
	}

	if err := ep3.RunCanaryScreening(); err != nil {
		return nil, err
	}
	if err := ep3.RunDeterministicRanking(); err != nil {
		return nil, err
	}
	sum3, err := ep3.FinalizeRatchetAndMint()
	if err != nil {
		return nil, err
	}
	if err := ledger.CheckConservation(); err != nil {
		return nil, err
	}
	report.Epochs = append(report.Epochs, sum3)

	return report, nil
}

// FormatSummary renders a clean human-readable audit report of the regression scenario.
func (r *SimulationReport) FormatSummary() string {
	var sb strings.Builder
	sb.WriteString("=== Noegesis (NOE) Deterministic 3-Epoch Regression Scenario Report ===\n")
	sb.WriteString("Scope: Fixed toy-model (VocabSize=4) regression harness (NOT a game-theoretic equilibrium proof).\n")
	sb.WriteString(fmt.Sprintf("Tier: %s | r_min_q16=%d | r_unit_q16=%d | Alpha=1/%d\n\n",
		r.Policy.Tier.Name, r.Policy.RMinQ16, r.Policy.RUnitQ16, r.Policy.AlphaDenom))

	for _, ep := range r.Epochs {
		sb.WriteString(fmt.Sprintf("[Epoch %d] Baseline: %s -> %s (Ratcheted=%v)\n",
			ep.Epoch, ep.BaselineBeforeName, ep.BaselineAfterName, ep.Ratcheted))
		sb.WriteString(fmt.Sprintf("  Baseline Loss_int64: %d micro-nats\n", ep.BaselineFullLoss))
		if ep.Breakthrough {
			sb.WriteString(fmt.Sprintf("  BREAKTHROUGH Winner: %s (%s) | Loss_int64=%d | DeltaL=%d micro-nats\n",
				ep.WinnerAddr.Short(), ep.WinnerBrainName, ep.WinnerFullLoss, ep.DeltaLMicroNats))
			sb.WriteString(fmt.Sprintf("  Minted: %.4f NOE (%d noets) | Burned: %.4f NOE\n",
				float64(ep.MintedNoets)/float64(protocol.NoetsPerNOE), ep.MintedNoets,
				float64(ep.TotalBurnedInEpoch)/float64(protocol.NoetsPerNOE)))
		} else {
			sb.WriteString(fmt.Sprintf("  STAGNATION (No Breakthrough): Minted=0 NOE | Burned=%.4f NOE (Net Deflation!)\n",
				float64(ep.TotalBurnedInEpoch)/float64(protocol.NoetsPerNOE)))
		}
		for _, ch := range ep.Challenges {
			sb.WriteString(fmt.Sprintf("  Bisection Challenge: %s vs %s | rounds=%d step=%d dishonest=%v burned=%.2f NOE rewarded=%.2f NOE\n",
				ch.Challenger.Short(), ch.Claimant.Short(), ch.Rounds, ch.DisputedStep, ch.ClaimantDishonest,
				float64(ch.BurnedAmount)/float64(protocol.NoetsPerNOE),
				float64(ch.ChallengerRewarded)/float64(protocol.NoetsPerNOE)))
		}
		sb.WriteString("\n")
	}

	sb.WriteString(fmt.Sprintf("Ledger Totals: Genesis=%.2f NOE | TotalMinted=%.4f NOE | TotalBurned=%.4f NOE | Circulating=%.4f NOE\n",
		float64(r.Ledger.TotalGenesis())/float64(protocol.NoetsPerNOE),
		float64(r.Ledger.TotalMinted())/float64(protocol.NoetsPerNOE),
		float64(r.Ledger.TotalBurned())/float64(protocol.NoetsPerNOE),
		float64(r.Ledger.CirculatingSupply())/float64(protocol.NoetsPerNOE)))
	sb.WriteString("Conservation Invariant: OK\n")
	return sb.String()
}
