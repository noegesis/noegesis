package sim

import (
	"errors"
	"fmt"
	_ "github.com/noegesis/noegesis/internal/legacytest/fixture"
	"math"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func mustProposerForHeight(t *testing.T, vs *ledger.ValidatorSet, h uint64, prev ncrypto.Hash) ledger.Validator {
	t.Helper()
	v, err := vs.ProposerForHeight(h, prev)
	if err != nil {
		t.Fatalf("ProposerForHeight(h=%d): %v", h, err)
	}
	return v
}

// TestMonteCarloEconomicMetricsAndReproducibility verifies that the
// parameterized Monte Carlo economic simulation is deterministic for a fixed
// seed, exercises zero-premine cold start, enforces SPEC-005 supply bounds,
// and reports Gini, Top-N share, false-positive rate, free-slot saturation,
// and early issuance share.
func TestMonteCarloEconomicMetricsAndReproducibility(t *testing.T) {
	cfg := DefaultMonteCarloConfig()
	cfg.Miners = 24
	cfg.Epochs = 80
	cfg.Seed = 2026
	cfg.Tier = "edge"

	rep1, err := RunMonteCarlo(cfg)
	if err != nil {
		t.Fatalf("RunMonteCarlo #1: %v", err)
	}
	rep2, err := RunMonteCarlo(cfg)
	if err != nil {
		t.Fatalf("RunMonteCarlo #2: %v", err)
	}
	t.Log("\n" + rep1.FormatSummary())

	if rep1.TotalMintedNoets != rep2.TotalMintedNoets ||
		rep1.GiniCoefficient != rep2.GiniCoefficient ||
		rep1.BreakthroughEpochs != rep2.BreakthroughEpochs {
		t.Fatalf("Monte Carlo must be deterministic for identical seed")
	}
	if rep1.TotalMintedNoets == 0 || rep1.TotalMintedNoets > protocol.MaxSupplyNoets {
		t.Fatalf("minted supply out of valid range: %d", rep1.TotalMintedNoets)
	}
	if rep1.FirstMintEpoch <= 0 || rep1.FirstMintEpoch > cfg.Epochs {
		t.Fatalf("zero-premine cold start failed to mint first NOE: firstMint=%d", rep1.FirstMintEpoch)
	}
	if rep1.FinalBaselineMicroNats >= rep1.InitialBaselineMicroNats {
		t.Fatalf("baseline must improve over %d epochs: %d -> %d",
			cfg.Epochs, rep1.InitialBaselineMicroNats, rep1.FinalBaselineMicroNats)
	}
	if rep1.GiniCoefficient < 0 || rep1.GiniCoefficient > 1 {
		t.Fatalf("Gini out of [0,1]: %.4f", rep1.GiniCoefficient)
	}
	if rep1.Top1Share <= 0 || rep1.Top1Share > rep1.Top3Share || rep1.Top3Share > rep1.Top5Share || rep1.Top5Share > 1.0001 {
		t.Fatalf("Top-N shares inconsistent: top1=%.3f top3=%.3f top5=%.3f", rep1.Top1Share, rep1.Top3Share, rep1.Top5Share)
	}
	if rep1.FalsePositiveRate > 0.02 {
		t.Fatalf("SPEC-005 32-batch Z=3 false-positive rate unexpectedly high: %.4f (%d/%d)",
			rep1.FalsePositiveRate, rep1.FalsePositiveBreakthrough, rep1.NullSubmissionsEvaluated)
	}
}

// ============================================================================
// P1-2 Attack #1: Cheap Free-Slot Saturation Without Reveal (Griefing DoS)
// ============================================================================

// TestKnownGap_FreeSlotSaturationWithoutReveal documents Known Gap #1:
// an attacker with 0 NOE can fill all 8 per-epoch free-entry slots with Sybil
// identities and never reveal, blocking a 9th honest 0-NOE miner with
// ErrFreeSlotsExhausted while burning 0 NOE — whereas a bonded honest miner
// (>=100 NOE) is unaffected.
//
// Remediated by: SPEC-005 §4.1 (non-refundable EvalFee) and §4.4 (best-work
// free-slot replacement, E4). Once Phase B SPEC-005 lands, flip the saturation
// assertion so higher-work honest free-slot submissions evict lower-work Sybils.
//
// Also verifies the exact expected SHA-256 hash cost at baseBits=12 (genesis)
// and post-genesis baseBits+2=14 (~4.18M hashes to fill all 8 slots).
func TestKnownGap_FreeSlotSaturationWithoutReveal(t *testing.T) {
	// 1. Verify exact expected SHA-256 hash cost for filling all 8 slots:
	//    sum_{i=0..7} 2^(baseBits + i) = 2^baseBits * (2^8 - 1)
	expectedHashes := func(baseBits uint8) uint64 {
		var total uint64
		for slot := 0; slot < protocol.MaxFreeEntrySlotsPerEpoch; slot++ {
			total += uint64(1) << (uint(baseBits) + uint(slot))
		}
		return total
	}
	genesisCost := expectedHashes(ledger.DefaultBootstrapDifficultyBits)                                              // base=12 -> 1,044,480
	postGenesisCost := expectedHashes(ledger.DefaultBootstrapDifficultyBits + protocol.PostGenesisFreeDifficultyStep) // base=14 -> 4,177,920 (~4.18M)
	if genesisCost != 1_044_480 || postGenesisCost != 4_177_920 {
		t.Fatalf("unexpected free-slot PoW cost math: genesis=%d postGenesis=%d", genesisCost, postGenesisCost)
	}

	// 2. Execute live 8-slot Sybil saturation + non-reveal griefing on a zero-premine epoch
	//    (using baseBits=6 in unit test so 8 slots solve in milliseconds while exercising exact protocol logic).
	const testBaseBits uint8 = 6
	policy := protocol.DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2
	policy.BootstrapDifficultyBits = testBaseBits
	led := protocol.NewLedger()

	// Bonded honest miner has 200 NOE; all Sybils + 9th honest newcomer have strictly 0 NOE.
	bondedHonest := redKey(t, "attack1-bonded-honest")
	led.CreditGenesis(bondedHonest.Address, 200*protocol.NoetsPerNOE)
	honestZeroNOE := redKey(t, "attack1-honest-zero-noe")

	eng, err := protocol.NewEpochEngine(1, policy, led, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	sybils := make([]*ncrypto.KeyPair, protocol.MaxFreeEntrySlotsPerEpoch)
	var totalPowIterations uint64
	for i := 0; i < protocol.MaxFreeEntrySlotsPerEpoch; i++ {
		sybils[i] = redKey(t, fmt.Sprintf("attack1-sybil-%d", i))
		reqBits, rem, err := eng.RequiredFreeEntryDifficulty()
		if err != nil {
			t.Fatalf("slot %d RequiredFreeEntryDifficulty: %v", i, err)
		}
		if reqBits != testBaseBits+uint8(i) || rem != protocol.MaxFreeEntrySlotsPerEpoch-i {
			t.Fatalf("slot %d expected bits=%d rem=%d, got bits=%d rem=%d",
				i, testBaseBits+uint8(i), protocol.MaxFreeEntrySlotsPerEpoch-i, reqBits, rem)
		}

		commitHash := ncrypto.DomainHash("attack1-ghost-commit", []byte{byte(i)})
		sc, err := ncrypto.SignCommitment(sybils[i], policy.Tier.TierID, 1, 0, commitHash)
		if err != nil {
			t.Fatal(err)
		}
		ticket := protocol.MineGenesisTicket(sybils[i].Address, 1, policy.Tier.TierID, commitHash, reqBits)
		totalPowIterations += ticket.PowNonce + 1
		if err := eng.SubmitBootstrapCommitment(sc, ticket); err != nil {
			t.Fatalf("sybil %d SubmitBootstrapCommitment failed: %v", i, err)
		}
	}

	if eng.FreeSlotsUsed() != protocol.MaxFreeEntrySlotsPerEpoch {
		t.Fatalf("expected all %d free slots saturated, got %d", protocol.MaxFreeEntrySlotsPerEpoch, eng.FreeSlotsUsed())
	}

	// 9th honest 0-NOE miner is BLOCKED by ErrFreeSlotsExhausted!
	honestHash := ncrypto.DomainHash("attack1-honest-commit", []byte("legit"))
	honestSC, _ := ncrypto.SignCommitment(honestZeroNOE, policy.Tier.TierID, 1, 0, honestHash)
	honestTicket := protocol.MineGenesisTicket(honestZeroNOE.Address, 1, policy.Tier.TierID, honestHash, testBaseBits)
	if err := eng.SubmitBootstrapCommitment(honestSC, honestTicket); !errors.Is(err, protocol.ErrFreeSlotsExhausted) {
		t.Fatalf("9th honest 0-NOE miner should be blocked with ErrFreeSlotsExhausted, got %v", err)
	}

	// Bonded honest miner (>=100 NOE) is NOT blocked by free-slot saturation!
	m1 := testfixtures.NewBigramBrain()
	scBonded, nonceBonded, err := commitAndSign(bondedHonest, policy, 1, m1, "attack1-bonded")
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.SubmitCommitment(scBonded); err != nil {
		t.Fatalf("bonded miner must still enter after free slots saturate: %v", err)
	}

	// Advance to Canary Screening: all 8 Sybils NEVER reveal.
	canary := &evalvm.Exam{Name: "a1-canary", Tokens: []uint32{0, 1, 2, 3, 0, 1}}
	full := &evalvm.Exam{Name: "a1-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3}}
	if err := eng.FinalizeFutureReality(ncrypto.DomainHash("a1-bh", []byte("1")), canary, full); err != nil {
		t.Fatal(err)
	}
	cRes, _ := evalvm.Evaluate(m1, canary, policy.Tier)
	fRes, _ := evalvm.Evaluate(m1, full, policy.Tier)
	revBonded, _ := protocol.SignReveal(bondedHonest, policy.Tier.TierID, 1, m1, nonceBonded, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err := eng.SubmitReveal(revBonded); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}

	// Assert all 8 Sybils are marked StatusNonRevealSlash, yet burned strictly 0 NOE
	// (documenting the zero-bond griefing asymmetry addressed by SPEC-005 §4.4 FreeSlotKWork).
	for i, s := range sybils {
		if st, _ := eng.CandidateStatus(s.Address); st != protocol.StatusNonRevealSlash {
			t.Fatalf("sybil %d expected StatusNonRevealSlash, got %s", i, st)
		}
	}
	if led.TotalBurned() != 0 {
		t.Fatalf("0-NOE free-slot Sybils have 0 bond so TotalBurned must be 0, got %d", led.TotalBurned())
	}
	t.Logf("ATTACK #1 VERIFIED: 8 Sybils saturated all free slots (%d SHA-256 iters at baseBits=%d; ~%.2fM hashes at post-genesis baseBits=14), blocked 9th 0-NOE miner, burned 0 NOE, while bonded miner bypassed DoS.",
		totalPowIterations, testBaseBits, float64(postGenesisCost)/1e6)
}

// ============================================================================
// P1-2 Attack #2: H_exam Proposer Cherry-Picking / Forging Layer 1 ExamPayload
// ============================================================================

// TestKnownGap_ProposerExamCherryPickingAndForgery tests both halves of SPEC-003 §4.4 / Phase A2:
//  1. Enforced today: a proposer cannot tamper with Block.ExamPayload relative
//     to Header.ExamRoot (follower rejects with ErrInvalidExamRoot).
//  2. Known Gap #2B: a malicious proposer at H_exam+1 who colludes with miner
//     Mallory can embed a forged, self-consistent BlockExamPayload tailored to
//     Mallory's pre-committed model; Phase A2 consensus accepts it and Mallory
//     mints NOE.
//
// Remediated by: SPEC-004 §3 (on-chain TxExamData pool), §4 (validator
// commit-reveal beacon), and §5 (zero-discretion canonical exam derivation).
// Once Phase B SPEC-004 lands, flip the Part-2 assertion so proposer-crafted
// exam payloads are unconditionally rejected.
func TestKnownGap_ProposerExamCherryPickingAndForgery(t *testing.T) {
	proposer := redKey(t, "attack2-evil-proposer")
	mallory := redKey(t, "attack2-colluding-mallory")

	sched := ledger.DefaultTestnetSchedule() // H_commit=3, H_exam=5, H_reveal=8, H_final=10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 2

	genBalances := map[ncrypto.Address]uint64{
		mallory.Address: 500 * protocol.NoetsPerNOE,
	}
	chainProp, err := ledger.NewChain(sched, policy, proposer, genBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainFollower, err := ledger.NewChain(sched, policy, proposer, genBalances, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	// Mallory pre-commits a specialized "constant-2" model that only excels on all-2s exam!
	// (On balanced 0,1,2,3 reality data it performs worse than uniform, but on forged [2,2,2,...] it gets near-0 loss!)
	forgedBrain := &evalvm.Brain{
		Name: "Mallory-Constant2-Memorizer",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{-196608, -196608, 196608, -196608}},
			},
		},
	}

	scMal, nonceMal, err := commitAndSign(mallory, policy, 1, forgedBrain, "attack2-mal")
	if err != nil {
		t.Fatal(err)
	}
	commitTx, err := ledger.NewCommitTx(mallory, scMal, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainProp.SubmitTx(commitTx); err != nil {
		t.Fatal(err)
	}

	// Produce blocks 1..5 (H_exam = 5)
	for h := int64(1); h <= 5; h++ {
		blk, err := chainProp.ProduceBlock(proposer, 1770000000+h)
		if err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		if err := chainFollower.ApplyBlock(blk); err != nil {
			t.Fatalf("follower block %d: %v", h, err)
		}
	}

	// At H_exam+1 = 6: malicious proposer crafts a CHERRY-PICKED all-2s ExamPayload!
	cherryPicked := &ledger.BlockExamPayload{
		Name:         "forged-all-twos-cherrypick",
		CanaryTokens: []uint32{2, 2, 2, 2, 2, 2},
		FullTokens:   []uint32{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2},
	}
	blk6, err := chainProp.ProduceBlockWithExam(proposer, 1770000006, cherryPicked)
	if err != nil {
		t.Fatalf("ProduceBlockWithExam 6: %v", err)
	}

	// Part A: Tampering ExamPayload without matching Header.ExamRoot IS rejected!
	tampered := &ledger.Block{
		Header: blk6.Header,
		Txs:    blk6.Txs,
		ExamPayload: &ledger.BlockExamPayload{
			Name:         "different-payload",
			CanaryTokens: []uint32{0, 1, 2, 3},
			FullTokens:   []uint32{0, 1, 2, 3, 0, 1, 2, 3},
		},
		ProposerPubKey: blk6.ProposerPubKey,
		ProposerSig:    blk6.ProposerSig,
	}
	if err := chainFollower.ApplyBlock(tampered); !errors.Is(err, ledger.ErrExamRootMismatch) {
		t.Fatalf("expected ErrExamRootMismatch for mismatched ExamPayload, got %v", err)
	}

	// Part B: Self-consistent cherry-picked ExamPayload IS accepted under Phase A2!
	if err := chainFollower.ApplyBlock(blk6); err != nil {
		t.Fatalf("Phase A2 follower unexpectedly rejected self-consistent cherry-picked ExamPayload: %v", err)
	}

	// Mallory reveals against the forged all-2s exam and MINTS NOE!
	canaryExam := &evalvm.Exam{Name: cherryPicked.Name + "-canary", Tokens: cherryPicked.CanaryTokens}
	fullExam := &evalvm.Exam{Name: cherryPicked.Name, Tokens: cherryPicked.FullTokens}
	cRes, _ := evalvm.Evaluate(forgedBrain, canaryExam, policy.Tier)
	fRes, _ := evalvm.Evaluate(forgedBrain, fullExam, policy.Tier)
	revMal, _ := protocol.SignReveal(mallory, policy.Tier.TierID, 1, forgedBrain, nonceMal, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	revTx, err := ledger.NewRevealTx(mallory, revMal, 1_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chainProp.SubmitTx(revTx); err != nil {
		t.Fatal(err)
	}

	for h := int64(7); h <= 10; h++ {
		blk, err := chainProp.ProduceBlock(proposer, 1770000000+h)
		if err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		if err := chainFollower.ApplyBlock(blk); err != nil {
			t.Fatalf("follower block %d: %v", h, err)
		}
	}

	// Assert that under Phase A2, colluding proposer + Mallory successfully minted NOE!
	if chainFollower.TotalMinted() == 0 {
		t.Fatalf("expected Phase A2 proposer cherry-picking attack to succeed in minting NOE (confirming SPEC-004 necessity)")
	}
	if chainFollower.BalanceOf(mallory.Address) <= 500*protocol.NoetsPerNOE {
		t.Fatalf("expected Mallory balance > 500 NOE after cherry-picked win, got %d", chainFollower.BalanceOf(mallory.Address))
	}
	t.Logf("ATTACK #2 VERIFIED: (A) ExamPayload/ExamRoot mismatch rejected by Phase A2; (B) colluding proposer cherry-picked ExamPayload minted %.2f NOE for Mallory (confirms why Phase B SPEC-004 zero-discretion oracle is mandatory before mainnet).",
		float64(chainFollower.TotalMinted())/float64(protocol.NoetsPerNOE))
}

// ============================================================================
// P1-2 Attack #3: Layer 1 Post-Submission Reverse Flooding
// ============================================================================

func buildLayer1Attack3HonestDocs(cutoff int64) []miner.RealityArtifact {
	return []miner.RealityArtifact{
		{Source: "arxiv", ID: "arx-1", PublishedUnix: cutoff + 600, Content: []byte("Deterministic integer state-space architectures enable bit-exact cross-ISA verification across arm64 and amd64 without IEEE-754 rounding drift. " + string(make([]byte, 0)))},
		{Source: "arxiv", ID: "arx-2", PublishedUnix: cutoff + 1200, Content: []byte("Paired batch-means lower confidence bounds prevent spurious breakthroughs caused by finite-sample cross-entropy variance on short evaluation streams.")},
		{Source: "arxiv", ID: "arx-3", PublishedUnix: cutoff + 1800, Content: []byte("Post-quantum lattice signatures under FIPS 204 ML-DSA-65 authenticate validator quorum certificates and zero-premine miner commitments cleanly.")},
		{Source: "arxiv", ID: "arx-4", PublishedUnix: cutoff + 2400, Content: []byte("Content-addressed tensor deduplication preserves historical brain lineage while pruning unreferenced candidate weights at epoch finalization.")},
		{Source: "arxiv", ID: "arx-5", PublishedUnix: cutoff + 3000, Content: []byte("Commit-reveal randomness beacons remove single-proposer grinding over future reality corpus selection and formal mathematical task seeds.")},
		{Source: "rfc", ID: "rfc-1", PublishedUnix: cutoff + 900, Content: []byte("Peer-to-peer gossip frames enforce strict length prefixes and versioned handshakes to isolate incompatible genesis hashes immediately on connect.")},
		{Source: "rfc", ID: "rfc-2", PublishedUnix: cutoff + 1500, Content: []byte("Cryptographic state roots commit every consensus-relevant balance, validator voting power, epoch stage, and active baseline weight root.")},
		{Source: "rfc", ID: "rfc-3", PublishedUnix: cutoff + 2100, Content: []byte("Bounded per-epoch free-entry slots with exponentially rising micro-PoW preserve permissionless zero-NOE onboarding without unbounded mempool DoS.")},
		{Source: "rfc", ID: "rfc-4", PublishedUnix: cutoff + 2700, Content: []byte("Equivocation evidence proving two distinct signed blocks at the same height and round triggers deterministic validator slashing and unbonding.")},
		{Source: "rfc", ID: "rfc-5", PublishedUnix: cutoff + 3300, Content: []byte("Minimal pure-integer arithmetic tables in Q16.16 fixed point allow mobile light clients to audit candidate canary slices completely offline.")},
		// Pre-cutoff leaked doc MUST be skipped
		{Source: "arxiv", ID: "arx-precutoff-leak", PublishedUnix: cutoff - 10, Content: []byte("PRE_CUTOFF_LEAKED_MEMORIZED_CORPUS_MUST_BE_DROPPED_BY_ARROW_OF_TIME_FILTER")},
	}
}

// TestAttackLayer1SingleSourceReverseFloodingCapped verifies the enforced Phase A2
// single-source cap: a 200-doc post-cutoff reverse flood on 1 source is strictly
// bounded at <= 40% (MaxSourceShareBps = 4000), and pre-cutoff docs are discarded.
func TestAttackLayer1SingleSourceReverseFloodingCapped(t *testing.T) {
	const cutoff int64 = 1796780000
	const windowEnd int64 = 1796787200
	futureBH := ncrypto.DomainHash("attack3-future-bh", []byte("ep-7"))

	policy := miner.DefaultRealityPolicy(cutoff, windowEnd, 400, 2000)
	policy.MinDistinctSources = 2
	policy.MaxSourceShareBps = 4_000 // 40% hard cap = 800 B max per source

	singleFlood := buildLayer1Attack3HonestDocs(cutoff)
	for i := 0; i < 200; i++ {
		singleFlood = append(singleFlood, miner.RealityArtifact{
			Source:        "github-commits",
			ID:            fmt.Sprintf("evil-commit-%03d", i),
			PublishedUnix: cutoff + 100 + int64(i),
			Content:       []byte(fmt.Sprintf("FLOOD_PAYLOAD_%03d_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", i)),
		})
	}

	bSingle, err := miner.AssembleLayer1RealityBundle(7, futureBH, singleFlood, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle (single-source flood): %v", err)
	}
	maxCap := (policy.TargetFullBytes * policy.MaxSourceShareBps) / 10_000
	if bSingle.SourceBytes["github-commits"] > maxCap {
		t.Fatalf("single-source reverse flood bypassed 40%% cap: got %d B > %d B", bSingle.SourceBytes["github-commits"], maxCap)
	}
	for _, sel := range bSingle.Selected {
		if sel.ID == "arx-precutoff-leak" || sel.PublishedUnix <= cutoff {
			t.Fatalf("pre-cutoff leaked doc MUST NOT be admitted into bundle: %+v", sel)
		}
	}
	honestShare := bSingle.SourceBytes["arxiv"] + bSingle.SourceBytes["rfc"]
	if honestShare < policy.TargetFullBytes-maxCap {
		t.Fatalf("expected honest sources >= %d B, got %d B", policy.TargetFullBytes-maxCap, honestShare)
	}
}

// TestKnownGap_Layer1DualSourceReverseFlooding documents Known Gap #3 (dual-source):
// coordinated 2-source reverse flooding across 2 allowlisted sources can still
// capture up to 80% of TargetFullBytes under v0.9 source-cap-only assembly
// (while unlisted source labels are rejected by DefaultAllowedSources()).
//
// Remediated by: SPEC-004 §3.2 (100% burned per-byte DataFee), §6.4 (TrimBps
// symmetric trimmed paired scoring), and §6.5 (fixed Layer 2 formal task share).
// Once Phase B SPEC-004 lands, flip the assertion to verify dual-source flooding
// cannot bypass burned DataFee + trimmed scoring + Layer 2 non-regression.
func TestKnownGap_Layer1DualSourceReverseFlooding(t *testing.T) {
	const cutoff int64 = 1796780000
	const windowEnd int64 = 1796787200
	futureBH := ncrypto.DomainHash("attack3-future-bh", []byte("ep-7"))

	policy := miner.DefaultRealityPolicy(cutoff, windowEnd, 400, 2000)
	policy.MinDistinctSources = 2
	policy.MaxSourceShareBps = 4_000 // 40% hard cap = 800 B max per source
	maxCap := (policy.TargetFullBytes * policy.MaxSourceShareBps) / 10_000

	twoSourceFlood := buildLayer1Attack3HonestDocs(cutoff)
	padA := make([]byte, 500)
	padB := make([]byte, 500)
	for i := range padA {
		padA[i] = 'A'
		padB[i] = 'B'
	}
	for i := 0; i < 40; i++ {
		twoSourceFlood = append(twoSourceFlood, miner.RealityArtifact{
			Source:        "github-commits",
			ID:            fmt.Sprintf("evil-big-a-%03d", i),
			PublishedUnix: cutoff + 100 + int64(i),
			Content:       []byte(fmt.Sprintf("FLOOD_A_%03d_%s", i, string(padA))),
		})
		twoSourceFlood = append(twoSourceFlood, miner.RealityArtifact{
			Source:        "hackernews",
			ID:            fmt.Sprintf("evil-big-b-%03d", i),
			PublishedUnix: cutoff + 200 + int64(i),
			Content:       []byte(fmt.Sprintf("FLOOD_B_%03d_%s", i, string(padB))),
		})
		// Unlisted arbitrary source labels must be dropped by DefaultAllowedSources().
		twoSourceFlood = append(twoSourceFlood, miner.RealityArtifact{
			Source:        "attacker-blog-feed",
			ID:            fmt.Sprintf("evil-unlisted-%03d", i),
			PublishedUnix: cutoff + 250 + int64(i),
			Content:       []byte(fmt.Sprintf("FLOOD_UNLISTED_%03d_%s", i, string(padB))),
		})
	}
	bTwo, err := miner.AssembleLayer1RealityBundle(7, futureBH, twoSourceFlood, policy)
	if err != nil {
		t.Fatalf("AssembleLayer1RealityBundle (2-source flood): %v", err)
	}
	if bTwo.SourceBytes["attacker-blog-feed"] != 0 {
		t.Fatalf("unlisted source attacker-blog-feed was admitted: %d bytes", bTwo.SourceBytes["attacker-blog-feed"])
	}
	attackerTotal := bTwo.SourceBytes["github-commits"] + bTwo.SourceBytes["hackernews"]
	if attackerTotal > 2*maxCap {
		t.Fatalf("2-source flood exceeded 2*40%% cap: got %d > %d", attackerTotal, 2*maxCap)
	}
	if attackerTotal <= maxCap {
		t.Fatalf("expected 2-source coordinated flood to exceed single-source 40%% cap (got %d <= %d), demonstrating why SPEC-004 trimmed scoring + Layer 2 share are needed", attackerTotal, maxCap)
	}
	t.Logf("KNOWN GAP #3 VERIFIED: 2-source coordinated flood reached %d/%d B (%.1f%% — remediated by SPEC-004 §3.2/§6.4/§6.5).",
		attackerTotal, policy.TargetFullBytes, float64(attackerTotal)*100/float64(policy.TargetFullBytes))
}

// ============================================================================
// P1-2 Attack #4: Small-Exam Statistical Noise vs r_min / Z=3 LCB Gate
// ============================================================================

// TestAttackSmallExamNoiseAndFalseBreakthroughs directly measures:
//  1. Cross-epoch loss variance of the EXACT same evalvm model on tiny 32-token
//     random exams (showing huge stddev relative to r_min).
//  2. Zero-true-skill paired noise trials comparing naive raw-mean gating on
//     small exams (4 batches, no Z=3) vs SPEC-005 §3 paired batch-means Z=3
//     (32 batches), asserting that small-exam naive gating suffers high false
//     breakthroughs (>10%) while SPEC-005 Z=3 suppresses false positives (<2%)
//     and unconditionally rejects exams with fewer than SignificanceMinBatches.
func TestAttackSmallExamNoiseAndFalseBreakthroughs(t *testing.T) {
	// Part 1: Measure real evalvm.Evaluate cross-epoch loss variance of M1-Bigram on 32-token random exams.
	rng := rand.New(rand.NewPCG(1337, 9001))
	m1 := testfixtures.NewBigramBrain()
	const numSmallExams = 40
	losses := make([]float64, numSmallExams)
	var sum float64
	for e := 0; e < numSmallExams; e++ {
		toks := make([]uint32, 32)
		for i := range toks {
			// Mixture of cyclic trend + random perturbation
			if i > 0 && rng.Float64() < 0.70 {
				toks[i] = (toks[i-1] + 1) % 4
			} else {
				toks[i] = uint32(rng.IntN(4))
			}
		}
		res, err := evalvm.Evaluate(m1, &evalvm.Exam{Name: fmt.Sprintf("small-%d", e), Tokens: toks}, evalvm.TierEdge())
		if err != nil {
			t.Fatal(err)
		}
		losses[e] = float64(res.LossInt64)
		sum += losses[e]
	}
	mean := sum / float64(numSmallExams)
	var varSum float64
	for _, x := range losses {
		d := x - mean
		varSum += d * d
	}
	stddev := math.Sqrt(varSum / float64(numSmallExams-1))
	// On a tiny 32-token exam, relative stddev is far above SPEC-005 r_min (~0.5%)!
	relStddev := stddev / mean
	if relStddev < 0.03 {
		t.Fatalf("expected large relative cross-epoch stddev (>3%%) on 32-token exam, got %.4f", relStddev)
	}

	// Part 2: Zero-true-gain paired comparison across 400 trials:
	//   - Naive small exam (4 batches, gated only by r_q16 >= RMinQ16, no Z=3)
	//   - SPEC-005 §3 (32 batches, gated by r_q16 >= RMinQ16 AND Z=3 LCB)
	const (
		trials           = 400
		baseMean   int64 = 2_500_000
		batchNoise       = 220_000.0
	)
	naiveFalsePos := 0
	spec005FalsePos := 0

	for tr := 0; tr < trials; tr++ {
		// Small 4-batch naive exam (no Z=3)
		var sb4, sc4 int64
		b4 := make([]int64, 4)
		c4 := make([]int64, 4)
		for j := 0; j < 4; j++ {
			b4[j] = baseMean
			c4[j] = baseMean + int64(rng.NormFloat64()*batchNoise) // zero true improvement!
			sb4 += b4[j]
			sc4 += c4[j]
		}
		r4, _ := protocol.ComputeLogRelativeGainQ16(sb4/4, sc4/4)
		if r4 >= protocol.RMinQ16 {
			naiveFalsePos++
		}
		// Also verify SPEC-005 CheckBatchSignificance unconditionally rejects 4 < 32 batches!
		if sig4 := protocol.CheckBatchSignificance(b4, c4, protocol.SignificanceMinBatches, protocol.SignificanceZ); sig4.Passed {
			t.Fatalf("SPEC-005 CheckBatchSignificance must reject 4 < %d batches", protocol.SignificanceMinBatches)
		}

		// SPEC-005 32-batch Z=3 paired exam (same per-batch noise, zero true improvement)
		var sb32, sc32 int64
		b32 := make([]int64, protocol.SignificanceMinBatches)
		c32 := make([]int64, protocol.SignificanceMinBatches)
		for j := 0; j < protocol.SignificanceMinBatches; j++ {
			b32[j] = baseMean
			c32[j] = baseMean + int64(rng.NormFloat64()*batchNoise)
			sb32 += b32[j]
			sc32 += c32[j]
		}
		r32, _ := protocol.ComputeLogRelativeGainQ16(sb32/int64(len(b32)), sc32/int64(len(c32)))
		sig32 := protocol.CheckBatchSignificance(b32, c32, protocol.SignificanceMinBatches, protocol.SignificanceZ)
		if r32 >= protocol.RMinQ16 && sig32.Passed {
			spec005FalsePos++
		}
	}

	naiveRate := float64(naiveFalsePos) / float64(trials)
	spec005Rate := float64(spec005FalsePos) / float64(trials)
	if naiveRate < 0.20 {
		t.Fatalf("expected high false-breakthrough rate (>=20%%) on small noisy exam without Z=3, got %.2f%% (%d/%d)",
			naiveRate*100, naiveFalsePos, trials)
	}
	if spec005Rate > 0.02 {
		t.Fatalf("SPEC-005 32-batch Z=3 false-breakthrough rate must stay <=2%%, got %.2f%% (%d/%d)",
			spec005Rate*100, spec005FalsePos, trials)
	}
	t.Logf("ATTACK #4 VERIFIED: 32-token evalvm cross-epoch stddev=%.0f μnat (%.1f%% of mean); zero-skill false breakthroughs dropped from %.1f%% (%d/%d, 4-batch naive) to %.2f%% (%d/%d, SPEC-005 32-batch Z=3).",
		stddev, relStddev*100, naiveRate*100, naiveFalsePos, trials, spec005Rate*100, spec005FalsePos, trials)
}

// ============================================================================
// P1-2 Attack #5: BFT Mode TxBootstrapCommit Mempool -> Block -> Reveal -> Mint
// ============================================================================

// TestAttackAndFlowBFTBootstrapCommitMempoolToMint runs a real 3-validator P2P
// BFT cluster starting from strictly 0 NOE genesis balances and verifies that a
// 0-NOE miner's TxBootstrapCommit gossips into mempool, is included in a BFT
// 2/3+ QC block (never stuck in mempool), followed by ExamPayload anchoring at
// H_exam+1, TxReveal inclusion, and Epoch 1 NOE minting across all 3 validators.
func TestAttackAndFlowBFTBootstrapCommitMempoolToMint(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 3)
	vals := make([]ledger.Validator, 3)
	for i := 0; i < 3; i++ {
		kp := redKey(t, fmt.Sprintf("attack5-bft-val-%d", i))
		kps[i] = kp
		vals[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE, // 300 total -> quorum 201 (needs 3/3 or 2/3+? >2/3 of 300 = 201 -> needs all 3!)
		}
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	minerKP := redKey(t, "attack5-zero-noe-miner")

	sched := ledger.DefaultTestnetSchedule() // H_commit=3, H_exam=5, H_reveal=8, H_final=10
	const testDiffBits uint8 = 6
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 4
	policy.BootstrapDifficultyBits = testDiffBits

	examPayload := &ledger.BlockExamPayload{
		Name:         "bft-bootstrap-exam",
		CanaryTokens: []uint32{0, 1, 2, 3, 0, 1},
		FullTokens:   []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0},
	}

	nodes := make([]*p2p.PeerNode, 3)
	chains := make([]*ledger.Chain, 3)
	nodeByAddr := make(map[ncrypto.Address]*p2p.PeerNode, 3)
	idxByAddr := make(map[ncrypto.Address]int, 3)

	for i := 0; i < 3; i++ {
		// Strictly zero-premine: nil genesis balances!
		ch, err := ledger.NewChain(sched, policy, kps[0], nil, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		ch.EnableBFT(vs)
		chains[i] = ch

		n := p2p.NewPeerNode(fmt.Sprintf("bft-v%d", i), ch)
		n.NowFunc = func() time.Time { return time.Unix(1770000005, 0) }
		n.SetValidatorKey(kps[i])
		if err := n.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
			t.Fatalf("init WAL node %d: %v", i, err)
		}
		n.BuildExamPayload = func(epoch uint64, hCommitTs int64, bh ncrypto.Hash) (*ledger.BlockExamPayload, error) {
			return examPayload, nil
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start node %d: %v", i, err)
		}
		nodes[i] = n
		nodeByAddr[kps[i].Address] = n
		idxByAddr[kps[i].Address] = i
	}
	defer func() {
		for _, n := range nodes {
			_ = n.Close()
		}
	}()

	// Full mesh: 1->0, 2->0, 2->1
	for _, pair := range [][2]int{{1, 0}, {2, 0}, {2, 1}} {
		if err := nodes[pair[0]].Connect(nodes[pair[1]].Addr()); err != nil {
			t.Fatalf("connect %d->%d: %v", pair[0], pair[1], err)
		}
	}
	waitUntil := func(timeout time.Duration, cond func() bool, desc string) {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for %s", desc)
	}
	hasExactOtherPeers := func(n *p2p.PeerNode, wantA, wantB string) bool {
		ids := n.ConnectedPeerIDs()
		return len(ids) == 2 && ((ids[0] == wantA && ids[1] == wantB) || (ids[0] == wantB && ids[1] == wantA))
	}
	waitUntil(3*time.Second, func() bool {
		return hasExactOtherPeers(nodes[0], "bft-v1", "bft-v2") &&
			hasExactOtherPeers(nodes[1], "bft-v0", "bft-v2") &&
			hasExactOtherPeers(nodes[2], "bft-v0", "bft-v1")
	}, "all 3 BFT peers meshed with exact distinct peer IDs (2 other validators each)")
	for i, n := range nodes {
		if pc := n.PeerCount(); pc > 4 {
			t.Fatalf("node[%d] PeerCount=%d > 4 after PEX mesh settled", i, pc)
		}
	}

	// Construct client-signed TxBootstrapCommit for 0-NOE miner (fee=0, bond=0, valid GenesisTicket).
	m1 := testfixtures.NewBigramBrain()
	nonceM1 := ncrypto.DomainHash("attack5-nonce", []byte("ep1-m1"))
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  minerKP.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   m1.ArchHash(),
		WeightRoot: m1.WeightRoot(),
		Nonce:      nonceM1,
	})
	sc, err := ncrypto.SignCommitment(minerKP, policy.Tier.TierID, 1, 0, commitHash)
	if err != nil {
		t.Fatal(err)
	}
	ticket := protocol.MineGenesisTicket(minerKP.Address, 1, policy.Tier.TierID, commitHash, testDiffBits)
	bootTx, err := ledger.NewBootstrapCommitTx(minerKP, sc, &ticket, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Track tip hash across BFT blocks without touching PeerNode's internal lock.
	tipHash := chains[0].GenesisHash()
	commitIncludedHeight := uint64(0)
	revealIncludedHeight := uint64(0)

	// Track live CometBFT ProposerPriority schedule across heights (race-free local mirror).
	curVS := vs.Clone()

	// Gossip TxBootstrapCommit from a peer that is NOT the height-1 proposer so
	// the height-1 proposer receives it over real TCP MsgTx gossip into its mempool!
	h1PropAddr := mustProposerForHeight(t, curVS, 1, tipHash).Address
	senderIdx := (idxByAddr[h1PropAddr] + 1) % 3
	nodes[senderIdx].BroadcastTx(bootTx, nil)
	time.Sleep(120 * time.Millisecond)

	// Drive heights 1..10 through rotating BFT consensus!
	for h := uint64(1); h <= 10; h++ {
		if h == 7 {
			// StageReveal opens after H_exam+1 (height 6): gossip TxReveal from non-proposer!
			canaryExam := &evalvm.Exam{Name: examPayload.Name + "-canary", Tokens: examPayload.CanaryTokens}
			fullExam := &evalvm.Exam{Name: examPayload.Name, Tokens: examPayload.FullTokens}
			cRes, err := evalvm.Evaluate(m1, canaryExam, policy.Tier)
			if err != nil {
				t.Fatal(err)
			}
			fRes, err := evalvm.Evaluate(m1, fullExam, policy.Tier)
			if err != nil {
				t.Fatal(err)
			}
			rev, err := protocol.SignReveal(minerKP, policy.Tier.TierID, 1, m1, nonceM1, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
			if err != nil {
				t.Fatal(err)
			}
			revTx, err := ledger.NewRevealTx(minerKP, rev, 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			h7PropAddr := mustProposerForHeight(t, curVS, 7, tipHash).Address
			revSender := (idxByAddr[h7PropAddr] + 1) % 3
			nodes[revSender].BroadcastTx(revTx, nil)
			time.Sleep(120 * time.Millisecond)
		}

		schedProp := mustProposerForHeight(t, curVS, h, tipHash)
		propNode := nodeByAddr[schedProp.Address]
		blk, err := propNode.ProposeBFTBlockOverP2P(int64(1770000000+h), 5*time.Second)
		if err != nil {
			t.Fatalf("height %d ProposeBFTBlockOverP2P: %v", h, err)
		}
		if blk.QC == nil || len(blk.QC.Votes) < 3 {
			t.Fatalf("height %d expected 3/3 QC votes, got %+v", h, blk.QC)
		}
		for _, tx := range blk.Txs {
			if tx.Type == ledger.TxBootstrapCommit {
				commitIncludedHeight = h
			}
			if tx.Type == ledger.TxReveal {
				revealIncludedHeight = h
			}
		}
		tipHash = blk.Hash()
		curVS = curVS.CopyIncrementProposerPriority(1)
		targetH := h
		waitUntil(3*time.Second, func() bool {
			return nodes[0].Height() >= targetH && nodes[1].Height() >= targetH && nodes[2].Height() >= targetH
		}, fmt.Sprintf("all 3 validators synced to height %d", h))
	}

	// Close network goroutines cleanly before reading chain internals under -race.
	for _, n := range nodes {
		_ = n.Close()
	}

	if commitIncludedHeight == 0 || commitIncludedHeight > 3 {
		t.Fatalf("TxBootstrapCommit must be packed in commit window (H<=3), got height=%d", commitIncludedHeight)
	}
	if revealIncludedHeight < 7 || revealIncludedHeight > 8 {
		t.Fatalf("TxReveal must be packed in reveal window (H 7..8), got height=%d", revealIncludedHeight)
	}

	root0 := chains[0].ComputeStateRoot()
	for i, ch := range chains {
		if ch.MempoolCount() != 0 {
			t.Fatalf("validator %d still has %d stuck txs in mempool!", i, ch.MempoolCount())
		}
		if ch.ComputeStateRoot() != root0 {
			t.Fatalf("validator %d StateRoot diverged from validator 0", i)
		}
		if ch.TotalGenesis() != 0 {
			t.Fatalf("validator %d TotalGenesis must be 0, got %d", i, ch.TotalGenesis())
		}
		if ch.TotalMinted() == 0 || ch.BalanceOf(minerKP.Address) == 0 {
			t.Fatalf("validator %d 0-NOE miner failed to mint over BFT: minted=%d bal=%d",
				i, ch.TotalMinted(), ch.BalanceOf(minerKP.Address))
		}
		if len(ch.EpochHistorySnapshot()) != 1 || !ch.EpochHistorySnapshot()[0].Ratcheted || ch.ActiveEpochBaseline().Name != "M1-Bigram-Linear" {
			t.Fatalf("validator %d expected Epoch 1 ratcheted to M1-Bigram-Linear, got history=%d baseline=%s",
				i, len(ch.EpochHistorySnapshot()), ch.ActiveEpochBaseline().Name)
		}
		if err := ch.CheckConservation(); err != nil {
			t.Fatalf("validator %d conservation failed: %v", i, err)
		}
	}
	t.Logf("ATTACK/FLOW #5 VERIFIED: 3-validator P2P BFT cluster packed TxBootstrapCommit (H=%d) and TxReveal (H=%d), drained mempool=0 across all 3 validators, ratcheted Gen #1, and minted %.2f NOE from strictly 0 NOE genesis.",
		commitIncludedHeight, revealIncludedHeight, float64(chains[0].BalanceOf(minerKP.Address))/float64(protocol.NoetsPerNOE))
}

// ============================================================================
// P1-2 Attack #6: Full Zero-Premine Cold Start From Strictly 0 NOE
// ============================================================================

// TestZeroPremineColdStartFromZeroNOE verifies the complete multi-epoch cold
// start from TotalGenesis == 0 NOE:
//   - Epoch 1: 0-NOE Alice enters via GenesisTicket free slot (slot 1/8),
//     reveals M1-Bigram, beats M0-Uniform, and mints the very first NOE.
//   - Epoch 2: Alice transfers bond capital to Carol, who posts a real 100 NOE
//     bonded commitment and wins with M2-Recurrent; simultaneously, a brand-new
//     0-NOE newcomer Bob STILL enters via a free slot at the automatically
//     elevated post-genesis difficulty (+PostGenesisFreeDifficultyStep = +2 bits).
//   - Strictly asserts TotalGenesis == 0 and Ledger.CheckConservation().
func TestZeroPremineColdStartFromZeroNOE(t *testing.T) {
	const baseBits uint8 = 6
	policy := protocol.DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 4
	policy.SignificanceMinBatches = 4
	policy.BootstrapDifficultyBits = baseBits
	led := protocol.NewLedger() // ZERO genesis credits!

	alice := redKey(t, "coldstart-alice")
	carol := redKey(t, "coldstart-carol")
	newcomerBob := redKey(t, "coldstart-bob-zero-noe")

	if led.TotalGenesis() != 0 || led.CirculatingSupply() != 0 {
		t.Fatalf("cold start must begin at strictly 0 NOE")
	}

	// ---- Epoch 1: 0-NOE Alice enters via GenesisTicket free slot ----
	ep1, err := protocol.NewEpochEngine(1, policy, led, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	req1, rem1, err := ep1.RequiredFreeEntryDifficulty()
	if err != nil || req1 != baseBits || rem1 != protocol.MaxFreeEntrySlotsPerEpoch {
		t.Fatalf("ep1 expected bits=%d rem=%d, got bits=%d rem=%d err=%v", baseBits, protocol.MaxFreeEntrySlotsPerEpoch, req1, rem1, err)
	}

	m1 := testfixtures.NewBigramBrain()
	nonceAlice := ncrypto.DomainHash("coldstart-nonce", []byte("ep1-alice"))
	cAlice := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: alice.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: m1.ArchHash(), WeightRoot: m1.WeightRoot(), Nonce: nonceAlice,
	})
	scAlice, err := ncrypto.SignCommitment(alice, policy.Tier.TierID, 1, 0, cAlice)
	if err != nil {
		t.Fatal(err)
	}
	ticketAlice := protocol.MineGenesisTicket(alice.Address, 1, policy.Tier.TierID, cAlice, req1)
	if err := ep1.SubmitBootstrapCommitment(scAlice, ticketAlice); err != nil {
		t.Fatalf("ep1 Alice bootstrap commit: %v", err)
	}

	canary1 := &evalvm.Exam{Name: "cs-ep1-c", Tokens: []uint32{0, 1, 2, 3, 0, 1}}
	full1 := &evalvm.Exam{Name: "cs-ep1-f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0}}
	if err := ep1.FinalizeFutureReality(ncrypto.DomainHash("cs-bh", []byte("1")), canary1, full1); err != nil {
		t.Fatal(err)
	}
	ac1, _ := evalvm.Evaluate(m1, canary1, policy.Tier)
	af1, _ := evalvm.Evaluate(m1, full1, policy.Tier)
	revAlice, _ := protocol.SignReveal(alice, policy.Tier.TierID, 1, m1, nonceAlice, ac1.LossInt64, af1.LossInt64, af1.TraceRoot, af1.StepCheckpoints)
	if err := ep1.SubmitReveal(revAlice); err != nil {
		t.Fatal(err)
	}
	if err := ep1.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := ep1.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	sum1, err := ep1.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !sum1.Breakthrough || sum1.MintedNoets == 0 || led.BalanceOf(alice.Address) != sum1.MintedNoets {
		t.Fatalf("ep1 cold start must mint first NOE to Alice: sum=%+v bal=%d", sum1, led.BalanceOf(alice.Address))
	}
	if led.CirculatingSupply() < protocol.GenesisBootstrapThresholdNoets {
		t.Fatalf("expected ep1 breakthrough mint >= bootstrap threshold (%d), got %d",
			protocol.GenesisBootstrapThresholdNoets, led.CirculatingSupply())
	}

	// ---- Epoch 2: Bonded Carol (funded from Alice's mined NOE) + 0-NOE Bob (elevated +2 bit difficulty) ----
	transferAmt := 200 * protocol.NoetsPerNOE
	if err := led.Transfer(alice.Address, carol.Address, transferAmt); err != nil {
		t.Fatal(err)
	}

	ep2, err := protocol.NewEpochEngine(2, policy, led, ep1.Baseline())
	if err != nil {
		t.Fatal(err)
	}
	// Verify post-genesis free-slot difficulty automatically stepped up by +PostGenesisFreeDifficultyStep (+2 bits)!
	req2, _, err := ep2.RequiredFreeEntryDifficulty()
	wantReq2 := baseBits + protocol.PostGenesisFreeDifficultyStep
	if err != nil || req2 != wantReq2 {
		t.Fatalf("ep2 post-genesis free-slot difficulty expected %d (+%d bits), got %d (err=%v)",
			wantReq2, protocol.PostGenesisFreeDifficultyStep, req2, err)
	}

	// Bonded Carol commits M2-Recurrent with 100 NOE bond
	m2 := testfixtures.NewRecurrentGatedBrain()
	scCarol, nonceCarol, err := commitAndSign(carol, policy, 2, m2, "coldstart-ep2-carol")
	if err != nil {
		t.Fatal(err)
	}
	if err := ep2.SubmitCommitment(scCarol); err != nil {
		t.Fatalf("ep2 Carol bonded commit: %v", err)
	}

	// 0-NOE Bob STILL enters permissionlessly via free slot using elevated req2 difficulty
	bobModel := testfixtures.NewBigramBrain()
	nonceBob := ncrypto.DomainHash("coldstart-nonce", []byte("ep2-bob"))
	cBob := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: newcomerBob.Address, Tier: policy.Tier.TierID, Epoch: 2,
		ArchHash: bobModel.ArchHash(), WeightRoot: bobModel.WeightRoot(), Nonce: nonceBob,
	})
	scBob, _ := ncrypto.SignCommitment(newcomerBob, policy.Tier.TierID, 2, 0, cBob)
	ticketBob := protocol.MineGenesisTicket(newcomerBob.Address, 2, policy.Tier.TierID, cBob, req2)
	if err := ep2.SubmitBootstrapCommitment(scBob, ticketBob); err != nil {
		t.Fatalf("ep2 0-NOE Bob free-slot commit failed: %v", err)
	}

	canary2 := &evalvm.Exam{Name: "cs-ep2-c", Tokens: []uint32{1, 2, 3, 0, 1, 2}}
	full2 := &evalvm.Exam{Name: "cs-ep2-f", Tokens: []uint32{1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1}}
	if err := ep2.FinalizeFutureReality(ncrypto.DomainHash("cs-bh", []byte("2")), canary2, full2); err != nil {
		t.Fatal(err)
	}
	cc2, _ := evalvm.Evaluate(m2, canary2, policy.Tier)
	cf2, _ := evalvm.Evaluate(m2, full2, policy.Tier)
	revCarol, _ := protocol.SignReveal(carol, policy.Tier.TierID, 2, m2, nonceCarol, cc2.LossInt64, cf2.LossInt64, cf2.TraceRoot, cf2.StepCheckpoints)
	if err := ep2.SubmitReveal(revCarol); err != nil {
		t.Fatal(err)
	}
	bc2, _ := evalvm.Evaluate(bobModel, canary2, policy.Tier)
	bf2, _ := evalvm.Evaluate(bobModel, full2, policy.Tier)
	revBob, _ := protocol.SignReveal(newcomerBob, policy.Tier.TierID, 2, bobModel, nonceBob, bc2.LossInt64, bf2.LossInt64, bf2.TraceRoot, bf2.StepCheckpoints)
	if err := ep2.SubmitReveal(revBob); err != nil {
		t.Fatal(err)
	}

	if err := ep2.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := ep2.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	sum2, err := ep2.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !sum2.Breakthrough || *sum2.WinnerAddr != carol.Address || sum2.MintedNoets == 0 {
		t.Fatalf("ep2 expected bonded Carol breakthrough, got %+v", sum2)
	}
	if led.TotalGenesis() != 0 {
		t.Fatalf("TotalGenesis must remain strictly 0, got %d", led.TotalGenesis())
	}
	if err := led.CheckConservation(); err != nil {
		t.Fatalf("zero-premine conservation failed: %v", err)
	}
	t.Logf("COLD START #6 VERIFIED: TotalGenesis=0 NOE -> Ep1 0-NOE Alice minted %.2f NOE (free slot, bits=%d) -> Ep2 bonded Carol minted %.2f NOE while 0-NOE Bob still entered at post-genesis difficulty (bits=%d); conservation OK.",
		float64(sum1.MintedNoets)/float64(protocol.NoetsPerNOE), req1,
		float64(sum2.MintedNoets)/float64(protocol.NoetsPerNOE), req2)
}
