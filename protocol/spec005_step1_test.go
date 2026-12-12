package protocol

import (
	"encoding/json"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// TestSpec005Step1Q48ConstantsRegenerated independently regenerates all Q48
// fixed-point constants from SPEC-005 §2.4 using 256-bit math/big precision
// series (outside consensus code) and asserts bit-exact equality.
func TestSpec005Step1Q48ConstantsRegenerated(t *testing.T) {
	const prec = 256
	scale := new(big.Float).SetPrec(prec).SetUint64(Q48Scale)

	// -ln(1 - x) = sum_{k=1..40} x^k / k for small x = w_bps / (256 * 10000)
	computeLambdaQ48 := func(wBps uint64) uint64 {
		x := new(big.Float).SetPrec(prec).Quo(
			new(big.Float).SetPrec(prec).SetUint64(wBps),
			new(big.Float).SetPrec(prec).SetUint64(DefaultAlphaDenom*BasisPoints),
		)
		xPow := new(big.Float).SetPrec(prec).Set(x)
		sum := new(big.Float).SetPrec(prec)
		for k := uint64(1); k <= 40; k++ {
			term := new(big.Float).SetPrec(prec).Quo(xPow, new(big.Float).SetPrec(prec).SetUint64(k))
			sum.Add(sum, term)
			xPow.Mul(xPow, x)
		}
		scaled := new(big.Float).SetPrec(prec).Mul(sum, scale)
		out, _ := scaled.Uint64() // truncates toward zero == floor for positive values
		return out
	}

	if got := computeLambdaQ48(2500); got != LambdaQ48Edge {
		t.Fatalf("LambdaQ48Edge mismatch: regenerated=%d const=%d", got, LambdaQ48Edge)
	}
	if got := computeLambdaQ48(3500); got != LambdaQ48Desktop {
		t.Fatalf("LambdaQ48Desktop mismatch: regenerated=%d const=%d", got, LambdaQ48Desktop)
	}
	if got := computeLambdaQ48(4000); got != LambdaQ48Flagship {
		t.Fatalf("LambdaQ48Flagship mismatch: regenerated=%d const=%d", got, LambdaQ48Flagship)
	}

	// 1 - e^{-0.5} = sum_{k=1..60} (-1)^(k+1) * (0.5)^k / k!
	half := new(big.Float).SetPrec(prec).SetFloat64(0.5)
	term := new(big.Float).SetPrec(prec).Set(half)
	gSum := new(big.Float).SetPrec(prec).Set(term)
	for k := uint64(2); k <= 60; k++ {
		term.Mul(term, half)
		term.Quo(term, new(big.Float).SetPrec(prec).SetUint64(k))
		if k%2 == 1 {
			gSum.Add(gSum, term)
		} else {
			gSum.Sub(gSum, term)
		}
	}
	gScaled := new(big.Float).SetPrec(prec).Mul(gSum, scale)
	gotGHalf, _ := gScaled.Uint64()
	if gotGHalf != GHalfQ48 {
		t.Fatalf("GHalfQ48 mismatch: regenerated=%d const=%d", gotGHalf, GHalfQ48)
	}
}

// TestSpec005Step1RewardGoldenVectors verifies bit-identical log-relative gain,
// Q48 exponential reserve drawdown reward, and 128-bit batch-means significance
// across amd64 and arm64 CI runners.
func TestSpec005Step1RewardGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "spec005_reward_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var doc struct {
		Constants struct {
			RMinQ16           int64  `json:"r_min_q16"`
			RUnitQ16          int64  `json:"r_unit_q16"`
			LambdaQ48Edge     uint64 `json:"lambda_q48_edge"`
			LambdaQ48Desktop  uint64 `json:"lambda_q48_desktop"`
			LambdaQ48Flagship uint64 `json:"lambda_q48_flagship"`
			GHalfQ48          uint64 `json:"g_half_q48"`
		} `json:"constants"`
		LogRelativeCases []struct {
			LBase    int64 `json:"l_base"`
			LNew     int64 `json:"l_new"`
			WantRQ16 int64 `json:"want_r_q16"`
		} `json:"log_relative_cases"`
		RewardCases []struct {
			Name            string `json:"name"`
			ReserveNoets    uint64 `json:"reserve_noets"`
			TierID          uint32 `json:"tier_id"`
			RQ16            int64  `json:"r_q16"`
			WantRewardNoets uint64 `json:"want_reward_noets"`
		} `json:"reward_cases"`
		SignificanceCases []struct {
			Name       string  `json:"name"`
			MinBatches int     `json:"min_batches"`
			Z          int64   `json:"z"`
			Base       []int64 `json:"base"`
			Cand       []int64 `json:"cand"`
			Passed     bool    `json:"passed"`
			Mean       int64   `json:"mean"`
			SE         uint64  `json:"se"`
		} `json:"significance_cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	if doc.Constants.RMinQ16 != RMinQ16 || doc.Constants.RUnitQ16 != RUnitQ16 ||
		doc.Constants.LambdaQ48Edge != LambdaQ48Edge ||
		doc.Constants.LambdaQ48Desktop != LambdaQ48Desktop ||
		doc.Constants.LambdaQ48Flagship != LambdaQ48Flagship ||
		doc.Constants.GHalfQ48 != GHalfQ48 {
		t.Fatalf("SPEC-005 golden vector constants mismatch")
	}

	for _, tc := range doc.LogRelativeCases {
		got, err := ComputeLogRelativeGainQ16(tc.LBase, tc.LNew)
		if err != nil {
			t.Fatalf("ComputeLogRelativeGainQ16(%d, %d): %v", tc.LBase, tc.LNew, err)
		}
		if got != tc.WantRQ16 {
			t.Fatalf("ComputeLogRelativeGainQ16(%d, %d) = %d, want %d", tc.LBase, tc.LNew, got, tc.WantRQ16)
		}
	}

	policyForTierID := func(tierID uint32) NichePolicy {
		switch tierID {
		case evalvm.TierEdge().TierID:
			return DefaultEdgePolicy()
		case evalvm.TierDesktop().TierID:
			return InterimDevnetDesktopPolicy()
		case evalvm.TierFlagship().TierID:
			return DefaultFlagshipPolicy()
		default:
			return NichePolicy{}
		}
	}

	for _, tc := range doc.RewardCases {
		got := ComputeEpochReward(tc.ReserveNoets, policyForTierID(tc.TierID), tc.RQ16)
		if got != tc.WantRewardNoets {
			t.Fatalf("reward case %s: ComputeEpochReward(%d, tier=%d, r=%d) = %d, want %d",
				tc.Name, tc.ReserveNoets, tc.TierID, tc.RQ16, got, tc.WantRewardNoets)
		}
	}

	for _, tc := range doc.SignificanceCases {
		got := CheckBatchSignificance(tc.Base, tc.Cand, tc.MinBatches, tc.Z)
		if got.Passed != tc.Passed || got.Mean != tc.Mean || got.StdErr != tc.SE {
			t.Fatalf("significance case %s: got {passed=%v mean=%d se=%d}, want {passed=%v mean=%d se=%d}",
				tc.Name, got.Passed, got.Mean, got.StdErr, tc.Passed, tc.Mean, tc.SE)
		}
	}
}

// TestSpec005Step1AdversarialSplitNeutrality enforces SPEC-005 §7 Step 1:
//  1. Splitting a gain of n in {0.3, 1, 6, 20} units across 2..20 epochs on all
//     tiers NEVER pays more than a one-shot reveal + 100 noets.
//  2. At n = 1 (r_q16 == RUnitQ16), ComputeEpochReward reproduces the v0.9
//     niche envelope floor(w_c * floor(U / 256)) within <= 8 noets (Q48 ULP).
func TestSpec005Step1AdversarialSplitNeutrality(t *testing.T) {
	tiers := []struct {
		pol  NichePolicy
		wBps uint64
		name string
	}{
		{DefaultEdgePolicy(), 2500, "Edge"},
		{InterimDevnetDesktopPolicy(), 3500, "Desktop"},
		{DefaultFlagshipPolicy(), 4000, "Flagship"},
	}

	// 1. Verify n = 1 reproduces v0.9 envelope within Q48 resolution (<= 8 noets).
	for _, tier := range tiers {
		got := ComputeEpochReward(MaxSupplyNoets, tier.pol, RUnitQ16)
		v09Env := ((MaxSupplyNoets / DefaultAlphaDenom) * tier.wBps) / BasisPoints
		var diff uint64
		if got >= v09Env {
			diff = got - v09Env
		} else {
			diff = v09Env - got
		}
		if diff > 8 {
			t.Fatalf("tier %s n=1 reward %d differs from v0.9 envelope %d by %d noets (> 8)",
				tier.name, got, v09Env, diff)
		}
	}

	// 2. Adversarial drip-feed / sandbagging attack across n in {0.3, 1, 6, 20}
	//    split into 2..20 parts (both equal splits and randomized splits).
	rng := rand.New(rand.NewSource(20261208))
	unitMultiples := []struct {
		label  string
		totalR int64
	}{
		{"n=0.3", (3 * RUnitQ16) / 10},
		{"n=1", RUnitQ16},
		{"n=6", 6 * RUnitQ16},
		{"n=20", 20 * RUnitQ16},
	}

	var maxGain int64 = -1 << 60
	for _, tier := range tiers {
		for _, um := range unitMultiples {
			oneShot := ComputeEpochReward(MaxSupplyNoets, tier.pol, um.totalR)
			for parts := 2; parts <= 20; parts++ {
				if um.totalR/int64(parts) < RMinQ16 {
					continue
				}
				// Run deterministic equal split + 25 random adversarial partitions
				for trial := 0; trial < 26; trial++ {
					chunks := make([]int64, parts)
					if trial == 0 {
						base := um.totalR / int64(parts)
						rem := um.totalR % int64(parts)
						for i := 0; i < parts; i++ {
							chunks[i] = base
							if int64(i) < rem {
								chunks[i]++
							}
						}
					} else {
						slack := um.totalR - int64(parts)*RMinQ16
						cuts := make([]int64, parts-1)
						for i := range cuts {
							cuts[i] = rng.Int63n(slack + 1)
						}
						// Insertion sort cuts
						for i := 1; i < len(cuts); i++ {
							for j := i; j > 0 && cuts[j] < cuts[j-1]; j-- {
								cuts[j], cuts[j-1] = cuts[j-1], cuts[j]
							}
						}
						prev := int64(0)
						for i := 0; i < parts-1; i++ {
							chunks[i] = RMinQ16 + (cuts[i] - prev)
							prev = cuts[i]
						}
						chunks[parts-1] = RMinQ16 + (slack - prev)
					}

					u := MaxSupplyNoets
					var splitSum uint64
					for _, ch := range chunks {
						rew := ComputeEpochReward(u, tier.pol, ch)
						splitSum += rew
						u -= rew
					}
					gain := int64(splitSum) - int64(oneShot)
					if gain > maxGain {
						maxGain = gain
					}
					if splitSum > oneShot+100 {
						t.Fatalf("adversarial split gained %d noets (> 100) on tier=%s %s parts=%d (oneShot=%d splitSum=%d)",
							gain, tier.name, um.label, parts, oneShot, splitSum)
					}
				}
			}
		}
	}
	t.Logf("Adversarial split-neutrality verified across all tiers & n in {0.3,1,6,20} (2..20 parts): max rounding gain = %d noets (bound <= 100)", maxGain)
}

// TestSpec005Step1AdversarialNoiseOnlyRequantizedFailsSignificanceGate verifies
// SPEC-005 §3 & §7 Step 1 end-to-end on a real 128 KiB (32 * 4096 B) exam with
// unmodified DefaultEdgePolicy():
//  1. evalvm.Evaluate produces 32 consecutive 4096-byte BatchTotalsMicroNats for
//     both baseline and candidate.
//  2. A noise-only "improvement" (same model with re-quantization jitter that
//     improves half the batches and degrades the other half, yielding a lucky
//     net r_q16 >= RMinQ16 but high batch variance) FAILS the Z=3 batch-means
//     significance gate, mints 0 NOE, does NOT slash its honest bond, and does
//     NOT ratchet the baseline.
//  3. A genuinely improved model consistently beating the baseline across all
//     32 batches PASSES the significance gate, mints the exact SPEC-005 Q48
//     reward, and ratchets.
func TestSpec005Step1AdversarialNoiseOnlyRequantizedFailsSignificanceGate(t *testing.T) {
	policy := DefaultEdgePolicy() // Strict SPEC-005: B=4096, n_b=32 (128 KiB), Z=3!

	// Build a 128 KiB (32 * 4096 + 1 tokens => 32 * 4096 = 131,072 evaluated steps)
	// heterogeneous exam where even batches use pattern (0->1->0->1) and odd
	// batches use pattern (2->3->2->3).
	const totalSteps = SignificanceBatchBytes * SignificanceMinBatches // 131,072
	fullTokens := make([]uint32, totalSteps+1)
	for b := 0; b < SignificanceMinBatches; b++ {
		baseOff := b * SignificanceBatchBytes
		for k := 0; k < SignificanceBatchBytes; k++ {
			if b%2 == 0 {
				fullTokens[baseOff+k] = uint32(k % 2) // tokens 0, 1
			} else {
				fullTokens[baseOff+k] = uint32(2 + (k % 2)) // tokens 2, 3
			}
		}
	}
	fullTokens[totalSteps] = 2
	fullExam := &evalvm.Exam{Name: "spec005-128kib-exam", Tokens: fullTokens}
	canaryExam := &evalvm.Exam{Name: "spec005-canary", Tokens: fullTokens[:65]}

	makeEmbedBrain := func(name string, w01, w10, w23, w32 int32) *evalvm.Brain {
		vals := make([]int32, 16)
		vals[0*4+1] = w01
		vals[1*4+0] = w10
		vals[2*4+3] = w23
		vals[3*4+2] = w32
		return &evalvm.Brain{
			Name: name,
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

	// Baseline: moderate symmetric weights across both regimes
	baseline := makeEmbedBrain("base-v0", evalvm.Scale, evalvm.Scale, evalvm.Scale, evalvm.Scale)

	// Attack candidate: same model "re-quantized" with asymmetric jitter:
	// slightly stronger on even batches (+0.25) and slightly weaker on odd batches (-0.20),
	// creating a lucky overall mean loss drop >= r_min_q16, yet huge batch-to-batch variance!
	jitterCand := makeEmbedBrain("requant-noise-cand",
		evalvm.Scale+evalvm.Scale/3, evalvm.Scale+evalvm.Scale/3,
		evalvm.Scale-evalvm.Scale/4, evalvm.Scale-evalvm.Scale/4)

	// Verify evalvm outputs 32 batches of 4096 bytes for both baseline and candidate!
	baseEval, err := evalvm.Evaluate(baseline, fullExam, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	jitterEval, err := evalvm.Evaluate(jitterCand, fullExam, policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	if baseEval.BatchBytes != SignificanceBatchBytes || len(baseEval.BatchTotalsMicroNats) != SignificanceMinBatches {
		t.Fatalf("baseline eval batch output mismatch: BatchBytes=%d len=%d", baseEval.BatchBytes, len(baseEval.BatchTotalsMicroNats))
	}
	if jitterEval.BatchBytes != SignificanceBatchBytes || len(jitterEval.BatchTotalsMicroNats) != SignificanceMinBatches {
		t.Fatalf("candidate eval batch output mismatch: BatchBytes=%d len=%d", jitterEval.BatchBytes, len(jitterEval.BatchTotalsMicroNats))
	}

	// Confirm the attack actually clears r_min_q16 on raw mean loss (so ONLY the significance gate stops it!)
	rJitter, err := ComputeLogRelativeGainQ16(baseEval.LossInt64, jitterEval.LossInt64)
	if err != nil {
		t.Fatal(err)
	}
	if rJitter < RMinQ16 {
		t.Fatalf("test setup error: jitter candidate r_q16=%d < RMinQ16=%d (expected lucky mean drop)", rJitter, RMinQ16)
	}

	// Run Epoch 1 with ONLY the noise-only re-quantized candidate -> MUST mint 0 NOE!
	led := NewLedger()
	noisyMiner := testKey(t, 0x51)
	honestMiner := testKey(t, 0x52)
	led.CreditGenesis(noisyMiner.Address, 500*NoetsPerNOE)
	led.CreditGenesis(honestMiner.Address, 500*NoetsPerNOE)

	eng1, err := NewEpochEngine(1, policy, led, baseline)
	if err != nil {
		t.Fatal(err)
	}
	nonce1 := ncrypto.DomainHash("s005-nonce", []byte("jitter"))
	c1 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: noisyMiner.Address, Tier: policy.Tier.TierID, Epoch: 1,
		ArchHash: jitterCand.ArchHash(), WeightRoot: jitterCand.WeightRoot(), Nonce: nonce1,
	})
	sc1, _ := ncrypto.SignCommitment(noisyMiner, policy.Tier.TierID, 1, policy.MinBondNoets, c1)
	if err := eng1.SubmitCommitment(sc1); err != nil {
		t.Fatal(err)
	}
	if err := eng1.FinalizeFutureReality(ncrypto.DomainHash("s005-seed", []byte("1")), canaryExam, fullExam); err != nil {
		t.Fatal(err)
	}
	jitterCanary, _ := evalvm.Evaluate(jitterCand, canaryExam, policy.Tier)
	rev1, _ := SignReveal(noisyMiner, policy.Tier.TierID, 1, jitterCand, nonce1,
		jitterCanary.LossInt64, jitterEval.LossInt64, jitterEval.TraceRoot, nil)
	if err := eng1.SubmitReveal(rev1); err != nil {
		t.Fatal(err)
	}
	if err := eng1.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng1.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	sum1, err := eng1.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if sum1.Breakthrough || sum1.MintedNoets != 0 || sum1.Ratcheted {
		t.Fatalf("noise-only re-quantized candidate MUST fail significance gate and mint 0 NOE, got %+v", sum1)
	}
	// Honest non-significant miner MUST get its bond back (NOT slashed!)
	if led.BalanceOf(noisyMiner.Address) != 500*NoetsPerNOE || led.LockedBondOf(noisyMiner.Address) != 0 {
		t.Fatalf("honest non-significant miner bond was wrongly altered: bal=%d locked=%d",
			led.BalanceOf(noisyMiner.Address), led.LockedBondOf(noisyMiner.Address))
	}

	// Now run Epoch 2 with a genuinely improved model across ALL 32 batches -> MUST PASS & MINT!
	genuineCand := makeEmbedBrain("genuine-v1",
		evalvm.Scale+evalvm.Scale/2, evalvm.Scale+evalvm.Scale/2,
		evalvm.Scale+evalvm.Scale/2, evalvm.Scale+evalvm.Scale/2)
	genCanary, _ := evalvm.Evaluate(genuineCand, canaryExam, policy.Tier)
	genFull, _ := evalvm.Evaluate(genuineCand, fullExam, policy.Tier)

	eng2, err := NewEpochEngine(2, policy, led, baseline)
	if err != nil {
		t.Fatal(err)
	}
	nonce2 := ncrypto.DomainHash("s005-nonce", []byte("genuine"))
	c2 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: honestMiner.Address, Tier: policy.Tier.TierID, Epoch: 2,
		ArchHash: genuineCand.ArchHash(), WeightRoot: genuineCand.WeightRoot(), Nonce: nonce2,
	})
	sc2, _ := ncrypto.SignCommitment(honestMiner, policy.Tier.TierID, 2, policy.MinBondNoets, c2)
	if err := eng2.SubmitCommitment(sc2); err != nil {
		t.Fatal(err)
	}
	if err := eng2.FinalizeFutureReality(ncrypto.DomainHash("s005-seed", []byte("2")), canaryExam, fullExam); err != nil {
		t.Fatal(err)
	}
	rev2, _ := SignReveal(honestMiner, policy.Tier.TierID, 2, genuineCand, nonce2,
		genCanary.LossInt64, genFull.LossInt64, genFull.TraceRoot, nil)
	if err := eng2.SubmitReveal(rev2); err != nil {
		t.Fatal(err)
	}
	if err := eng2.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng2.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	sum2, err := eng2.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	wantR, _ := ComputeLogRelativeGainQ16(baseEval.LossInt64, genFull.LossInt64)
	wantReward := ComputeEpochReward(MaxSupplyNoets, policy, wantR)
	if !sum2.Breakthrough || !sum2.SignificancePassed || sum2.WinnerRQ16 != wantR || sum2.MintedNoets != wantReward {
		t.Fatalf("genuine 128 KiB breakthrough failed or reward mismatch: got %+v, want r=%d reward=%d", sum2, wantR, wantReward)
	}
	if err := led.CheckConservation(); err != nil {
		t.Fatal(err)
	}
}
