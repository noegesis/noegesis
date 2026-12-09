package sim

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strings"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// MonteCarloConfig parameterizes the stochastic economic simulation of
// Noegesis's SPEC-005 issuance, statistical significance gate, and free-slot
// dynamics. All reward and significance decisions call the exact pure-integer
// consensus functions in package protocol.
type MonteCarloConfig struct {
	Miners             int     // Number of independent competing miners (default 20)
	Epochs             int     // Number of evolutionary epochs to simulate (default 100)
	Seed               uint64  // Deterministic PRNG seed (default 42)
	Tier               string  // Compute niche: "edge" | "desktop" | "flagship"
	ComputeParetoAlpha float64 // Pareto shape alpha for miner compute heterogeneity (default 1.5; smaller = more unequal)
	ExamBatches        int     // Paired exam batch count n_b (SPEC-005 default 32 => 128 KiB at 4 KiB/batch)
	ExamNoiseMicroNats float64 // Per-batch idiosyncratic model*doc stddev in micro-nats (default 180,000)
	GrieferRate        float64 // Per-epoch probability of a free-slot Sybil griefing wave (default 0.20)
	NullSubmissionRate float64 // Fraction of miner attempts with zero true gain (measures false-positive rate; default 0.35)
	ZeroPremine        bool    // Start all miners at strictly 0 NOE (default true)
	EnforceMinBatches  bool    // Enforce SPEC-005 SignificanceMinBatches (true) or allow small-exam study (false)
}

// DefaultMonteCarloConfig returns calibrated baseline defaults aligned with SPEC-005.
func DefaultMonteCarloConfig() MonteCarloConfig {
	return MonteCarloConfig{
		Miners:             20,
		Epochs:             100,
		Seed:               42,
		Tier:               "edge",
		ComputeParetoAlpha: 1.5,
		ExamBatches:        protocol.SignificanceMinBatches, // 32 batches (128 KiB)
		ExamNoiseMicroNats: 180_000,
		GrieferRate:        0.20,
		NullSubmissionRate: 0.35,
		ZeroPremine:        true,
		EnforceMinBatches:  true,
	}
}

// MonteCarloReport summarizes distributional and security metrics across a run.
type MonteCarloReport struct {
	Config MonteCarloConfig
	TierID uint32

	// Issuance & baseline evolution
	TotalMintedNoets          uint64
	TotalBurnedNoets          uint64
	RemainingReserveNoets     uint64
	MintedPctOfCap            float64
	InitialBaselineMicroNats  int64
	FinalBaselineMicroNats    int64
	FirstMintEpoch            int // 0 if never minted
	BreakthroughEpochs        int
	StagnationEpochs          int

	// Issuance concentration
	GiniCoefficient float64
	Top1Share       float64
	Top3Share       float64
	Top5Share       float64
	Nakamoto50Count int // Minimum number of top miners accounting for >= 50% of minted NOE

	// Statistical integrity (false-positive breakthroughs)
	NullSubmissionsEvaluated  int
	FalsePositiveBreakthrough int
	FalsePositiveRate         float64 // FalsePositiveBreakthrough / NullSubmissionsEvaluated
	FalsePositiveEpochRate    float64 // FalsePositiveBreakthrough / Epochs

	// Zero-NOE free-slot dynamics
	FreeSlotFullEpochs   int
	FreeSlotFullRate     float64 // FreeSlotFullEpochs / Epochs
	BlockedHonestZeroNOE int

	// Temporal issuance front-loading
	Early10PctMintShare float64 // Share of total minted NOE issued in first 10% of epochs
	Early25PctMintShare float64 // Share of total minted NOE issued in first 25% of epochs
}

func resolveTierID(tier string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "", "edge":
		return evalvm.TierEdge().TierID, nil
	case "desktop":
		return evalvm.TierDesktop().TierID, nil
	case "flagship":
		return evalvm.TierFlagship().TierID, nil
	default:
		return 0, fmt.Errorf("sim: unknown tier %q (want edge|desktop|flagship)", tier)
	}
}

func computeGini(values []uint64) float64 {
	n := len(values)
	if n == 0 {
		return 0
	}
	sorted := make([]float64, n)
	var sum float64
	for i, v := range values {
		sorted[i] = float64(v)
		sum += float64(v)
	}
	if sum == 0 {
		return 0
	}
	sort.Float64s(sorted)
	var weighted float64
	for i, x := range sorted {
		weighted += float64(2*(i+1)-n-1) * x
	}
	return weighted / (float64(n) * sum)
}

// RunMonteCarlo executes a deterministic, seeded Monte Carlo economic
// simulation using exact SPEC-005 integer issuance & significance functions.
func RunMonteCarlo(cfg MonteCarloConfig) (*MonteCarloReport, error) {
	if cfg.Miners <= 0 {
		return nil, fmt.Errorf("sim: Miners must be > 0, got %d", cfg.Miners)
	}
	if cfg.Epochs <= 0 {
		return nil, fmt.Errorf("sim: Epochs must be > 0, got %d", cfg.Epochs)
	}
	if cfg.ExamBatches < 2 {
		return nil, fmt.Errorf("sim: ExamBatches must be >= 2, got %d", cfg.ExamBatches)
	}
	if cfg.ComputeParetoAlpha <= 0 {
		cfg.ComputeParetoAlpha = 1.5
	}
	tierID, err := resolveTierID(cfg.Tier)
	if err != nil {
		return nil, err
	}

	rng := rand.New(rand.NewPCG(cfg.Seed, cfg.Seed^0x9e3779b97f4a7c15))

	// Draw heterogeneous miner compute capacities from Pareto(alpha) with x_min=1.
	computePower := make([]float64, cfg.Miners)
	for i := 0; i < cfg.Miners; i++ {
		u := rng.Float64()
		if u < 1e-9 {
			u = 1e-9
		}
		computePower[i] = math.Pow(1.0-u, -1.0/cfg.ComputeParetoAlpha)
		if computePower[i] > 1000 {
			computePower[i] = 1000
		}
	}

	balances := make([]uint64, cfg.Miners)
	mintedByMiner := make([]uint64, cfg.Miners)
	if !cfg.ZeroPremine {
		for i := range balances {
			balances[i] = 1_000 * protocol.NoetsPerNOE
		}
	}

	const (
		initialBaseline int64 = 5_545_166 // ln(256) * 1e6 (8.000 bpb uniform byte prior)
		entropyFloor    int64 = 1_000_000 // ~1.44 bpb asymptotic natural-text floor
	)
	baselineLoss := initialBaseline
	remainingReserve := protocol.MaxSupplyNoets
	var totalMinted, totalBurned uint64

	minBatchesReq := protocol.SignificanceMinBatches
	if !cfg.EnforceMinBatches {
		minBatchesReq = 2
	}

	early10Cutoff := cfg.Epochs / 10
	if early10Cutoff < 1 {
		early10Cutoff = 1
	}
	early25Cutoff := cfg.Epochs / 4
	if early25Cutoff < 1 {
		early25Cutoff = 1
	}
	var early10Minted, early25Minted uint64

	rep := &MonteCarloReport{
		Config:                   cfg,
		TierID:                   tierID,
		InitialBaselineMicroNats: initialBaseline,
	}

	baseBatches := make([]int64, cfg.ExamBatches)
	candBatches := make([]int64, cfg.ExamBatches)
	docShift := make([]int64, cfg.ExamBatches)

	for ep := 1; ep <= cfg.Epochs; ep++ {
		// Common epoch document difficulty variations (cancel out in paired diffs).
		for b := 0; b < cfg.ExamBatches; b++ {
			docShift[b] = int64(rng.NormFloat64() * 250_000)
			val := baselineLoss + docShift[b]
			if val < 200_000 {
				val = 200_000
			}
			baseBatches[b] = val
		}

		freeSlotsUsed := 0
		if cfg.GrieferRate > 0 && rng.Float64() < cfg.GrieferRate {
			// Sybil griefer attempts to stuff 2..8 free slots without revealing.
			wave := 2 + rng.IntN(protocol.MaxFreeEntrySlotsPerEpoch-1)
			if wave > protocol.MaxFreeEntrySlotsPerEpoch {
				wave = protocol.MaxFreeEntrySlotsPerEpoch
			}
			freeSlotsUsed = wave
		}

		// Randomize miner arrival order each epoch so free-slot contention is unbiased.
		order := rng.Perm(cfg.Miners)

		winnerIdx := -1
		winnerLoss := baselineLoss
		winnerRQ16 := int64(0)
		winnerTrueGain := int64(0)
		winnerIsFalsePos := false

		headroom := float64(baselineLoss - entropyFloor)
		if headroom < 0 {
			headroom = 0
		}

		for _, mIdx := range order {
			// Active participation probability scales gently with compute.
			participateProb := 0.35 + 0.12*math.Log1p(computePower[mIdx])
			if participateProb > 0.90 {
				participateProb = 0.90
			}
			if rng.Float64() > participateProb {
				continue
			}

			// Entry gate: bonded (>= 100 NOE) or zero-NOE free slot (cap 8/epoch).
			bonded := balances[mIdx] >= protocol.BondFloorNoets
			if !bonded {
				if freeSlotsUsed >= protocol.MaxFreeEntrySlotsPerEpoch {
					rep.BlockedHonestZeroNOE++
					continue
				}
				freeSlotsUsed++
			}

			// Decide whether this attempt is a zero-gain null/noise submission or genuine R&D.
			isNull := rng.Float64() < cfg.NullSubmissionRate
			var trueGain int64
			if isNull {
				rep.NullSubmissionsEvaluated++
				trueGain = 0
			} else {
				// Diminishing-return breakthrough draw proportional to remaining headroom and log(1 + compute).
				// Most epochs produce sub-threshold tweaks; rarer jumps clear r_min (~0.5%)..5%.
				effort := math.Log1p(computePower[mIdx])
				rawFrac := rng.ExpFloat64() * 0.012 * effort
				if rawFrac > 0.12 {
					rawFrac = 0.12
				}
				// Add realistic probability of failing to beat incumbent (zero/negative true gain)
				if rng.Float64() < 0.55 {
					trueGain = 0
				} else {
					trueGain = int64(headroom * rawFrac)
				}
			}

			// Simulate paired batch evaluation with per-batch idiosyncratic variance.
			var sumBase, sumCand int64
			for b := 0; b < cfg.ExamBatches; b++ {
				noise := int64(rng.NormFloat64() * cfg.ExamNoiseMicroNats)
				cVal := baseBatches[b] - trueGain + noise
				if cVal < 100_000 {
					cVal = 100_000
				}
				candBatches[b] = cVal
				sumBase += baseBatches[b]
				sumCand += cVal
			}
			meanBase := sumBase / int64(cfg.ExamBatches)
			meanCand := sumCand / int64(cfg.ExamBatches)

			// Severe canary spam check: bonded spammer losing badly suffers 50% bond burn.
			if bonded && meanCand > meanBase+50_000 && rng.Float64() < 0.08 {
				burn := (protocol.BondFloorNoets * protocol.SlashBurnBps) / protocol.BasisPoints
				if balances[mIdx] >= burn {
					balances[mIdx] -= burn
					totalBurned += burn
				}
				continue
			}

			rQ16, err := protocol.ComputeLogRelativeGainQ16(meanBase, meanCand)
			if err != nil || rQ16 < protocol.RMinQ16 {
				continue
			}
			sig := protocol.CheckBatchSignificance(baseBatches, candBatches, minBatchesReq, protocol.SignificanceZ)
			if !sig.Passed {
				continue
			}

			// Candidate cleared BOTH r_min_q16 and Z=3 paired batch-means LCB!
			if winnerIdx == -1 || meanCand < winnerLoss {
				winnerIdx = mIdx
				winnerLoss = meanCand
				winnerRQ16 = rQ16
				winnerTrueGain = trueGain
				winnerIsFalsePos = isNull
			}
		}

		if freeSlotsUsed >= protocol.MaxFreeEntrySlotsPerEpoch {
			rep.FreeSlotFullEpochs++
		}

		if winnerIdx >= 0 {
			var simPol protocol.NichePolicy
			switch tierID {
			case evalvm.TierDesktop().TierID:
				simPol = protocol.InterimDevnetDesktopPolicy()
			case evalvm.TierFlagship().TierID:
				simPol = protocol.DefaultFlagshipPolicy()
			default:
				simPol = protocol.DefaultEdgePolicy()
			}
			minted := protocol.ComputeEpochReward(remainingReserve, simPol, winnerRQ16)
			if minted > 0 {
				rep.BreakthroughEpochs++
				if rep.FirstMintEpoch == 0 {
					rep.FirstMintEpoch = ep
				}
				if winnerIsFalsePos {
					rep.FalsePositiveBreakthrough++
				}
				remainingReserve -= minted
				totalMinted += minted
				balances[winnerIdx] += minted
				mintedByMiner[winnerIdx] += minted
				if ep <= early10Cutoff {
					early10Minted += minted
				}
				if ep <= early25Cutoff {
					early25Minted += minted
				}
				if winnerTrueGain > 0 {
					baselineLoss -= winnerTrueGain
					if baselineLoss < entropyFloor {
						baselineLoss = entropyFloor
					}
				}
			} else {
				rep.StagnationEpochs++
			}
		} else {
			rep.StagnationEpochs++
		}
	}

	rep.TotalMintedNoets = totalMinted
	rep.TotalBurnedNoets = totalBurned
	rep.RemainingReserveNoets = remainingReserve
	rep.MintedPctOfCap = (float64(totalMinted) / float64(protocol.MaxSupplyNoets)) * 100.0
	rep.FinalBaselineMicroNats = baselineLoss
	rep.GiniCoefficient = computeGini(mintedByMiner)

	if rep.NullSubmissionsEvaluated > 0 {
		rep.FalsePositiveRate = float64(rep.FalsePositiveBreakthrough) / float64(rep.NullSubmissionsEvaluated)
	}
	rep.FalsePositiveEpochRate = float64(rep.FalsePositiveBreakthrough) / float64(cfg.Epochs)
	rep.FreeSlotFullRate = float64(rep.FreeSlotFullEpochs) / float64(cfg.Epochs)

	if totalMinted > 0 {
		rep.Early10PctMintShare = float64(early10Minted) / float64(totalMinted)
		rep.Early25PctMintShare = float64(early25Minted) / float64(totalMinted)

		sorted := append([]uint64(nil), mintedByMiner...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] > sorted[j] })
		topSum := func(k int) uint64 {
			if k > len(sorted) {
				k = len(sorted)
			}
			var s uint64
			for i := 0; i < k; i++ {
				s += sorted[i]
			}
			return s
		}
		rep.Top1Share = float64(topSum(1)) / float64(totalMinted)
		rep.Top3Share = float64(topSum(3)) / float64(totalMinted)
		rep.Top5Share = float64(topSum(5)) / float64(totalMinted)

		var cum uint64
		half := totalMinted / 2
		for i, v := range sorted {
			cum += v
			if cum >= half {
				rep.Nakamoto50Count = i + 1
				break
			}
		}
	}

	return rep, nil
}

// FormatSummary renders a structured quantitative report of the Monte Carlo run.
func (r *MonteCarloReport) FormatSummary() string {
	var sb strings.Builder
	sb.WriteString("=== Noegesis (NOE) Parameterized Monte Carlo Economic Simulation ===\n")
	sb.WriteString(fmt.Sprintf("Config: miners=%d | epochs=%d | seed=%d | tier=%s | pareto_alpha=%.2f | batches=%d | noise=%d μnat | zero_premine=%v\n\n",
		r.Config.Miners, r.Config.Epochs, r.Config.Seed, r.Config.Tier,
		r.Config.ComputeParetoAlpha, r.Config.ExamBatches, int64(r.Config.ExamNoiseMicroNats), r.Config.ZeroPremine))

	sb.WriteString(fmt.Sprintf("Evolution & Issuance:\n"))
	sb.WriteString(fmt.Sprintf("  Baseline Loss      : %d -> %d micro-nats (%.3f -> %.3f bpb)\n",
		r.InitialBaselineMicroNats, r.FinalBaselineMicroNats,
		float64(r.InitialBaselineMicroNats)/693147.18, float64(r.FinalBaselineMicroNats)/693147.18))
	sb.WriteString(fmt.Sprintf("  Epochs             : %d breakthroughs / %d stagnation (first mint at epoch %d)\n",
		r.BreakthroughEpochs, r.StagnationEpochs, r.FirstMintEpoch))
	sb.WriteString(fmt.Sprintf("  Total Minted       : %.2f NOE (%.3f%% of 21M cap) | Burned: %.2f NOE\n",
		float64(r.TotalMintedNoets)/float64(protocol.NoetsPerNOE), r.MintedPctOfCap,
		float64(r.TotalBurnedNoets)/float64(protocol.NoetsPerNOE)))
	sb.WriteString(fmt.Sprintf("  Early Mint Share   : first 10%% epochs = %.1f%% | first 25%% epochs = %.1f%%\n\n",
		r.Early10PctMintShare*100, r.Early25PctMintShare*100))

	sb.WriteString(fmt.Sprintf("Concentration & Fairness:\n"))
	sb.WriteString(fmt.Sprintf("  Gini Coefficient   : %.4f\n", r.GiniCoefficient))
	sb.WriteString(fmt.Sprintf("  Top-N Mint Share   : Top-1=%.1f%% | Top-3=%.1f%% | Top-5=%.1f%% | Nakamoto-50%%=%d miners\n\n",
		r.Top1Share*100, r.Top3Share*100, r.Top5Share*100, r.Nakamoto50Count))

	sb.WriteString(fmt.Sprintf("Statistical & Free-Slot Security:\n"))
	sb.WriteString(fmt.Sprintf("  False Positives    : %d / %d null submissions (%.3f%%) | %.3f%% of epochs\n",
		r.FalsePositiveBreakthrough, r.NullSubmissionsEvaluated, r.FalsePositiveRate*100, r.FalsePositiveEpochRate*100))
	sb.WriteString(fmt.Sprintf("  Free-Slot Pressure : %d / %d epochs full (%.1f%%) | blocked honest 0-NOE attempts=%d\n",
		r.FreeSlotFullEpochs, r.Config.Epochs, r.FreeSlotFullRate*100, r.BlockedHonestZeroNOE))
	return sb.String()
}
