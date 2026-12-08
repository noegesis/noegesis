package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func main() {
	trainFlag := flag.String("train", "WHITEPAPER.md", "Comma-separated training corpus files")
	evalFlag := flag.String("eval", "spec/SPEC-001-DETERMINISTIC-VM.md", "Comma-separated held-out post-cutoff exam files")
	fullTokens := flag.Int("eval-bytes", 2048, "Number of bytes sampled into the post-cutoff exam")
	canaryTokens := flag.Int("canary-bytes", 256, "Number of bytes sampled into the canary slice")
	savePath := flag.String("save", "", "Optional path to export the winning compiled .noe brain binary")
	flag.Parse()

	trainPaths := splitTrim(*trainFlag)
	evalPaths := splitTrim(*evalFlag)

	trainData, err := miner.LoadFilesBytes(trainPaths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading training files: %v\n", err)
		os.Exit(1)
	}
	evalCorpus, err := miner.LoadFilesBytes(evalPaths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading eval files: %v\n", err)
		os.Exit(1)
	}

	if *fullTokens > len(evalCorpus) {
		*fullTokens = len(evalCorpus)
	}
	if *canaryTokens > *fullTokens {
		*canaryTokens = *fullTokens
	}

	fmt.Println("=== Noegesis Real-Corpus Byte-Level Proof-of-Intelligence Miner ===")
	fmt.Printf("Train corpus : %s (%d bytes)\n", strings.Join(trainPaths, ", "), len(trainData))
	fmt.Printf("Held-out exam: %s (%d bytes available; sampling %d full / %d canary)\n\n",
		strings.Join(evalPaths, ", "), len(evalCorpus), *fullTokens, *canaryTokens)

	policy := protocol.NichePolicy{
		Tier:                      evalvm.TierDesktop,
		WeightBps:                 3_500,
		AlphaDenom:                protocol.DefaultAlphaDenom,
		RMinQ16:                   protocol.RMinQ16,
		RUnitQ16:                  protocol.RUnitQ16,
		SignificanceBatchBytes:    64,
		SignificanceMinBatches:    8,
		SignificanceZ:             protocol.SignificanceZ,
		CanarySpamMarginMicroNats: 100_000,
		MinBondNoets:              protocol.BondFloorNoets,
		ChallengeBondNoets:        50 * protocol.NoetsPerNOE,
		NonRevealPenaltyBps:       5_000,
	}

	ledger := protocol.NewLedger()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis-miner-cli", []byte("default-miner")))
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen error: %v\n", err)
		os.Exit(1)
	}
	ledger.CreditGenesis(kp.Address, 1_000*protocol.NoetsPerNOE)

	m1 := miner.TrainByteUnigram("ByteM1-Unigram", trainData, 0.5)
	m2 := miner.TrainByteBigram("ByteM2-Bigram", trainData, 1.5)
	cfg := miner.DefaultRecurrentConfig()
	m3 := miner.TrainByteRecurrentResidual("ByteM3-RecurrentResidual", trainData, cfg)

	baseline := miner.NewByteUniformBrain()
	candidates := []*evalvm.Brain{m1, m2, m3}

	for i, cand := range candidates {
		epochNum := uint64(i + 1)
		eng, err := protocol.NewEpochEngine(epochNum, policy, ledger, baseline)
		if err != nil {
			fmt.Fprintf(os.Stderr, "epoch %d init error: %v\n", epochNum, err)
			os.Exit(1)
		}

		nonce := ncrypto.DomainHash("cli-nonce", []byte(cand.Name))
		cHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr:  kp.Address,
			Tier:       policy.Tier.TierID,
			Epoch:      epochNum,
			ArchHash:   cand.ArchHash(),
			WeightRoot: cand.WeightRoot(),
			Nonce:      nonce,
		})
		sc, err := ncrypto.SignCommitment(kp, policy.Tier.TierID, epochNum, policy.MinBondNoets, cHash)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sign commit error: %v\n", err)
			os.Exit(1)
		}
		if err := eng.SubmitCommitment(sc); err != nil {
			fmt.Fprintf(os.Stderr, "submit commit error: %v\n", err)
			os.Exit(1)
		}

		futureHash := ncrypto.DomainHash("cli-future-blockhash", []byte{byte(epochNum)})
		canary, full, err := miner.BuildPostCutoffExam("heldout", futureHash, evalCorpus, *canaryTokens, *fullTokens)
		if err != nil {
			fmt.Fprintf(os.Stderr, "exam error: %v\n", err)
			os.Exit(1)
		}
		if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
			fmt.Fprintf(os.Stderr, "future reality error: %v\n", err)
			os.Exit(1)
		}

		cRes, err := evalvm.Evaluate(cand, canary, policy.Tier)
		if err != nil {
			fmt.Fprintf(os.Stderr, "canary eval error: %v\n", err)
			os.Exit(1)
		}
		fRes, err := evalvm.Evaluate(cand, full, policy.Tier)
		if err != nil {
			fmt.Fprintf(os.Stderr, "full eval error: %v\n", err)
			os.Exit(1)
		}

		rev, err := protocol.SignReveal(kp, policy.Tier.TierID, epochNum, cand, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sign reveal error: %v\n", err)
			os.Exit(1)
		}
		if err := eng.SubmitReveal(rev); err != nil {
			fmt.Fprintf(os.Stderr, "submit reveal error: %v\n", err)
			os.Exit(1)
		}
		if err := eng.RunCanaryScreening(); err != nil {
			fmt.Fprintf(os.Stderr, "canary screening error: %v\n", err)
			os.Exit(1)
		}
		if err := eng.RunDeterministicRanking(); err != nil {
			fmt.Fprintf(os.Stderr, "ranking error: %v\n", err)
			os.Exit(1)
		}
		sum, err := eng.FinalizeRatchetAndMint()
		if err != nil {
			fmt.Fprintf(os.Stderr, "finalize error: %v\n", err)
			os.Exit(1)
		}

		memKiB := float64(cand.Program.RegisterBytes()+cand.Weights.TotalBytes()) / 1024.0
		fmt.Printf("[Epoch %d] %s (Loss=%d | %.3f bpb) -> %s (Loss=%d | %.3f bpb)\n",
			epochNum,
			sum.BaselineBeforeName, sum.BaselineFullLoss, miner.MicroNatsToBitsPerByte(sum.BaselineFullLoss),
			cand.Name, fRes.LossInt64, miner.MicroNatsToBitsPerByte(fRes.LossInt64))
		fmt.Printf("  DeltaL=%d micro-nats | Ratcheted=%v | Minted=%.4f NOE | Gas/tok=%d | Mem=%.1f KiB\n",
			sum.DeltaLMicroNats, sum.Ratcheted, float64(sum.MintedNoets)/float64(protocol.NoetsPerNOE), fRes.GasPerToken, memKiB)
		fmt.Printf("  ArchHash=%s WeightRoot=%s TraceRoot=%s\n\n",
			cand.ArchHash().Short(), cand.WeightRoot().Short(), fRes.TraceRoot.Short())

		baseline = eng.Baseline
	}

	if *savePath != "" {
		if err := miner.SaveBrain(*savePath, baseline); err != nil {
			fmt.Fprintf(os.Stderr, "save brain error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Exported winning open-source brain %q to %s\n", baseline.Name, *savePath)
	}
}

func splitTrim(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
