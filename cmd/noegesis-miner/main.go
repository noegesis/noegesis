package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func printMinerUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, `Noegesis Offline Local Byte-Level Trainer & .noe Exporter (Simulation Only)

This CLI trains 3 lightweight byte-level Go baselines (Unigram, Bigram, RecurrentResidual)
against an ephemeral in-memory ledger and optionally exports the winning .noe binary.
It does NOT connect to a node, broadcast transactions, or mint real NOE.

How the 3 Noegesis training/simulation tools relate:
  - noegesis-miner (this CLI) : Offline local Go trainer & .noe exporter; reward numbers are
                                SIMULATED local estimates only (0 real NOE minted).
  - sdk/python/               : Live network miners (noegesis_miner.py, train_ssm_miner.py,
                                rsi_agent.py) that submit client-signed txs to a running node.
  - noegesis-sim (sim/)       : 3-epoch protocol regression harness & parameterized SPEC-005
                                Monte Carlo economic simulator.

Usage:
  noegesis-miner -train <file1[,file2]> -eval <file1[,file2]> [-save model.noe] [flags]

Examples:
  noegesis-miner -train WHITEPAPER.md -eval spec/SPEC-001-DETERMINISTIC-VM.md -save m.noe
  noegesis-miner -train /path/to/train.txt -eval /path/to/eval.txt -save /tmp/m.noe

Flags:`)
	fs.PrintDefaults()
}

func runMinerCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("noegesis-miner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	trainFlag := fs.String("train", "WHITEPAPER.md", "Comma-separated training corpus file paths (default expects repo root; pass explicit paths outside repo root)")
	evalFlag := fs.String("eval", "spec/SPEC-001-DETERMINISTIC-VM.md", "Comma-separated held-out post-cutoff exam file paths (default expects repo root; pass explicit paths outside repo root)")
	fullTokens := fs.Int("eval-bytes", 2048, "Number of bytes sampled into the post-cutoff exam")
	canaryTokens := fs.Int("canary-bytes", 256, "Number of bytes sampled into the canary slice")
	savePath := fs.String("save", "", "Optional path to export the winning compiled .noe brain binary")
	fs.Usage = func() {
		printMinerUsage(stderr, fs)
	}

	if len(args) == 0 {
		printMinerUsage(stderr, fs)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fs.SetOutput(stdout)
		printMinerUsage(stdout, fs)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %s\n\n", strings.Join(fs.Args(), " "))
		printMinerUsage(stderr, fs)
		return 2
	}

	trainPaths := splitTrim(*trainFlag)
	evalPaths := splitTrim(*evalFlag)
	if len(trainPaths) == 0 || len(evalPaths) == 0 {
		fmt.Fprintln(stderr, "error: -train and -eval must specify at least one file path")
		return 2
	}

	cwd, _ := os.Getwd()
	trainData, err := miner.LoadFilesBytes(trainPaths)
	if err != nil {
		fmt.Fprintf(stderr, "error loading -train corpus (%v)\n", err)
		fmt.Fprintf(stderr, "  cwd=%s\n", cwd)
		fmt.Fprintln(stderr, "  hint: default paths assume the Noegesis repository root. Pass explicit files with:")
		fmt.Fprintln(stderr, "        noegesis-miner -train /path/to/train.txt -eval /path/to/eval.txt [-save model.noe]")
		return 1
	}
	evalCorpus, err := miner.LoadFilesBytes(evalPaths)
	if err != nil {
		fmt.Fprintf(stderr, "error loading -eval corpus (%v)\n", err)
		fmt.Fprintf(stderr, "  cwd=%s\n", cwd)
		fmt.Fprintln(stderr, "  hint: default paths assume the Noegesis repository root. Pass explicit files with:")
		fmt.Fprintln(stderr, "        noegesis-miner -train /path/to/train.txt -eval /path/to/eval.txt [-save model.noe]")
		return 1
	}

	if *fullTokens > len(evalCorpus) {
		*fullTokens = len(evalCorpus)
	}
	if *canaryTokens > *fullTokens {
		*canaryTokens = *fullTokens
	}

	fmt.Fprintln(stdout, "=== Noegesis Offline Local Byte-Level Trainer & .noe Exporter ===")
	fmt.Fprintln(stdout, "NOTE: OFFLINE SIMULATION ONLY — ephemeral in-memory ledger (0 real NOE minted).")
	fmt.Fprintln(stdout, "      Live network mining : sdk/python/noegesis_miner.py or train_ssm_miner.py against noegesis-node")
	fmt.Fprintln(stdout, "      Protocol/econ sim   : noegesis-sim -mode scenario|montecarlo")
	fmt.Fprintf(stdout, "Train corpus : %s (%d bytes)\n", strings.Join(trainPaths, ", "), len(trainData))
	fmt.Fprintf(stdout, "Held-out exam: %s (%d bytes available; sampling %d full / %d canary)\n\n",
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
		fmt.Fprintf(stderr, "keygen error: %v\n", err)
		return 1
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
			fmt.Fprintf(stderr, "epoch %d init error: %v\n", epochNum, err)
			return 1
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
			fmt.Fprintf(stderr, "sign commit error: %v\n", err)
			return 1
		}
		if err := eng.SubmitCommitment(sc); err != nil {
			fmt.Fprintf(stderr, "submit commit error: %v\n", err)
			return 1
		}

		futureHash := ncrypto.DomainHash("cli-future-blockhash", []byte{byte(epochNum)})
		canary, full, err := miner.BuildPostCutoffExam("heldout", futureHash, evalCorpus, *canaryTokens, *fullTokens)
		if err != nil {
			fmt.Fprintf(stderr, "exam error: %v\n", err)
			return 1
		}
		if err := eng.FinalizeFutureReality(futureHash, canary, full); err != nil {
			fmt.Fprintf(stderr, "future reality error: %v\n", err)
			return 1
		}

		cRes, err := evalvm.Evaluate(cand, canary, policy.Tier)
		if err != nil {
			fmt.Fprintf(stderr, "canary eval error: %v\n", err)
			return 1
		}
		fRes, err := evalvm.Evaluate(cand, full, policy.Tier)
		if err != nil {
			fmt.Fprintf(stderr, "full eval error: %v\n", err)
			return 1
		}

		rev, err := protocol.SignReveal(kp, policy.Tier.TierID, epochNum, cand, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
		if err != nil {
			fmt.Fprintf(stderr, "sign reveal error: %v\n", err)
			return 1
		}
		if err := eng.SubmitReveal(rev); err != nil {
			fmt.Fprintf(stderr, "submit reveal error: %v\n", err)
			return 1
		}
		if err := eng.RunCanaryScreening(); err != nil {
			fmt.Fprintf(stderr, "canary screening error: %v\n", err)
			return 1
		}
		if err := eng.RunDeterministicRanking(); err != nil {
			fmt.Fprintf(stderr, "ranking error: %v\n", err)
			return 1
		}
		sum, err := eng.FinalizeRatchetAndMint()
		if err != nil {
			fmt.Fprintf(stderr, "finalize error: %v\n", err)
			return 1
		}

		memKiB := float64(cand.Program.RegisterBytes()+cand.Weights.TotalBytes()) / 1024.0
		fmt.Fprintf(stdout, "[Simulated Epoch %d] %s (Loss=%d | %.3f bpb) -> %s (Loss=%d | %.3f bpb)\n",
			epochNum,
			sum.BaselineBeforeName, sum.BaselineFullLoss, miner.MicroNatsToBitsPerByte(sum.BaselineFullLoss),
			cand.Name, fRes.LossInt64, miner.MicroNatsToBitsPerByte(fRes.LossInt64))
		fmt.Fprintf(stdout, "  DeltaL=%d micro-nats | Ratcheted=%v | SimulatedReward=%.4f NOE (OFFLINE ESTIMATE — 0 real NOE minted) | Gas/tok=%d | Mem=%.1f KiB\n",
			sum.DeltaLMicroNats, sum.Ratcheted, float64(sum.MintedNoets)/float64(protocol.NoetsPerNOE), fRes.GasPerToken, memKiB)
		fmt.Fprintf(stdout, "  ArchHash=%s WeightRoot=%s TraceRoot=%s\n\n",
			cand.ArchHash().Short(), cand.WeightRoot().Short(), fRes.TraceRoot.Short())

		baseline = eng.Baseline
	}

	if *savePath != "" {
		if err := miner.SaveBrain(*savePath, baseline); err != nil {
			fmt.Fprintf(stderr, "save brain error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Exported winning open-source brain %q to %s\n", baseline.Name, *savePath)
	}
	return 0
}

func main() {
	os.Exit(runMinerCLI(os.Args[1:], os.Stdout, os.Stderr))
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
