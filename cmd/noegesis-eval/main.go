package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

func printEvalUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, `Noegesis Deterministic SPEC-001/002 .noe Brain Evaluator

Usage:
  noegesis-eval -brain <model.noe[,m2.noe]> [-tokenizer tokenizer.json] [-exam-file exam.bin | -text "..." | -layer2 | -live-feeds "src=url,src=url"] [-tier edge|desktop|flagship|spec002]

Flags:`)
	fs.PrintDefaults()
}

func runEvalCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("noegesis-eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	brainPath := fs.String("brain", "", "Path(s) to compiled .noe brain binary (comma-separated for multi-brain comparison)")
	tokPath := fs.String("tokenizer", "", "Optional path to HuggingFace tokenizer.json for universal byte scoring")
	text := fs.String("text", "Noegesis: Proof of Intelligence deterministic evaluation.", "Inline evaluation UTF-8 byte sequence (ignored when -exam-file, -layer2, or -live-feeds is set)")
	examFile := fs.String("exam-file", "", "Optional path to raw exam byte file (e.g. exported exam.bin) for exact on-chain score reproduction")
	liveFeeds := fs.String("live-feeds", "", "Optional comma-separated Layer 1 Atom feeds: source=https://...,source=https://...")
	cutoffHours := fs.Int("cutoff-hours", 168, "Arrow-of-Time cutoff window in hours before now for -live-feeds")
	examBytes := fs.Int("exam-bytes", 1536, "Target full Layer 1 exam size in bytes when using -live-feeds")
	maxSourceBps := fs.Int("max-source-bps", 5500, "Max single-source byte share in bps (e.g. 4000=40%, 5500=55%)")
	seedStr := fs.String("seed", "noegesis-live-layer1", "Deterministic future-block-hash seed label for -live-feeds or -layer2")
	layer2Flag := fs.Bool("layer2", false, "Generate zero-oracle Layer 2 formal math/logic exam seeded by -seed")
	layer2Tasks := fs.Int("layer2-tasks", 28, "Number of formal math/logic tasks when -layer2 is set")
	exactMatch := fs.Bool("exact-match", false, "Also run pure-integer autoregressive ExactMatch verifier on -layer2 tasks")
	exactMax := fs.Int("exact-max", 14, "Max Layer 2 tasks to run autoregressive ExactMatch on when -exact-match is set")
	tierFlag := fs.String("tier", "desktop", "Resource tier: edge | desktop | flagship | spec002")
	maxBrainMB := fs.Int("max-brain-mb", 0, "Max .noe file size in MiB (0 = auto: 64 MiB edge/desktop, 2048 MiB spec002/flagship)")
	fs.Usage = func() {
		printEvalUsage(stderr, fs)
	}

	if len(args) == 0 {
		printEvalUsage(stderr, fs)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fs.SetOutput(stdout)
		printEvalUsage(stdout, fs)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *brainPath == "" {
		printEvalUsage(stderr, fs)
		return 2
	}

	limits := evalvm.TierDesktop()
	loadMaxBytes := int64(miner.MaxBrainFileBytes)
	switch *tierFlag {
	case "edge":
		limits = evalvm.TierEdge()
	case "flagship":
		limits = evalvm.TierFlagship()
		loadMaxBytes = miner.MaxFlagshipBrainFileBytes
	case "spec002":
		limits = evalvm.TierLimits{
			TierID:         10,
			Name:           "SPEC002-Flagship",
			MaxMemoryBytes: uint64(miner.MaxFlagshipBrainFileBytes), // 2 GiB for real imported HF checkpoints
			MaxGasPerToken: 1 << 32,
			MaxProgramOps:  8192,
		}
		loadMaxBytes = miner.MaxFlagshipBrainFileBytes
	}
	if *maxBrainMB > 0 {
		loadMaxBytes = int64(*maxBrainMB) * 1024 * 1024
	}

	var tok *evalvm.ByteTokenizer
	if *tokPath != "" {
		rawTok, err := os.ReadFile(*tokPath)
		if err != nil {
			fmt.Fprintf(stderr, "read tokenizer error: %v\n", err)
			return 1
		}
		tok, err = evalvm.ParseHFTokenizerJSON(rawTok)
		if err != nil {
			tok, err = evalvm.ParseHFTokenizerJSONUTF8(rawTok)
			if err != nil {
				fmt.Fprintf(stderr, "parse tokenizer error: %v\n", err)
				return 1
			}
		}
	}

	var formalSuite *miner.FormalExamSuite
	evalData := []byte(*text)
	if *examFile != "" {
		rawExam, err := os.ReadFile(*examFile)
		if err != nil {
			fmt.Fprintf(stderr, "read -exam-file error: %v\n", err)
			return 1
		}
		evalData = rawExam
	} else if *layer2Flag {
		futureBH := ncrypto.DomainHash("noegesis/v0/layer2-eval-seed", []byte(*seedStr))
		suite, err := miner.GenerateLayer2FormalExam(1, futureBH, *layer2Tasks)
		if err != nil {
			fmt.Fprintf(stderr, "generate Layer 2 formal exam error: %v\n", err)
			return 1
		}
		if err := miner.VerifyFormalSuiteIntegrity(suite); err != nil {
			fmt.Fprintf(stderr, "verify Layer 2 formal exam error: %v\n", err)
			return 1
		}
		formalSuite = suite
		evalData = suite.RawBytes
		fmt.Fprintf(stdout, "\n=== Verified Layer 2 Zero-Oracle Formal Math/Logic Exam ===\n")
		fmt.Fprintf(stdout, "ExamRoot       : %s\n", suite.ExamRoot.Hex())
		fmt.Fprintf(stdout, "FutureBH Seed  : %s\n", suite.FutureBlockHash.Hex())
		fmt.Fprintf(stdout, "Tasks / Bytes  : %d formal tasks (%d UTF-8 bytes) | Categories: %v\n\n",
			suite.TaskCount, suite.ByteLen, suite.CategoryCounts)
	} else if strings.TrimSpace(*liveFeeds) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		var allArts []miner.RealityArtifact
		feedSpecs := strings.Split(*liveFeeds, ",")
		distinctFeeds := 0
		for _, spec := range feedSpecs {
			spec = strings.TrimSpace(spec)
			if spec == "" {
				continue
			}
			eq := strings.IndexByte(spec, '=')
			if eq <= 0 || eq >= len(spec)-1 {
				fmt.Fprintf(stderr, "invalid -live-feeds entry %q (expected source=https://...)\n", spec)
				return 1
			}
			srcName := strings.TrimSpace(spec[:eq])
			feedURL := strings.TrimSpace(spec[eq+1:])
			arts, err := miner.FetchLiveAtomFeed(ctx, srcName, feedURL)
			if err != nil {
				fmt.Fprintf(stderr, "fetch feed %s (%s) error: %v\n", srcName, feedURL, err)
				return 1
			}
			fmt.Fprintf(stdout, "[Layer 1 Feed] %-12s : fetched %d public Atom entries\n", srcName, len(arts))
			allArts = append(allArts, arts...)
			distinctFeeds++
		}

		cutoffUnix := time.Now().Add(-time.Duration(*cutoffHours) * time.Hour).Unix()
		canaryBytes := *examBytes / 8
		if canaryBytes < 64 {
			canaryBytes = 64
		}
		policy := miner.DefaultRealityPolicy(cutoffUnix, 0, canaryBytes, *examBytes)
		if distinctFeeds >= 2 {
			policy.MinDistinctSources = 2
		} else {
			policy.MinDistinctSources = 1
		}
		policy.MaxSourceShareBps = *maxSourceBps

		futureBH := ncrypto.DomainHash("noegesis/v0/live-eval-seed", []byte(*seedStr))
		bundle, err := miner.AssembleLayer1RealityBundle(1, futureBH, allArts, policy)
		if err != nil {
			fmt.Fprintf(stderr, "assemble Layer 1 reality bundle error: %v\n", err)
			return 1
		}
		if err := miner.VerifyRealityBundle(bundle, policy); err != nil {
			fmt.Fprintf(stderr, "verify Layer 1 reality bundle error: %v\n", err)
			return 1
		}

		fmt.Fprintf(stdout, "\n=== Verified Layer 1 Live Post-Cutoff Exam Bundle ===\n")
		fmt.Fprintf(stdout, "ExamRoot       : %s\n", bundle.ExamRoot.Hex())
		fmt.Fprintf(stdout, "CanaryRoot     : %s\n", bundle.CanaryRoot.Hex())
		fmt.Fprintf(stdout, "ExamBytes      : %d bytes (%d selected artifacts, cutoff=%s)\n",
			len(bundle.RawBytes), len(bundle.Selected), time.Unix(cutoffUnix, 0).UTC().Format(time.RFC3339))
		fmt.Fprintf(stdout, "SourceShares   : %v (cap=%d bps)\n\n", bundle.SourceBytes, policy.MaxSourceShareBps)
		evalData = bundle.RawBytes
	}

	paths := strings.Split(*brainPath, ",")
	for idx, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		tLoad := time.Now()
		brain, err := miner.LoadBrainWithLimit(p, loadMaxBytes)
		if err != nil {
			fmt.Fprintf(stderr, "load .noe (%s) error: %v\n", p, err)
			return 1
		}
		loadDur := time.Since(tLoad)
		tEval := time.Now()
		byteRes, err := evalvm.EvaluateRawBytes(brain, tok, evalData, limits)
		if err != nil {
			fmt.Fprintf(stderr, "SPEC-001/002 eval (%s) error: %v\n", p, err)
			return 1
		}
		evalDur := time.Since(tEval)
		res := byteRes.Eval
		bpb := miner.MicroNatsToBitsPerByte(byteRes.LossPerByteMicroNats)
		tokPerSec := 0.0
		if evalDur.Seconds() > 0 {
			tokPerSec = float64(res.Steps) / evalDur.Seconds()
		}

		if idx > 0 {
			fmt.Fprintln(stdout, "---")
		}
		fmt.Fprintf(stdout, "Brain          : %s (%s)\n", brain.Name, p)
		fmt.Fprintf(stdout, "ArchHash       : %s\n", brain.ArchHash().Hex())
		fmt.Fprintf(stdout, "WeightRoot     : %s\n", brain.WeightRoot().Hex())
		if tok != nil {
			fmt.Fprintf(stdout, "TokenizerHash  : %s (%d raw bytes -> %d BPE tokens)\n",
				byteRes.TokenizerHash.Short(), byteRes.RawBytes, byteRes.EncodedTokens)
		}
		fmt.Fprintf(stdout, "Loss/Byte_int64: %d micro-nats/byte (%.3f bits/byte | %.2fx lossless compression)\n",
			byteRes.LossPerByteMicroNats, bpb, 8.0/bpb)
		fmt.Fprintf(stdout, "Gas/Token      : %d | EvalSteps: %d | Mem: %.1f MiB | Load: %s | Eval: %s (%.1f tok/s)\n",
			res.GasPerToken, res.Steps, float64(brain.Program.RegisterBytes()+brain.Weights.TotalBytes())/(1024.0*1024.0),
			loadDur.Round(time.Millisecond), evalDur.Round(time.Millisecond), tokPerSec)
		fmt.Fprintf(stdout, "TraceRoot      : %s\n", res.TraceRoot.Hex())
		if *exactMatch && formalSuite != nil {
			tEM := time.Now()
			emRep, err := miner.EvaluateFormalExactMatch(brain, tok, formalSuite, limits, *exactMax)
			if err != nil {
				fmt.Fprintf(stderr, "Layer 2 ExactMatch error (%s): %v\n", p, err)
				return 1
			}
			fmt.Fprintf(stdout, "ExactMatch     : %d/%d solved (%.1f%%) in %s | ByCategory: %v\n",
				emRep.Solved, emRep.Total, float64(emRep.AccuracyBps)/100.0,
				time.Since(tEM).Round(time.Millisecond), emRep.CategorySolved)
			for _, oc := range emRep.Outcomes {
				if oc.Solved {
					fmt.Fprintf(stdout, "  [PASS %-10s] %s%s (got %q)\n", oc.Category, oc.Prompt, oc.Expected, oc.Generated)
				}
			}
		}
	}
	return 0
}

func main() {
	os.Exit(runEvalCLI(os.Args[1:], os.Stdout, os.Stderr))
}
