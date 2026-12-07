package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

func main() {
	brainPath := flag.String("brain", "", "Path to compiled .noe brain binary (SPEC-001 / SPEC-002)")
	tokPath := flag.String("tokenizer", "", "Optional path to HuggingFace tokenizer.json for universal byte scoring")
	text := flag.String("text", "Noegesis: Proof of Intelligence deterministic evaluation.", "Evaluation UTF-8 byte sequence")
	tierFlag := flag.String("tier", "desktop", "Resource tier: edge | desktop | flagship | spec002")
	flag.Parse()

	if *brainPath == "" {
		fmt.Fprintln(os.Stderr, "usage: noegesis-eval -brain <model.noe> [-tokenizer tokenizer.json] [-text \"...\"] [-tier desktop|flagship|spec002]")
		os.Exit(1)
	}

	limits := evalvm.TierDesktop
	switch *tierFlag {
	case "edge":
		limits = evalvm.TierEdge
	case "flagship":
		limits = evalvm.TierFlagship
	case "spec002":
		limits = evalvm.TierLimits{
			TierID:         10,
			Name:           "SPEC002-Edge",
			MaxMemoryBytes: 64 * 1024 * 1024, // 64 MiB for imported HF checkpoints
			MaxGasPerToken: 16 * 1024 * 1024,
			MaxProgramOps:  4096,
		}
	}

	brain, err := miner.LoadBrain(*brainPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load .noe error: %v\n", err)
		os.Exit(1)
	}

	var tok *evalvm.ByteTokenizer
	if *tokPath != "" {
		rawTok, err := os.ReadFile(*tokPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read tokenizer error: %v\n", err)
			os.Exit(1)
		}
		tok, err = evalvm.ParseHFTokenizerJSON(rawTok)
		if err != nil {
			fmt.Fprintf(os.Stderr, "parse tokenizer error: %v\n", err)
			os.Exit(1)
		}
	}

	byteRes, err := evalvm.EvaluateRawBytes(brain, tok, []byte(*text), limits)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SPEC-001/002 eval error: %v\n", err)
		os.Exit(1)
	}
	res := byteRes.Eval

	fmt.Printf("Brain          : %s\n", brain.Name)
	fmt.Printf("ArchHash       : %s\n", brain.ArchHash().Hex())
	fmt.Printf("WeightRoot     : %s\n", brain.WeightRoot().Hex())
	if tok != nil {
		fmt.Printf("TokenizerHash  : %s (%d raw bytes -> %d BPE tokens)\n",
			byteRes.TokenizerHash.Short(), byteRes.RawBytes, byteRes.EncodedTokens)
	}
	fmt.Printf("Loss/Byte_int64: %d micro-nats/byte (%.3f bits/byte)\n",
		byteRes.LossPerByteMicroNats, miner.MicroNatsToBitsPerByte(byteRes.LossPerByteMicroNats))
	fmt.Printf("Gas/Token      : %d | EvalSteps: %d | Mem: %.1f KiB\n",
		res.GasPerToken, res.Steps, float64(brain.Program.RegisterBytes()+brain.Weights.TotalBytes())/1024.0)
	fmt.Printf("TraceRoot      : %s\n", res.TraceRoot.Hex())
}
