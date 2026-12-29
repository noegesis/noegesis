package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/noegesis/noegesis/miner"
)

func printImportUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, `Noegesis HuggingFace Safetensors -> SPEC-002 Pure-Integer .noe Compiler

Usage:
  noegesis-import (-model-dir <dir> | -safetensors <file>) -out <model.noe> [flags]

Flags:`)
	fs.PrintDefaults()
}

func runImportCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("noegesis-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	modelDir := fs.String("model-dir", "", "Directory containing HuggingFace config.json + model.safetensors (or model.safetensors.index.json)")
	sfPath := fs.String("safetensors", "", "Optional explicit path to a single .safetensors file")
	cfgPath := fs.String("config", "", "Optional explicit path to config.json")
	outPath := fs.String("out", "", "Output compiled SPEC-002 .noe file path")
	name := fs.String("name", "HF-Llama-SPEC002", "Brain name recorded inside .noe header")
	layerQuant := fs.String("layer-quant", "q8", "Quantization mode for Transformer layer projections: q8 | q4")
	headQuant := fs.String("head-quant", "q8", "Quantization mode for lm_head projection: q8 | q4")
	compact := fs.Bool("compact-gqa", false, "Offline D2 experiment: share KV heads using existing instructions (changes model and trace roots)")
	kvCap := fs.Int("kv-cap", 256, "Per-layer KV cache ring capacity in tokens")
	maxSeq := fs.Int("max-seq", 512, "Precomputed RoPE table sequence length")
	vocabLimit := fs.Int("vocab-limit", 0, "Optional vocabulary truncation (0 = full model vocab)")
	fs.Usage = func() {
		printImportUsage(stderr, fs)
	}

	if len(args) == 0 {
		printImportUsage(stderr, fs)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fs.SetOutput(stdout)
		printImportUsage(stdout, fs)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if (*modelDir == "" && *sfPath == "") || *outPath == "" {
		printImportUsage(stderr, fs)
		return 2
	}

	t0 := time.Now()
	brain, err := miner.CompileHFLlamaToNOE(miner.HFLlamaImportOptions{
		Name:       *name,
		CompactGQA: *compact,
		ModelDir:   *modelDir,
		Safetensor: *sfPath,
		ConfigPath: *cfgPath,
		LayerQuant: *layerQuant,
		HeadQuant:  *headQuant,
		KVCap:      *kvCap,
		MaxSeq:     *maxSeq,
		VocabLimit: *vocabLimit,
	})
	if err != nil {
		fmt.Fprintf(stderr, "compile HuggingFace checkpoint error: %v\n", err)
		return 1
	}

	if err := miner.SaveBrain(*outPath, brain); err != nil {
		fmt.Fprintf(stderr, "save .noe error: %v\n", err)
		return 1
	}

	info, err := os.Stat(*outPath)
	if err != nil {
		fmt.Fprintf(stderr, "stat output error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Compiled HuggingFace checkpoint -> SPEC-002 .noe in %s\n", time.Since(t0).Round(time.Millisecond))
	fmt.Fprintf(stdout, "  Name       : %s\n", brain.Name)
	fmt.Fprintf(stdout, "  Output     : %s (%.2f MiB)\n", *outPath, float64(info.Size())/(1024*1024))
	fmt.Fprintf(stdout, "  Vocab/Ops  : vocab=%d | ops=%d | tensors=%d | quant=%s/%s\n",
		brain.Program.VocabSize, len(brain.Program.Instructions), len(brain.Weights.Tensors), *layerQuant, *headQuant)
	fmt.Fprintf(stdout, "  ArchHash   : %s\n", brain.ArchHash().Hex())
	fmt.Fprintf(stdout, "  WeightRoot : %s\n", brain.WeightRoot().Hex())
	return 0
}

func main() {
	os.Exit(runImportCLI(os.Args[1:], os.Stdout, os.Stderr))
}
