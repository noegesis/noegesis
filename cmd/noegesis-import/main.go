package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/noegesis/noegesis/miner"
)

func main() {
	modelDir := flag.String("model-dir", "", "Directory containing HuggingFace config.json + model.safetensors (or model.safetensors.index.json)")
	sfPath := flag.String("safetensors", "", "Optional explicit path to a single .safetensors file")
	cfgPath := flag.String("config", "", "Optional explicit path to config.json")
	outPath := flag.String("out", "", "Output compiled SPEC-002 .noe file path")
	name := flag.String("name", "HF-Llama-SPEC002", "Brain name recorded inside .noe header")
	layerQuant := flag.String("layer-quant", "q8", "Quantization mode for Transformer layer projections: q8 | q4")
	headQuant := flag.String("head-quant", "q8", "Quantization mode for lm_head projection: q8 | q4")
	kvCap := flag.Int("kv-cap", 256, "Per-layer KV cache ring capacity in tokens")
	maxSeq := flag.Int("max-seq", 512, "Precomputed RoPE table sequence length")
	vocabLimit := flag.Int("vocab-limit", 0, "Optional vocabulary truncation (0 = full model vocab)")
	flag.Parse()

	if (*modelDir == "" && *sfPath == "") || *outPath == "" {
		fmt.Fprintln(os.Stderr, "usage: noegesis-import (-model-dir <dir> | -safetensors <file>) -out <model.noe> [-name ...] [-layer-quant q8|q4] [-head-quant q8|q4] [-kv-cap 256] [-max-seq 512]")
		os.Exit(1)
	}

	t0 := time.Now()
	brain, err := miner.CompileHFLlamaToNOE(miner.HFLlamaImportOptions{
		Name:       *name,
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
		fmt.Fprintf(os.Stderr, "compile HuggingFace checkpoint error: %v\n", err)
		os.Exit(1)
	}

	if err := miner.SaveBrain(*outPath, brain); err != nil {
		fmt.Fprintf(os.Stderr, "save .noe error: %v\n", err)
		os.Exit(1)
	}

	info, err := os.Stat(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "stat output error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Compiled HuggingFace checkpoint -> SPEC-002 .noe in %s\n", time.Since(t0).Round(time.Millisecond))
	fmt.Printf("  Name       : %s\n", brain.Name)
	fmt.Printf("  Output     : %s (%.2f MiB)\n", *outPath, float64(info.Size())/(1024*1024))
	fmt.Printf("  Vocab/Ops  : vocab=%d | ops=%d | tensors=%d | quant=%s/%s\n",
		brain.Program.VocabSize, len(brain.Program.Instructions), len(brain.Weights.Tensors), *layerQuant, *headQuant)
	fmt.Printf("  ArchHash   : %s\n", brain.ArchHash().Hex())
	fmt.Printf("  WeightRoot : %s\n", brain.WeightRoot().Hex())
}
