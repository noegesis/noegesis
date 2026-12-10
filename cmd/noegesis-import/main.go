package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/noegesis/noegesis/miner"
)

type brainLicenseSidecar struct {
	BrainName  string `json:"brain_name"`
	Source     string `json:"source"`
	License    string `json:"license"`
	ArchHash   string `json:"arch_hash"`
	WeightRoot string `json:"weight_root"`
}

func detectSourceLicense(modelDir, sfPath, cfgPath string) string {
	dir := strings.TrimSpace(modelDir)
	if dir == "" && strings.TrimSpace(sfPath) != "" {
		dir = filepath.Dir(sfPath)
	}
	if dir != "" {
		if lic := parseReadmeFrontmatterLicense(filepath.Join(dir, "README.md")); lic != "" {
			return lic
		}
		if lic := parseConfigJSONLicense(filepath.Join(dir, "config.json")); lic != "" {
			return lic
		}
	}
	if strings.TrimSpace(cfgPath) != "" {
		if lic := parseConfigJSONLicense(cfgPath); lic != "" {
			return lic
		}
	}
	return "unknown"
}

func parseReadmeFrontmatterLicense(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	text := string(raw)
	if len(text) > 4096 {
		text = text[:4096]
	}
	if !strings.HasPrefix(text, "---") {
		return ""
	}
	end := strings.Index(text[3:], "\n---")
	if end < 0 {
		return ""
	}
	fm := text[3 : 3+end]
	for _, line := range strings.Split(fm, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(trimmed), "license:") {
			continue
		}
		val := strings.TrimSpace(trimmed[len("license:"):])
		if idx := strings.IndexByte(val, '#'); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		val = strings.Trim(val, "\"'")
		if val != "" {
			return val
		}
	}
	return ""
}

func parseConfigJSONLicense(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ""
	}
	if lic, ok := cfg["license"].(string); ok {
		if s := strings.TrimSpace(lic); s != "" {
			return s
		}
	}
	return ""
}

func writeLicenseSidecar(outPath string, meta brainLicenseSidecar) (string, error) {
	if strings.TrimSpace(meta.License) == "" {
		meta.License = "unknown"
	}
	metaPath := outPath + ".meta.json"
	enc, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return "", err
	}
	enc = append(enc, '\n')
	if err := os.WriteFile(metaPath, enc, 0o644); err != nil {
		return "", err
	}
	return metaPath, nil
}

func printImportUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, `Noegesis HuggingFace Safetensors -> SPEC-002 Pure-Integer .noe Compiler

Usage:
  noegesis-import (-model-dir <dir> | -safetensors <file>) -out <model.noe> [flags]

Note: Writes a <model.noe>.meta.json license sidecar (never defaults to MIT).
See docs/CONTENT-LICENSE.md before submitting compiled weights to public networks.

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
	licenseFlag := fs.String("license", "", "Optional SPDX license override written to <out>.meta.json (auto-detected from README.md/config.json; defaults to 'unknown')")
	layerQuant := fs.String("layer-quant", "q8", "Quantization mode for Transformer layer projections: q8 | q4")
	headQuant := fs.String("head-quant", "q8", "Quantization mode for lm_head projection: q8 | q4")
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

	lic := strings.TrimSpace(*licenseFlag)
	if lic == "" {
		lic = detectSourceLicense(*modelDir, *sfPath, *cfgPath)
	}
	sourceLabel := filepath.Base(*modelDir)
	if *modelDir == "" {
		sourceLabel = filepath.Base(*sfPath)
	}
	metaPath, err := writeLicenseSidecar(*outPath, brainLicenseSidecar{
		BrainName:  brain.Name,
		Source:     sourceLabel,
		License:    lic,
		ArchHash:   brain.ArchHash().Hex(),
		WeightRoot: brain.WeightRoot().Hex(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "write license sidecar error: %v\n", err)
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
	fmt.Fprintf(stdout, "  License    : %s (sidecar: %s)\n", lic, metaPath)
	fmt.Fprintf(stdout, "  Vocab/Ops  : vocab=%d | ops=%d | tensors=%d | quant=%s/%s\n",
		brain.Program.VocabSize, len(brain.Program.Instructions), len(brain.Weights.Tensors), *layerQuant, *headQuant)
	fmt.Fprintf(stdout, "  ArchHash   : %s\n", brain.ArchHash().Hex())
	fmt.Fprintf(stdout, "  WeightRoot : %s\n", brain.WeightRoot().Hex())
	return 0
}

func main() {
	os.Exit(runImportCLI(os.Args[1:], os.Stdout, os.Stderr))
}
