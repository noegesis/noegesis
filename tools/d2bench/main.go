package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// Keep this offline preset in sync with noegesis-eval -tier spec002.
var limits = evalvm.TierLimits{
	TierID: 10, Name: "SPEC002-Flagship", MaxMemoryBytes: uint64(miner.MaxFlagshipBrainFileBytes),
	MaxGasPerToken: 1 << 32, MaxProgramOps: 8192,
}

func main() {
	result, err := run(os.Args[1:])
	if err == nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "d2bench:", err)
		os.Exit(1)
	}
}

func run(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("expected inspect, hash, disk, eval, or verify")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	rev := fs.String("corpus-rev", "", "fixed Noegesis source commit")
	tokenizer := fs.String("tokenizer", "", "pinned tokenizer.json")
	if args[0] == "verify" {
		full := fs.Bool("require-full544", false, "require one complete full-544 set (1/1, 2/1, 2/2) from the same build and machine")
		requireRealtime := fs.Bool("require-realtime", false, "require paired clock readings for each exam timing")
		if err := fs.Parse(args[1:]); err != nil {
			return nil, err
		}
		return verifyWithTokenizer(fs.Args(), *requireRealtime, *rev, *tokenizer, *full)
	}
	brainFile := fs.String("brain", "", "compiled .noe")
	exam := fs.String("exam", "canary", "canary, full-128, or full-544")
	workers := fs.Int("workers", 1, "document workers (1 or 2)")
	balance := fs.Bool("balance", false, "D2 offline experiment: assign whole documents by token count (requires eval -workers 2)")
	docTiming := fs.Bool("document-timing", false, "also time each document in an isolated evaluation")
	dir := fs.String("dir", "", "parent of temporary disk benchmark directory")
	layout := fs.String("layout", "", "chunks or tensors")
	if err := fs.Parse(args[1:]); err != nil {
		return nil, err
	}
	if *balance && (args[0] != "eval" || *workers != 2) {
		return nil, errors.New("-balance requires eval -workers 2")
	}

	brain, err := miner.LoadBrainWithLimit(*brainFile, miner.MaxFlagshipBrainFileBytes)
	if err != nil {
		return nil, err
	}
	switch args[0] {
	case "inspect":
		info, err := os.Stat(*brainFile)
		if err != nil {
			return nil, err
		}
		return inspect(brain, info.Size())
	case "hash":
		t0 := time.Now()
		root := brain.WeightRoot()
		elapsed := time.Since(t0).Seconds()
		bytes := brain.Weights.TotalBytes()
		return map[string]any{
			"weight_root_v2": root.Hex(), "weight_bytes": bytes,
			"wall_seconds": elapsed, "mib_per_second": float64(bytes) / (1 << 20) / elapsed,
		}, nil
	case "disk":
		return diskBench(brain.Weights, *dir, *layout)
	case "eval":
		return evaluate(brain, *tokenizer, *rev, *exam, *workers, *docTiming, *balance)
	default:
		return nil, fmt.Errorf("unknown command %q", args[0])
	}
}

type tensorRow struct {
	Index     int    `json:"index"`
	Use       string `json:"use"`
	Rows      uint32 `json:"rows"`
	Cols      uint32 `json:"cols"`
	Format    string `json:"format"`
	ByteLen   uint64 `json:"byte_len"`
	ChunkRoot string `json:"chunk_root"`
}

func inspect(brain *evalvm.Brain, fileSize int64) (any, error) {
	gas, err := brain.Validate(limits)
	if err != nil {
		return nil, err
	}
	names := tensorUses(brain.Program)
	tensors := make([]tensorRow, 0, len(brain.Weights.Tensors))
	for index, tensor := range brain.Weights.Tensors {
		if names[index] == "" {
			return nil, fmt.Errorf("tensor %d has no recognized use", index)
		}
		tensors = append(tensors, tensorRow{
			index, names[index], tensor.Rows, tensor.Cols, tensor.Format.String(),
			tensor.ByteSize(), tensor.ChunkRoot().Hex(),
		})
	}
	return map[string]any{
		"noe_bytes": fileSize, "weight_bytes": brain.Weights.TotalBytes(),
		"register_bytes": brain.Program.RegisterBytes(), "program_ops": len(brain.Program.Instructions),
		"gas_per_token": gas, "weight_root_v2": brain.WeightRoot().Hex(), "tensors": tensors,
	}, nil
}

// Classify by the emitted instructions, without guessing optional bias slots.
func tensorUses(p *evalvm.Program) map[int]string {
	names := make(map[int]string)
	layer := -1
	norm := 0
	for _, inst := range p.Instructions {
		var use string
		switch inst.Op {
		case evalvm.OpEmbedLookup:
			use = "embedding"
		case evalvm.OpRoPEQ16:
			use = "rope"
		case evalvm.OpMatVec:
			names[int(inst.WeightID)] = "dense_matvec"
			continue
		case evalvm.OpRMSNormQ16:
			switch {
			case norm >= len(p.StateRegs):
				use = "final_norm"
			case norm%2 == 0:
				layer++
				use = "input_norm"
			default:
				use = "post_attention_norm"
			}
			norm++
		case evalvm.OpQMatVecQ4, evalvm.OpQMatVecQ8:
			use = map[uint16]string{2: "q", 3: "k", 4: "v", 5: "o", 6: "gate", 7: "up", 8: "lm_head"}[inst.Dst]
			if inst.Dst == 5 && inst.SrcA == 6 {
				use = "down"
			}
			// The up projection's source is the post-attention normalizer.
		case evalvm.OpAddBias:
			use = map[uint16]string{2: "q_bias", 3: "k_bias", 4: "v_bias", 5: "o_bias"}[inst.Dst]
		}
		if use == "" {
			continue
		}
		if use != "embedding" && use != "rope" && use != "final_norm" && use != "lm_head" {
			use = fmt.Sprintf("layer_%02d.%s", layer, use)
		}
		names[int(inst.WeightID)] = use
	}
	return names
}
