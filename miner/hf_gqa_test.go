package miner

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

// Seven distinct queries per KV head as in the D2 model, with a second
// smaller grouping to exercise a different stride and head count.
func gqaCheckpoint(t *testing.T, heads, kv, depth int, biases bool) string {
	t.Helper()
	dir := t.TempDir()
	d, n := heads*depth, kv*depth
	cfg, _ := json.Marshal(hfConfigJSON{NumAttentionHeads: heads, NumKeyValueHeads: kv, HiddenSize: d})
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0600); err != nil {
		t.Fatal(err)
	}
	type tensor = struct {
		dtype string
		shape []int
		vals  []float32
	}
	data := map[string]tensor{}
	add := func(name string, shape ...int) {
		size := 1
		for _, x := range shape {
			size *= x
		}
		vals := make([]float32, size)
		for i := range vals {
			vals[i] = float32((i*23+len(data)*11+i/17)%127-63) / 512
		}
		data[name] = tensor{"F32", shape, vals}
	}
	add("model.embed_tokens.weight", 32, d)
	add("model.norm.weight", d)
	for l := 0; l < 2; l++ {
		p := fmt.Sprintf("model.layers.%d.", l)
		add(p+"input_layernorm.weight", d)
		add(p+"post_attention_layernorm.weight", d)
		for _, kind := range []string{"q", "k", "v", "o"} {
			rows := d
			if kind == "k" || kind == "v" {
				rows = n
			}
			name := p + "self_attn." + kind + "_proj."
			add(name+"weight", rows, d)
			if biases {
				add(name+"bias", rows)
			}
		}
		add(p+"mlp.gate_proj.weight", 64, d)
		add(p+"mlp.up_proj.weight", 64, d)
		add(p+"mlp.down_proj.weight", d, 64)
	}
	writeTestSafetensors(t, filepath.Join(dir, "model.safetensors"), data)
	return dir
}

func TestCompactGQAEquivalence(t *testing.T) {
	limits := evalvm.TierLimits{MaxMemoryBytes: 1 << 26, MaxGasPerToken: 2_000_000_000, MaxProgramOps: 4096}
	for _, tc := range []struct {
		h, k, depth int
		bias        bool
		mode        string
	}{
		{14, 2, 16, true, "q8"}, {14, 2, 16, true, "q4"}, {4, 2, 8, false, "q8"}, {4, 1, 8, false, "q4"},
	} {
		t.Run(fmt.Sprintf("%s-%d-%d", tc.mode, tc.h, tc.k), func(t *testing.T) {
			// Use non-power-of-two, different ring and rotation lengths.
			opts := HFLlamaImportOptions{ModelDir: gqaCheckpoint(t, tc.h, tc.k, tc.depth, tc.bias), KVCap: 5, MaxSeq: 7, LayerQuant: tc.mode, HeadQuant: tc.mode}
			old, err := CompileHFLlamaToNOE(opts)
			if err != nil {
				t.Fatal(err)
			}
			opts.CompactGQA = true
			b, err := CompileHFLlamaToNOE(opts)
			if err != nil {
				t.Fatal(err)
			}
			if b.Program.RegisterBytes() >= old.Program.RegisterBytes() {
				t.Fatal("registers did not shrink")
			}
			for _, reg := range b.Program.StateRegs {
				if int(b.Program.RegisterDims[reg]) != tc.k*tc.depth*opts.KVCap {
					t.Fatal("wrong ring capacity")
				}
			}
			if _, err = b.ValidateForV11(limits); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "compact.noe")
			if err := SaveBrain(path, b); err != nil {
				t.Fatal(err)
			}
			c, err := LoadBrainWithLimit(path, MaxFlagshipBrainFileBytes)
			if err != nil {
				t.Fatal(err)
			}
			if b.WeightRoot() != c.WeightRoot() || b.ArchHash() != c.ArchHash() {
				t.Fatal("changed when serialized")
			}
			tokens := []uint32{3, 7, 31, 0, 4, 4, 5, 11, 1, 2, 17, 24, 29, 18, 14, 9, 0, 1}
			for _, n := range []int{2, 5, 6, 7, 8, len(tokens)} {
				exam := &evalvm.Exam{Tokens: tokens[:n]}
				run := func(brain *evalvm.Brain) *evalvm.EvalResult {
					t.Helper()
					r, err := evalvm.Evaluate(brain, exam, limits)
					if err != nil {
						t.Fatal(err)
					}
					return r
				}
				want, got := run(old), run(b)
				if !slices.Equal(want.StepLosses, got.StepLosses) || !slices.Equal(want.FinalLogits, got.FinalLogits) {
					t.Fatalf("changed score or logits at length %d", n)
				}
				if got.TraceRoot == want.TraceRoot || got.TraceRoot != run(c).TraceRoot {
					t.Fatalf("wrong trace binding at length %d", n)
				}
			}
		})
	}
}

func TestCompactGQARejectInconsistentInput(t *testing.T) {
	dir := gqaCheckpoint(t, 4, 2, 8, true)
	for _, tc := range []struct{ heads, kv, cap int }{{4, 1, 5}, {4, 3, 5}, {4, 4, 5}, {0, 0, 5}, {4, 2, math.MaxInt}} {
		_, err := CompileHFLlamaToNOE(HFLlamaImportOptions{ModelDir: dir, CompactGQA: true, KVCap: tc.cap, ConfigPath: writeGQAConfig(t, tc.heads, tc.kv)})
		if err == nil {
			t.Fatalf("accepted inconsistent metadata %+v", tc)
		}
	}
}

func writeGQAConfig(t *testing.T, heads, kv int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	raw, _ := json.Marshal(hfConfigJSON{NumAttentionHeads: heads, NumKeyValueHeads: kv})
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
