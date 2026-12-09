package miner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

func writeTestSafetensors(t *testing.T, path string, tensors map[string]struct {
	dtype string
	shape []int
	vals  []float32
}) {
	t.Helper()
	header := map[string]any{
		"__metadata__": map[string]string{"format": "pt"},
	}
	var blob bytes.Buffer
	for name, tc := range tensors {
		start := blob.Len()
		switch tc.dtype {
		case "F32":
			for _, v := range tc.vals {
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], math.Float32bits(v))
				blob.Write(b[:])
			}
		case "BF16":
			for _, v := range tc.vals {
				u16 := uint16(math.Float32bits(v) >> 16)
				var b [2]byte
				binary.LittleEndian.PutUint16(b[:], u16)
				blob.Write(b[:])
			}
		default:
			t.Fatalf("unsupported test dtype %s", tc.dtype)
		}
		end := blob.Len()
		header[name] = map[string]any{
			"dtype":        tc.dtype,
			"shape":        tc.shape,
			"data_offsets": []int{start, end},
		}
	}
	hdrBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(hdrBytes)))
	out.Write(lenBuf[:])
	out.Write(hdrBytes)
	out.Write(blob.Bytes())
	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCalibratedQ8AndQ4IdentityAccuracy(t *testing.T) {
	// Identity dot product: w = [1.0, 0, ..., 0], x = [1.0, 0, ..., 0] -> ~65536 (1.0 in Q16.16)
	const cols = 32
	w := make([]float32, cols)
	w[0] = 1.0
	w[1] = -0.5
	x := make([]int32, cols)
	x[0] = evalvm.Scale     // 1.0
	x[1] = evalvm.Scale / 2 // 0.5
	// Exact dot product = 1.0*1.0 + (-0.5)*0.5 = 0.75 -> 49152 in Q16.16

	tQ8 := quantizeMatrixQ8Calibrated(1, cols, w)
	dst8 := make([]int32, 1)
	evalvm.QMatVecQ8Packed(dst8, tQ8.Values, 1, int(tQ8.Cols), x)
	if diff := math.Abs(float64(dst8[0]-49152)) / float64(evalvm.Scale); diff > 0.01 {
		t.Fatalf("calibrated Q8 dot product inaccurate: got %d (%.4f), want ~49152 (0.75)", dst8[0], float64(dst8[0])/float64(evalvm.Scale))
	}

	tQ4 := quantizeMatrixQ4Calibrated(1, cols, w)
	dst4 := make([]int32, 1)
	evalvm.QMatVecQ4Packed(dst4, tQ4.Values, 1, int(tQ4.Cols), x)
	if diff := math.Abs(float64(dst4[0]-49152)) / float64(evalvm.Scale); diff > 0.05 {
		t.Fatalf("calibrated Q4 dot product inaccurate: got %d (%.4f), want ~49152 (0.75)", dst4[0], float64(dst4[0])/float64(evalvm.Scale))
	}
}

func TestCompileHFLlamaBF16MultiHeadGQAAndStreamRoundTrip(t *testing.T) {
	dir := t.TempDir()
	const (
		V      = 32
		D      = 32 // 4 Q heads x 8 head_dim, 2 KV heads x 8 head_dim = 16 KV rows
		KVRows = 16
		I      = 64
	)
	cfg := map[string]any{
		"hidden_size":         D,
		"intermediate_size":   I,
		"num_hidden_layers":   2,
		"num_attention_heads": 4,
		"num_key_value_heads": 2,
		"rope_theta":          100000.0,
		"rms_norm_eps":        1e-5,
		"vocab_size":          V,
		"tie_word_embeddings": true,
	}
	cfgBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfgBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	gen := func(r, c, salt int) []float32 {
		out := make([]float32, r*c)
		for i := 0; i < r; i++ {
			for j := 0; j < c; j++ {
				out[i*c+j] = float32(math.Sin(float64(i*7+j*13+salt)*0.11) * 0.35)
			}
		}
		return out
	}
	ones := make([]float32, D)
	for i := range ones {
		ones[i] = 1.0
	}

	tensors := map[string]struct {
		dtype string
		shape []int
		vals  []float32
	}{
		"model.embed_tokens.weight": {"BF16", []int{V, D}, gen(V, D, 1)},
		"model.norm.weight":         {"F32", []int{D}, ones},
	}
	for l := 0; l < 2; l++ {
		pfx := "model.layers." + string(rune('0'+l))
		tensors[pfx+".input_layernorm.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"F32", []int{D}, ones}
		tensors[pfx+".self_attn.q_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{D, D}, gen(D, D, 10+l)}
		tensors[pfx+".self_attn.k_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{KVRows, D}, gen(KVRows, D, 20+l)}
		tensors[pfx+".self_attn.v_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{KVRows, D}, gen(KVRows, D, 30+l)}
		tensors[pfx+".self_attn.o_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{D, D}, gen(D, D, 40+l)}
		tensors[pfx+".post_attention_layernorm.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"F32", []int{D}, ones}
		tensors[pfx+".mlp.gate_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{I, D}, gen(I, D, 50+l)}
		tensors[pfx+".mlp.up_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{I, D}, gen(I, D, 60+l)}
		tensors[pfx+".mlp.down_proj.weight"] = struct {
			dtype string
			shape []int
			vals  []float32
		}{"BF16", []int{D, I}, gen(D, I, 70+l)}
	}
	writeTestSafetensors(t, filepath.Join(dir, "model.safetensors"), tensors)

	brain, err := CompileHFLlamaToNOE(HFLlamaImportOptions{
		Name:       "Test-BF16-GQA-4H",
		ModelDir:   dir,
		LayerQuant: "q8",
		HeadQuant:  "q4",
		KVCap:      16,
		MaxSeq:     32,
	})
	if err != nil {
		t.Fatalf("CompileHFLlamaToNOE failed: %v", err)
	}

	noePath := filepath.Join(dir, "model.noe")
	if err := SaveBrain(noePath, brain); err != nil {
		t.Fatalf("SaveBrain failed: %v", err)
	}
	loaded, err := LoadBrainWithLimit(noePath, MaxFlagshipBrainFileBytes)
	if err != nil {
		t.Fatalf("LoadBrainWithLimit failed: %v", err)
	}
	if loaded.ArchHash() != brain.ArchHash() || loaded.WeightRoot() != brain.WeightRoot() {
		t.Fatalf("stream SaveBrain/LoadBrainWithLimit hash mismatch")
	}

	exam := &evalvm.Exam{Name: "hf-gqa-exam", Tokens: []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}
	res1, err := evalvm.Evaluate(loaded, exam, evalvm.TierFlagship())
	if err != nil {
		t.Fatalf("Evaluate loaded HF brain failed: %v", err)
	}
	res2, err := evalvm.Evaluate(loaded, exam, evalvm.TierFlagship())
	if err != nil {
		t.Fatalf("repeat Evaluate failed: %v", err)
	}
	if res1.LossInt64 != res2.LossInt64 || res1.TraceRoot != res2.TraceRoot {
		t.Fatalf("non-deterministic evaluation on compiled HF brain")
	}
	t.Logf("Compiled BF16 4-head GQA Llama -> .noe: Loss=%d Gas=%d TraceRoot=%s",
		res1.LossInt64, res1.GasPerToken, res1.TraceRoot.Short())
}
