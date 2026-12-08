package evalvm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type spec001VectorFile struct {
	ExpQ16 []struct {
		Input  int64 `json:"input"`
		Output int32 `json:"output"`
	} `json:"exp_q16"`
	LnQ16 []struct {
		Input  int64 `json:"input"`
		Output int64 `json:"output"`
	} `json:"ln_q16"`
	CrossEntropy []struct {
		Logits []int32 `json:"logits"`
		Target uint32  `json:"target"`
		Output int64   `json:"output"`
	} `json:"cross_entropy_micro_nats"`
}

func TestSpec001FixedPointGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "golden_vectors.json"))
	if err != nil {
		t.Fatalf("read golden_vectors.json: %v", err)
	}
	var vf spec001VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal golden_vectors.json: %v", err)
	}
	if len(vf.ExpQ16) == 0 || len(vf.LnQ16) == 0 || len(vf.CrossEntropy) == 0 {
		t.Fatalf("missing SPEC-001 fixed-point vectors")
	}
	for _, tc := range vf.ExpQ16 {
		if got := ExpQ16(tc.Input); got != tc.Output {
			t.Fatalf("ExpQ16(%d) = %d, want %d", tc.Input, got, tc.Output)
		}
	}
	for _, tc := range vf.LnQ16 {
		got, err := LnQ16(tc.Input)
		if err != nil {
			t.Fatalf("LnQ16(%d) unexpected err: %v", tc.Input, err)
		}
		if got != tc.Output {
			t.Fatalf("LnQ16(%d) = %d, want %d", tc.Input, got, tc.Output)
		}
	}
	for _, tc := range vf.CrossEntropy {
		got, err := CrossEntropyMicroNats(tc.Logits, tc.Target)
		if err != nil {
			t.Fatalf("CrossEntropyMicroNats(%v, %d) unexpected err: %v", tc.Logits, tc.Target, err)
		}
		if got != tc.Output {
			t.Fatalf("CrossEntropyMicroNats(%v, %d) = %d, want %d", tc.Logits, tc.Target, got, tc.Output)
		}
	}
}

type spec002VectorFile struct {
	BDot32 struct {
		XQ16Value          int32 `json:"x_q16_value"`
		ExpectedXScaleQ16  int32 `json:"expected_x_scale_q16"`
		ExpectedXQValue    int8  `json:"expected_xq_value"`
		Q8WScaleQ16        int32 `json:"q8_w_scale_q16"`
		Q8WValue           int8  `json:"q8_w_value"`
		ExpectedQ8OutQ16   int32 `json:"expected_q8_out_q16"`
		Q4WScaleQ16        int32 `json:"q4_w_scale_q16"`
		Q4WValue           int8  `json:"q4_w_value"`
		ExpectedQ4OutQ16   int32 `json:"expected_q4_out_q16"`
	} `json:"bdot32_unit_ones"`
	Tokenizer struct {
		ExtraTokens    []string `json:"extra_tokens"`
		BOSID          uint32   `json:"bos_id"`
		ExpectedHash   string   `json:"expected_hash"`
		SampleText     string   `json:"sample_text"`
		ExpectedTokens []uint32 `json:"expected_tokens"`
	} `json:"byte_tokenizer"`
}

func TestSpec002GoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "spec002_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read spec002_golden_vectors.json: %v", err)
	}
	var vf spec002VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal spec002_golden_vectors.json: %v", err)
	}

	x := make([]int32, BlockSize32)
	for i := range x {
		x[i] = vf.BDot32.XQ16Value
	}
	qx := QuantizeActivationBlockQ8(x)
	if qx.ScaleQ16 != vf.BDot32.ExpectedXScaleQ16 || qx.Weights[0] != vf.BDot32.ExpectedXQValue {
		t.Fatalf("QuantizeActivationBlockQ8 mismatch: got (scale=%d, q=%d), want (%d, %d)",
			qx.ScaleQ16, qx.Weights[0], vf.BDot32.ExpectedXScaleQ16, vf.BDot32.ExpectedXQValue)
	}

	var w8 Q8Block32
	w8.ScaleQ16 = vf.BDot32.Q8WScaleQ16
	for i := range w8.Weights {
		w8.Weights[i] = vf.BDot32.Q8WValue
	}
	gotQ8, err := BDot32Q8([]Q8Block32{w8}, x)
	if err != nil || gotQ8 != vf.BDot32.ExpectedQ8OutQ16 {
		t.Fatalf("BDot32Q8 = %d (err=%v), want %d", gotQ8, err, vf.BDot32.ExpectedQ8OutQ16)
	}

	var q4Vals [BlockSize32]int8
	for i := range q4Vals {
		q4Vals[i] = vf.BDot32.Q4WValue
	}
	w4 := PackQ4Block32(vf.BDot32.Q4WScaleQ16, q4Vals)
	gotQ4, err := BDot32Q4([]Q4Block32{w4}, x)
	if err != nil || gotQ4 != vf.BDot32.ExpectedQ4OutQ16 {
		t.Fatalf("BDot32Q4 = %d (err=%v), want %d", gotQ4, err, vf.BDot32.ExpectedQ4OutQ16)
	}

	vocab := make([][]byte, 256+len(vf.Tokenizer.ExtraTokens))
	for b := 0; b < 256; b++ {
		vocab[b] = []byte{byte(b)}
	}
	for i, s := range vf.Tokenizer.ExtraTokens {
		vocab[256+i] = []byte(s)
	}
	bt, err := NewByteTokenizer(vocab, vf.Tokenizer.BOSID)
	if err != nil {
		t.Fatalf("NewByteTokenizer: %v", err)
	}
	if got := bt.Hash().Hex(); got != vf.Tokenizer.ExpectedHash {
		t.Fatalf("ByteTokenizer.Hash() = %s, want %s", got, vf.Tokenizer.ExpectedHash)
	}
	enc := bt.EncodeGreedyLongest([]byte(vf.Tokenizer.SampleText))
	if len(enc) != len(vf.Tokenizer.ExpectedTokens) {
		t.Fatalf("EncodeGreedyLongest len = %d (%v), want %d (%v)", len(enc), enc, len(vf.Tokenizer.ExpectedTokens), vf.Tokenizer.ExpectedTokens)
	}
	for i := range enc {
		if enc[i] != vf.Tokenizer.ExpectedTokens[i] {
			t.Fatalf("EncodeGreedyLongest[%d] = %d, want %d", i, enc[i], vf.Tokenizer.ExpectedTokens[i])
		}
	}
}
