package evalvm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func makeDemoBPETokenizer(t *testing.T) *ByteTokenizer {
	t.Helper()
	// 0 = BOS, 1..256 = lossless 256 byte fallback, 257..261 = multi-byte subwords
	vocab := make([][]byte, 262)
	vocab[0] = nil // BOS
	for b := 0; b < 256; b++ {
		vocab[1+b] = []byte{byte(b)}
	}
	vocab[257] = []byte("Noegesis")
	vocab[258] = []byte("Proof of ")
	vocab[259] = []byte("Intelligence")
	vocab[260] = []byte("deterministic")
	vocab[261] = []byte(" the ")

	tok, err := NewByteTokenizer(vocab, 0)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestByteTokenizerLosslessAndAppleToApplesScoring(t *testing.T) {
	tok := makeDemoBPETokenizer(t)
	raw := []byte("Noegesis: Proof of Intelligence uses deterministic verification!")

	enc := tok.EncodeGreedyLongest(raw)
	if len(enc) >= len(raw) {
		t.Fatalf("expected BPE encoder to compress %d bytes into fewer tokens, got %d", len(raw), len(enc))
	}
	dec, err := tok.Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, raw) {
		t.Fatalf("lossless round-trip failed: got %q, want %q", dec, raw)
	}

	// Build two competing brains on the EXACT same raw byte stream:
	// 1. Native 256-byte uniform brain (Loss = ln(256) ~= 5,545,166 micro-nats/byte)
	nativeUniform := &Brain{
		Name: "native-256-uniform",
		Program: &Program{
			VocabSize:    256,
			RegisterDims: []uint32{256},
			OutputReg:    0,
			Instructions: []Instruction{{Op: OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{{Rows: 1, Cols: 256, Format: TensorFormatDenseQ16, Values: make([]int32, 256)}},
		},
	}

	// 2. 262-vocab BPE brain that strongly favors the multi-byte tokens 257..260!
	bpeBias := make([]int32, 262)
	for _, id := range []int{257, 258, 259, 260} {
		bpeBias[id] = 4 * Scale // high probability on domain subwords
	}
	bpeBrain := &Brain{
		Name: "bpe-262-domain",
		Program: &Program{
			VocabSize:    262,
			RegisterDims: []uint32{262},
			OutputReg:    0,
			Instructions: []Instruction{{Op: OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{{Rows: 1, Cols: 262, Format: TensorFormatDenseQ16, Values: bpeBias}},
		},
	}

	rNative, err := EvaluateRawBytes(nativeUniform, nil, raw, TierDesktop())
	if err != nil {
		t.Fatal(err)
	}
	rBPE, err := EvaluateRawBytes(bpeBrain, tok, raw, TierDesktop())
	if err != nil {
		t.Fatal(err)
	}

	// Because BPE compresses 64 bytes into 26 tokens with confident multi-byte predictions,
	// its universal LossPerByteMicroNats MUST beat the native uniform baseline dramatically!
	if rBPE.LossPerByteMicroNats >= rNative.LossPerByteMicroNats {
		t.Fatalf("expected BPE brain (%d μnat/B) to beat native uniform (%d μnat/B)",
			rBPE.LossPerByteMicroNats, rNative.LossPerByteMicroNats)
	}
	t.Logf("ZERO-TOKENIZER-LOCK-IN FAIR SCORE: Native256=%d μnat/B (%d toks) vs BPE262=%d μnat/B (%d toks) on %d raw bytes",
		rNative.LossPerByteMicroNats, rNative.EncodedTokens,
		rBPE.LossPerByteMicroNats, rBPE.EncodedTokens, len(raw))
}

func TestParseHFTokenizerJSON(t *testing.T) {
	// Construct a standard HuggingFace SentencePiece tokenizer.json with <s>, <0x00>..<0xFF>, and '▁' words
	vocab := map[string]int{
		"<unk>": 0,
		"<s>":   1,
		"</s>":  2,
	}
	for b := 0; b < 256; b++ {
		vocab[fmt.Sprintf("<0x%02X>", b)] = 3 + b
	}
	vocab["\u2581Proof"] = 259
	vocab["\u2581of"] = 260
	vocab["\u2581Intelligence"] = 261

	doc := map[string]any{
		"model": map[string]any{"vocab": vocab},
	}
	rawJSON, _ := json.Marshal(doc)

	tok, err := ParseHFTokenizerJSON(rawJSON)
	if err != nil {
		t.Fatalf("ParseHFTokenizerJSON failed: %v", err)
	}
	if tok.BOS != 1 {
		t.Fatalf("expected BOS=1, got %d", tok.BOS)
	}

	sample := []byte(" Proof of Intelligence 智生")
	enc := tok.EncodeGreedyLongest(sample)
	dec, err := tok.Decode(enc)
	if err != nil || !bytes.Equal(dec, sample) {
		t.Fatalf("HF tokenizer lossless round-trip failed on UTF-8+CJK: got %q, want %q", dec, sample)
	}

	// Missing a single-byte fallback must be rejected as invalid/lossy
	delete(vocab, "<0xFF>")
	badJSON, _ := json.Marshal(doc)
	if _, err := ParseHFTokenizerJSON(badJSON); !errors.Is(err, ErrInvalidTokenizer) {
		t.Fatalf("expected ErrInvalidTokenizer when byte fallback 0xFF is missing, got %v", err)
	}
}

func TestParseHFTokenizerJSONByteLevel(t *testing.T) {
	// Construct a GPT-2 / SmolLM2 / Qwen2 ByteLevel BPE tokenizer.json covering all 256 bytes
	u2b := gpt2ByteLevelUnicodeToByte()
	b2u := make(map[byte]rune, 256)
	for r, b := range u2b {
		b2u[b] = r
	}
	encodeBL := func(raw []byte) string {
		rs := make([]rune, len(raw))
		for i, b := range raw {
			rs[i] = b2u[b]
		}
		return string(rs)
	}

	vocab := map[string]int{
		"<|endoftext|>": 0,
	}
	for b := 0; b < 256; b++ {
		vocab[string(b2u[byte(b)])] = 1 + b
	}
	vocab[encodeBL([]byte(" Noegesis"))] = 257
	vocab[encodeBL([]byte("\nProof"))] = 258
	vocab[encodeBL([]byte("智生"))] = 259

	doc := map[string]any{
		"model":   map[string]any{"vocab": vocab},
		"decoder": map[string]any{"type": "ByteLevel"},
		"added_tokens": []map[string]any{
			{"id": 0, "content": "<|endoftext|>", "special": true},
		},
	}
	rawJSON, _ := json.Marshal(doc)

	tok, err := ParseHFTokenizerJSON(rawJSON)
	if err != nil {
		t.Fatalf("ParseHFTokenizerJSON ByteLevel failed: %v", err)
	}
	if tok.BOS != 0 {
		t.Fatalf("expected BOS=0, got %d", tok.BOS)
	}

	sample := []byte(" Noegesis\nProof 智生\x00\xff\t!")
	enc := tok.EncodeGreedyLongest(sample)
	if len(enc) >= len(sample) {
		t.Fatalf("expected ByteLevel BPE compression, got %d tokens for %d bytes", len(enc), len(sample))
	}
	dec, err := tok.Decode(enc)
	if err != nil || !bytes.Equal(dec, sample) {
		t.Fatalf("ByteLevel lossless round-trip failed: got %x, want %x", dec, sample)
	}
}
