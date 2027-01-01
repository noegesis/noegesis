package main

import (
	"bytes"
	"math"
	"slices"
	"strings"
	"testing"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func TestMeasurementLossRounding(t *testing.T) {
	// floor(8..11 / 4)=2, floor(9..11 / 3)=3.
	docs := []evalDoc{{Bytes: 4, LossInt64: 2}, {Bytes: 3, LossInt64: 3}}
	for total := int64(16); total <= 23; total++ {
		if (checkLossBounds(docs, total) == nil) != (total >= 17 && total <= 22) {
			t.Fatal(total)
		}
	}
	for _, d := range []evalDoc{{Bytes: 3, LossInt64: -1}, {Bytes: 4, LossInt64: math.MaxInt64}, {Bytes: 0}} {
		if checkLossBounds([]evalDoc{d}, math.MaxInt64) == nil {
			t.Fatal(d)
		}
	}
}

func TestMeasurementTokenEvidence(t *testing.T) {
	vocab := make([][]byte, 258)
	for i := range 256 {
		vocab[i+1] = []byte{byte(i)}
	}
	vocab[257] = []byte("ab")
	tok, err := evalvm.NewByteTokenizer(vocab, 0)
	if err != nil {
		t.Fatal(err)
	}
	corpus := append(bytes.Repeat([]byte("ab"), 32768), bytes.Repeat([]byte("a"), 65537)...)
	roots := []nc.Hash{{1}, {2}}
	lens := []nc.Hash{evalvm.HashStepByteLens(32768, slices.Repeat([]uint64{2}, 32768)), evalvm.HashStepByteLens(65536, nil)}
	var sample verificationRun
	sample.Exam = "full-128"
	sample.Model.SHA256 = map[string]string{"tokenizer.json": "test"}
	sample.Result.TokenizerMode = "byte-level"
	sample.Result.Tokens = 32768 + 65536
	sample.Result.TokensWithBOS = sample.Result.Tokens + 2
	sample.Result.Docs = []evalDoc{{Tokens: 32768, TraceRoot: roots[0].Hex()}, {Tokens: 65536, TraceRoot: roots[1].Hex()}}
	sample.Result.TraceRoot = evalvm.ComputeMultiDocTraceRoot(roots, lens).Hex()
	check := func(v verificationRun) error { return v.checkTokens(corpus, tok, "byte-level", "test") }
	if err := check(sample); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*verificationRun){
		"tokens":  func(v *verificationRun) { v.Result.Docs[0].Tokens++; v.Result.Docs[1].Tokens-- },
		"bos":     func(v *verificationRun) { v.Result.TokensWithBOS-- },
		"digest":  func(v *verificationRun) { v.Model.SHA256 = nil },
		"mode":    func(v *verificationRun) { v.Result.TokenizerMode = "utf8" },
		"short":   func(v *verificationRun) { v.Result.Docs[0].TraceRoot = "01" },
		"invalid": func(v *verificationRun) { v.Result.Docs[0].TraceRoot = strings.Repeat("xx", 32) },
		"zero":    func(v *verificationRun) { v.Result.Docs[0].TraceRoot = strings.Repeat("0", 64) },
		"order": func(v *verificationRun) {
			v.Result.Docs[0].TraceRoot = roots[1].Hex()
			v.Result.Docs[1].TraceRoot = roots[0].Hex()
		},
		"aggregate": func(v *verificationRun) { v.Result.TraceRoot = roots[0].Hex() },
		"wrong-width": func(v *verificationRun) {
			v.Result.TraceRoot = evalvm.ComputeMultiDocTraceRoot(roots, []nc.Hash{evalvm.HashStepByteLens(32768, nil), lens[1]}).Hex()
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := sample
			v.Result.Docs = slices.Clone(sample.Result.Docs)
			edit(&v)
			if check(v) == nil {
				t.Fatal("accepted inconsistent token record")
			}
		})
	}
	if _, err := run([]string{"verify", "-tokenizer", "fixture", serial}); err == nil || !strings.Contains(err.Error(), "-corpus-rev") {
		t.Fatal(err)
	}
}
