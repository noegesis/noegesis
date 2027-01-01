package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func loadTokenizer(path string) (*evalvm.ByteTokenizer, string, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", "", err
	}
	mode := "byte-level"
	tok, err := evalvm.ParseHFTokenizerJSON(raw)
	if err != nil {
		mode = "utf8"
		tok, err = evalvm.ParseHFTokenizerJSONUTF8(raw)
		if err != nil {
			return nil, "", "", err
		}
	}
	return tok, mode, fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// Each recorded document mean is rounded down. Its unreported remainder
// lies in [0, bytes-1]. Subtract only after bounding each product by the
// remaining total. validateExam has already bounded the sum of byte counts.
func checkLossBounds(docs []evalDoc, total int64) error {
	if total < 0 {
		return fmt.Errorf("negative total loss")
	}
	left := uint64(total)
	var slack uint64
	for i, d := range docs {
		if d.Bytes == 0 || d.LossInt64 < 0 || uint64(d.LossInt64) > left/d.Bytes {
			return fmt.Errorf("document %d loss inconsistent with total", i)
		}
		left -= uint64(d.LossInt64) * d.Bytes
		slack += d.Bytes - 1
	}
	if left > slack {
		return fmt.Errorf("total loss exceeds document rounding bounds")
	}
	return nil
}

// Reconcile the reported leaves against the pinned input. This checks
// aggregation only, without claiming to authenticate any VM execution.
func (run verificationRun) checkTokens(corpus []byte, tok *evalvm.ByteTokenizer, mode, digest string) error {
	r := run.Result
	if run.Model.SHA256["tokenizer.json"] != digest || r.TokenizerMode != mode {
		return fmt.Errorf("tokenizer digest or mode mismatch")
	}
	raw, err := examDocs(corpus, run.Exam)
	if err != nil {
		return err
	}
	if len(raw) != len(r.Docs) || r.TokensWithBOS != r.Tokens+uint64(len(raw)) {
		return fmt.Errorf("inconsistent document or BOS count")
	}
	roots := make([]nc.Hash, len(raw))
	widths := make([]nc.Hash, len(raw))
	for i, b := range raw {
		d := r.Docs[i]
		doc, err := evalvm.BuildTokenizedExamDocument(nc.Hash(sha256.Sum256(b)), b, tok, evalvm.DefaultBatchBytes)
		if err != nil {
			return fmt.Errorf("document %d: %w", i, err)
		}
		if d.Tokens != uint64(len(doc.Tokens)-1) {
			return fmt.Errorf("document %d token count mismatch", i)
		}
		if len(d.TraceRoot) != hex.EncodedLen(len(roots[i])) {
			return fmt.Errorf("document %d invalid trace length", i)
		}
		if _, err := hex.Decode(roots[i][:], []byte(d.TraceRoot)); err != nil || roots[i].Hex() != d.TraceRoot || roots[i].IsZero() {
			return fmt.Errorf("document %d invalid trace", i)
		}
		widths[i] = evalvm.HashStepByteLens(d.Tokens, doc.StepByteLens)
	}
	if evalvm.ComputeMultiDocTraceRoot(roots, widths).Hex() != r.TraceRoot {
		return fmt.Errorf("aggregate trace mismatch")
	}
	return nil
}
