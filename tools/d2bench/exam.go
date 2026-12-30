package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func sourceCorpus(rev string) ([]byte, error) {
	if len(rev) != 40 {
		return nil, fmt.Errorf("corpus revision must be a full Git SHA")
	}
	if _, err := hex.DecodeString(rev); err != nil {
		return nil, fmt.Errorf("invalid corpus revision: %w", err)
	}
	archive, err := exec.Command("git", "archive", "--format=tar", rev).Output()
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(bytes.NewReader(archive))
	files := make(map[string][]byte)
	var paths []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		spec := strings.HasPrefix(h.Name, "spec/") && strings.Count(h.Name, "/") == 1 && strings.HasSuffix(h.Name, ".md")
		if h.Typeflag != tar.TypeReg || (!spec && !strings.HasSuffix(h.Name, ".go")) {
			continue
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[h.Name] = raw
		paths = append(paths, h.Name)
	}
	sort.Strings(paths)
	var corpus bytes.Buffer
	for _, path := range paths {
		corpus.Write(files[path])
	}
	return corpus.Bytes(), nil
}

func examSizes(exam string) ([]int, error) {
	switch exam {
	case "canary":
		return []int{16 << 10}, nil
	case "full-128":
		return []int{64 << 10, 64 << 10}, nil
	case "full-544":
		return []int{64 << 10, 64 << 10, 64 << 10, 64 << 10, 64 << 10, 64 << 10, 64 << 10, 64 << 10, 32 << 10}, nil
	default:
		return nil, fmt.Errorf("unknown exam %q", exam)
	}
}

func examDocs(corpus []byte, exam string) ([][]byte, error) {
	sizes, err := examSizes(exam)
	if err != nil {
		return nil, err
	}
	docs := make([][]byte, 0, len(sizes))
	for _, size := range sizes {
		if len(corpus) <= size {
			return nil, fmt.Errorf("source corpus too short for %s", exam)
		}
		for !utf8.RuneStart(corpus[size]) {
			size--
		}
		doc := corpus[:size]
		if !utf8.Valid(doc) {
			return nil, fmt.Errorf("invalid UTF-8 in exam document %d", len(docs))
		}
		docs = append(docs, doc)
		corpus = corpus[size:]
	}
	return docs, nil
}

type evalDoc struct {
	SHA256        string   `json:"sha256"`
	Bytes         uint64   `json:"bytes"`
	Tokens        uint64   `json:"tokens"`
	BytesPerToken float64  `json:"bytes_per_token"`
	LossInt64     int64    `json:"loss_int64"`
	TraceRoot     string   `json:"trace_root"`
	SoloSeconds   *float64 `json:"solo_wall_seconds,omitempty"`
	SoloRealtime  *float64 `json:"solo_realtime_seconds,omitempty"`
}

func evaluate(brain *evalvm.Brain, tokenizer, rev, exam string, workers int, docTiming, balance bool) (any, error) {
	gas, err := brain.Validate(limits)
	if err != nil {
		return nil, err
	}
	rawTokenizer, err := os.ReadFile(tokenizer)
	if err != nil {
		return nil, err
	}
	tok, err := evalvm.ParseHFTokenizerJSON(rawTokenizer)
	tokenizerMode := "byte-level"
	if err != nil {
		tok, err = evalvm.ParseHFTokenizerJSONUTF8(rawTokenizer)
		tokenizerMode = "utf8"
		if err != nil {
			return nil, err
		}
	}
	corpus, err := sourceCorpus(rev)
	if err != nil {
		return nil, err
	}
	rawDocs, err := examDocs(corpus, exam)
	if err != nil {
		return nil, err
	}
	docs := make([]evalvm.ExamDocument, len(rawDocs))
	for i, raw := range rawDocs {
		hash := sha256.Sum256(raw)
		doc, err := evalvm.BuildTokenizedExamDocument(ncrypto.Hash(hash), raw, tok, evalvm.DefaultBatchBytes)
		if err != nil {
			return nil, fmt.Errorf("doc %d: %w", i, err)
		}
		docs[i] = doc
	}

	return evaluatePrepared(brain, docs, gas, tokenizerMode, rev, exam, workers, docTiming, balance, time.Now)
}

// Read both clocks at the same boundaries. Sub uses the monotonic
// component, and Round(0) strips it for a system-clock comparison.
func elapsedSeconds(start, end time.Time) (float64, float64) {
	return end.Sub(start).Seconds(), end.Round(0).Sub(start.Round(0)).Seconds()
}

func evaluatePrepared(brain *evalvm.Brain, docs []evalvm.ExamDocument, gas uint64, tokenizerMode, rev, exam string, workers int, docTiming, balance bool, now func() time.Time) (any, error) {
	start := now()
	var err error
	var results []evalvm.DocEvalResult
	var active int
	var groups [2][]int
	if balance && len(docs) > 1 {
		groups, err = documentGroups(docs)
		if err != nil {
			return nil, err
		}
		results, err = evaluateBalanced(brain, docs, groups)
		active = 2
	} else {
		results, active, err = evaluateGroups(brain, docs, workers)
	}
	elapsed, realtime := elapsedSeconds(start, now())
	if err != nil {
		return nil, err
	}
	// A sub-tick run has no measurable throughput. Avoid dividing by
	// zero and returning a result that JSON cannot represent.
	if elapsed <= 0 {
		return nil, fmt.Errorf("group: nonpositive monotonic duration, cannot compute throughput")
	}
	var steps, totalGas, rawBytes uint64
	var lossSum int64
	rows := make([]evalDoc, 0, len(docs))
	roots := make([]ncrypto.Hash, 0, len(docs))
	lens := make([]ncrypto.Hash, 0, len(docs))
	for i, result := range results {
		steps += result.ScoredSteps
		totalGas += result.TotalGas
		rawBytes += result.ScoredBytes
		lossSum += result.TotalMicroNats
		roots = append(roots, result.TraceRoot)
		lens = append(lens, result.StepByteLensHash)
		row := evalDoc{
			SHA256: result.ContentHash.Hex(), Bytes: result.ScoredBytes, Tokens: result.ScoredSteps,
			BytesPerToken: float64(result.ScoredBytes) / float64(result.ScoredSteps),
			LossInt64:     result.LossInt64, TraceRoot: result.TraceRoot.Hex(),
		}
		if docTiming {
			t0 := now()
			solo, err := evalvm.EvaluateDocuments(brain, docs[i:i+1], limits)
			if err != nil {
				return nil, err
			}
			seconds, realSeconds := elapsedSeconds(t0, now())
			if solo.Docs[0].TraceRoot != result.TraceRoot || solo.LossInt64 != result.LossInt64 {
				return nil, fmt.Errorf("document %d changed between grouped and isolated evaluation", i)
			}
			row.SoloSeconds = &seconds
			row.SoloRealtime = &realSeconds
		}
		rows = append(rows, row)
	}
	out := map[string]any{
		"corpus_revision": rev, "exam": exam, "tokenizer_mode": tokenizerMode, "documents": rows,
		"wall_seconds": elapsed, "realtime_seconds": realtime,
		"active_workers": active, "steps": steps, "tokens": steps,
		"tokens_with_bos": steps + uint64(len(docs)), "exam_bytes": rawBytes,
		"bytes_per_token": float64(rawBytes) / float64(steps), "gas_per_token": gas,
		"total_gas": totalGas, "ns_per_gas": elapsed * 1e9 / float64(totalGas),
		"tokens_per_second": float64(steps) / elapsed, "total_micro_nats": lossSum,
		"loss_int64": lossSum / int64(rawBytes), "loss_per_byte_micro_nats": float64(lossSum) / float64(rawBytes),
		"trace_root": evalvm.ComputeMultiDocTraceRoot(roots, lens).Hex(),
	}
	if balance {
		out["balance_by_steps"] = true
		if active == 2 {
			out["worker_documents"] = groups
		}
	}
	return out, nil
}

func evaluateGroups(brain *evalvm.Brain, docs []evalvm.ExamDocument, workers int) ([]evalvm.DocEvalResult, int, error) {
	if workers < 1 || workers > 2 {
		return nil, 0, fmt.Errorf("workers must be 1 or 2")
	}
	if workers == 1 || len(docs) == 1 {
		res, err := evalvm.EvaluateDocuments(brain, docs, limits)
		if err != nil {
			return nil, 1, err
		}
		return res.Docs, 1, nil
	}
	type result struct {
		res *evalvm.MultiDocEvalResult
		err error
	}
	mid := (len(docs) + 1) / 2
	left := make(chan result, 1)
	go func() {
		res, err := evalvm.EvaluateDocuments(brain, docs[:mid], limits)
		left <- result{res, err}
	}()
	right, rightErr := evalvm.EvaluateDocuments(brain, docs[mid:], limits)
	first := <-left
	if first.err != nil {
		return nil, 2, first.err
	}
	if rightErr != nil {
		return nil, 2, rightErr
	}
	return append(first.res.Docs, right.Docs...), 2, nil
}
