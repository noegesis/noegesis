package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"reflect"
	"slices"
	"unicode/utf8"

	"github.com/noegesis/noegesis/evalvm"
)

// Execution details can differ between modes even when the score and trace agree.
type schedule struct {
	Active  int     `json:"active_workers"`
	Balance bool    `json:"balance_by_steps"`
	Groups  [][]int `json:"worker_documents"`
}

type verificationRun struct {
	Machine      runMachine `json:"machine"`
	Procs        int        `json:"gomaxprocs"`
	Trial        int        `json:"trial"`
	Profile      string     `json:"profile"`
	Workers      int        `json:"workers"`
	Exam         string     `json:"exam"`
	Measurement  string     `json:"measurement"`
	Quantization string     `json:"quantization"`
	KV           int        `json:"kv_cap"`
	HeadBefore   string     `json:"head_before"`
	HeadAfter    string     `json:"head_after"`
	Model        struct {
		Revision string            `json:"revision"`
		SHA256   map[string]string `json:"sha256"`
	} `json:"model"`
	Result struct {
		schedule
		Seconds        float64     `json:"wall_seconds"`
		Realtime       *float64    `json:"realtime_seconds,omitempty"`
		Steps          uint64      `json:"steps"`
		Tokens         uint64      `json:"tokens"`
		TokensWithBOS  uint64      `json:"tokens_with_bos"`
		TokenizerMode  string      `json:"tokenizer_mode"`
		ExamBytes      uint64      `json:"exam_bytes"`
		TotalGas       uint64      `json:"total_gas"`
		TotalLoss      int64       `json:"total_micro_nats"`
		Layout         string      `json:"layout"`
		ReadBytes      uint64      `json:"read_bytes"`
		Inodes         uint64      `json:"inodes_including_directories"`
		Exam           string      `json:"exam"`
		CorpusRevision string      `json:"corpus_revision"`
		TraceRoot      string      `json:"trace_root"`
		LossInt64      int64       `json:"loss_int64"`
		Docs           []evalDoc   `json:"documents"`
		WeightRoot     string      `json:"weight_root_v2"`
		WeightBytes    uint64      `json:"weight_bytes"`
		NoeBytes       uint64      `json:"noe_bytes"`
		RegisterBytes  uint64      `json:"register_bytes"`
		GasPerToken    uint64      `json:"gas_per_token"`
		ProgramOps     int         `json:"program_ops"`
		Tensors        []tensorRow `json:"tensors"`
	} `json:"result"`
}

// Validate each run before comparing it with other trials. Never allocate a
// token slice using a count supplied by a measurement file.
func (run *verificationRun) validate() error {
	r := &run.Result
	compact := run.Profile == "compact"
	if !compact && run.Profile != "default" {
		return fmt.Errorf("unknown profile %q", run.Profile)
	}
	switch run.Measurement {
	case "m1", "m2":
		if run.Exam != "none" || r.WeightBytes == 0 || r.WeightRoot == "" {
			return fmt.Errorf("missing weight measurement")
		}
		if run.Measurement == "m1" {
			dense := false
			var size uint64
			for _, tensor := range r.Tensors {
				if tensor.ByteLen == 0 || tensor.ByteLen > r.WeightBytes-size {
					return fmt.Errorf("invalid tensor byte count")
				}
				size += tensor.ByteLen
				dense = dense || tensor.Use == "dense_matvec"
			}
			if size != r.WeightBytes || compact != dense {
				return fmt.Errorf("tensor layout does not match profile")
			}
		}
		return nil
	case "m3":
		if r.Layout != run.Exam || (r.Layout != "chunks" && r.Layout != "tensors") || r.ReadBytes == 0 || r.Inodes == 0 {
			return fmt.Errorf("invalid disk measurement")
		}
		return nil
	case "m5":
		return run.validateExam()
	default:
		return fmt.Errorf("unknown measurement %q", run.Measurement)
	}
}

func (run *verificationRun) validateExam() error {
	r := &run.Result
	sizes, err := examSizes(run.Exam)
	if err != nil || r.Exam != run.Exam || r.TraceRoot == "" || r.CorpusRevision == "" {
		return fmt.Errorf("incomplete exam result")
	}
	if len(r.Docs) != len(sizes) {
		return fmt.Errorf("%s requires %d documents, got %d", run.Exam, len(sizes), len(r.Docs))
	}
	var steps, bytes uint64
	counts := make([]int64, len(r.Docs))
	for i, d := range r.Docs {
		// examDocs only backs up to the start of a UTF-8 code point.
		limit := uint64(sizes[i])
		if d.Tokens == 0 || d.Tokens > math.MaxInt64-steps || d.Bytes > limit || limit-d.Bytes >= utf8.UTFMax {
			return fmt.Errorf("invalid document %d size", i)
		}
		steps += d.Tokens
		bytes += d.Bytes
		counts[i] = int64(d.Tokens)
	}
	if r.Steps != steps || r.Tokens != steps || r.ExamBytes != bytes || r.GasPerToken == 0 ||
		r.TotalGas%steps != 0 || r.TotalGas/steps != r.GasPerToken || r.TotalLoss < 0 || r.TotalLoss/int64(bytes) != r.LossInt64 {
		return fmt.Errorf("inconsistent exam totals")
	}
	if err := checkLossBounds(r.Docs, r.TotalLoss); err != nil {
		return err
	}
	if run.Workers < 1 || run.Workers > 2 || r.Active != min(run.Workers, len(r.Docs)) || r.Balance != (run.Profile == "compact" && r.Active == 2) {
		return fmt.Errorf("worker settings do not match profile")
	}
	if r.Balance {
		want := groupsBySteps(counts)
		if !reflect.DeepEqual(r.Groups, want[:]) {
			return fmt.Errorf("unexpected worker assignment")
		}
	} else if r.Groups != nil {
		return fmt.Errorf("unexpected worker groups")
	}
	return nil
}

// A partial run may have no conversion sample. If one is present, use it
// to cross-check hashes, bytes and file counts independently of input order.
func checkLayouts(first map[string]verificationRun) error {
	for _, key := range slices.Sorted(maps.Keys(first)) {
		run := first[key]
		m, ok := first[fmt.Sprintf("m1/%s/%d/none", run.Quantization, run.KV)]
		if !ok {
			continue
		}
		r := run.Result
		switch run.Measurement {
		case "m2":
			if m.Result.WeightBytes != r.WeightBytes || m.Result.WeightRoot != r.WeightRoot {
				return fmt.Errorf("%s: hash sample disagrees with conversion", key)
			}
		case "m3":
			inodes := uint64(1 + len(m.Result.Tensors))
			if r.Layout == "chunks" {
				for _, t := range m.Result.Tensors {
					inodes += 1 + (t.ByteLen-1)/evalvm.WeightChunkBytes
				}
			}
			if r.ReadBytes != m.Result.WeightBytes || r.Inodes != inodes {
				return fmt.Errorf("%s: disk layout disagrees with conversion", key)
			}
		case "m5":
			if r.GasPerToken != m.Result.GasPerToken {
				return fmt.Errorf("%s: exam gas disagrees with conversion", key)
			}
		}
	}
	return nil
}

// Use only the revision supplied by the operator, never a Git object
// selected by a measurement file. validateExam checks the document count.
func (run *verificationRun) checkCorpus(rev string, corpus []byte) error {
	if run.Result.CorpusRevision != rev {
		return fmt.Errorf("expected corpus revision %s", rev)
	}
	docs, err := examDocs(corpus, run.Exam)
	if err != nil {
		return err
	}
	for i, raw := range docs {
		d := run.Result.Docs[i]
		if d.Bytes != uint64(len(raw)) || d.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return fmt.Errorf("document %d does not match corpus %s", i, rev)
		}
	}
	return nil
}

func verifyRuns(paths []string) (any, error) {
	return verifyWithTokenizer(paths, false, "", "", false)
}

func verifyWithTokenizer(paths []string, requireRealtime bool, rev, tokenizer string, full bool) (any, error) {
	var set full544Set
	if full {
		if len(paths) != 3 || tokenizer == "" || rev == "" {
			return nil, fmt.Errorf("-require-full544 needs exactly three records, -corpus-rev and -tokenizer")
		}
		requireRealtime = true
	}
	if tokenizer != "" && rev == "" {
		return nil, fmt.Errorf("-tokenizer requires -corpus-rev for verification")
	}
	var tok *evalvm.ByteTokenizer
	var mode, digest string
	if len(paths) == 0 {
		return nil, fmt.Errorf("verify requires raw run JSON paths")
	}
	first := make(map[string]verificationRun)
	origins := make(map[string]string)
	var corpus []byte
	var profile string
	var legacyExams int
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		run := verificationRun{Profile: "default"} // Historical records predate profiles.
		if err := json.Unmarshal(raw, &run); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if run.HeadBefore == "" || run.HeadBefore != run.HeadAfter {
			return nil, fmt.Errorf("%s: inconsistent HEAD", path)
		}
		if err := run.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if full {
			if err := set.add(&run); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		if run.Measurement == "m5" {
			if rev != "" {
				if corpus == nil {
					corpus, err = sourceCorpus(rev)
					if err != nil {
						return nil, fmt.Errorf("%s: load corpus %s: %w", path, rev, err)
					}
				}
				if err := run.checkCorpus(rev, corpus); err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
			}
			if tokenizer != "" {
				if tok == nil {
					tok, mode, digest, err = loadTokenizer(tokenizer)
					if err != nil {
						return nil, err
					}
				}
				if err := run.checkTokens(corpus, tok, mode, digest); err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
			}
			if err := run.checkTiming(requireRealtime); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if run.Result.Realtime == nil {
				legacyExams++
			}
		}
		if profile != "" && profile != run.Profile {
			return nil, fmt.Errorf("%s: verify default and compact profiles separately", path)
		}
		profile = run.Profile
		// The validated worker plan and durations can vary between trials.
		run.Result.schedule = schedule{}
		run.Result.Seconds, run.Result.Realtime = 0, nil
		for index := range run.Result.Docs {
			run.Result.Docs[index].SoloSeconds = nil
			run.Result.Docs[index].SoloRealtime = nil
		}
		key := fmt.Sprintf("%s/%s/%d/%s", run.Measurement, run.Quantization, run.KV, run.Exam)
		if previous, ok := first[key]; ok && (!reflect.DeepEqual(run.Result, previous.Result) || !reflect.DeepEqual(run.Model, previous.Model)) {
			return nil, fmt.Errorf("determinism mismatch: %s and %s", origins[key], path)
		}
		first[key], origins[key] = run, path
	}
	if err := checkLayouts(first); err != nil {
		return nil, err
	}
	summary := map[string]int{"files_checked": len(paths), "groups_checked": len(first), "legacy_exams_without_realtime": legacyExams}
	if full {
		summary["full544_modes_checked"] = len(set.seen)
	}
	return summary, nil
}
