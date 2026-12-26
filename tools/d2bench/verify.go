package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
)

type verificationRun struct {
	Measurement  string `json:"measurement"`
	Quantization string `json:"quantization"`
	KV           int    `json:"kv_cap"`
	HeadBefore   string `json:"head_before"`
	HeadAfter    string `json:"head_after"`
	Model        struct {
		Revision string            `json:"revision"`
		SHA256   map[string]string `json:"sha256"`
	} `json:"model"`
	Result struct {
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

func verifyRuns(paths []string) (any, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("verify requires raw run JSON paths")
	}
	first := make(map[string]verificationRun)
	origins := make(map[string]string)
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var run verificationRun
		if err := json.Unmarshal(raw, &run); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if run.HeadBefore == "" || run.HeadBefore != run.HeadAfter {
			return nil, fmt.Errorf("%s: inconsistent HEAD", path)
		}
		for index := range run.Result.Docs {
			run.Result.Docs[index].SoloSeconds = nil
		}
		key := fmt.Sprintf("%s/%s/%d/%s", run.Measurement, run.Quantization, run.KV, run.Result.Exam)
		if previous, ok := first[key]; ok && (!reflect.DeepEqual(run.Result, previous.Result) || !reflect.DeepEqual(run.Model, previous.Model)) {
			return nil, fmt.Errorf("determinism mismatch: %s and %s", origins[key], path)
		}
		first[key], origins[key] = run, path
	}
	return map[string]int{"files_checked": len(paths), "groups_checked": len(first)}, nil
}
