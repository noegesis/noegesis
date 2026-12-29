package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

const (
	archive    = "../../docs/measurements/d2/developer-"
	conversion = archive + "m1-q8-2048-none-p2-w0-r1.json"
	hashRun    = archive + "m2-q8-2048-none-p1-w0-r1.json"
	chunks     = archive + "m3-q8-2048-chunks-p1-w0-r1.json"
	tensors    = archive + "m3-q8-2048-tensors-p1-w0-r1.json"
	serial     = archive + "m5-q8-2048-full-544-p1-w1-r1.json"
	parallel   = archive + "m5-q8-2048-full-544-p2-w2-r1.json"
)

func editSample(t *testing.T, path string, edit func(*verificationRun)) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run := verificationRun{Profile: "default"}
	if err := json.Unmarshal(raw, &run); err != nil {
		t.Fatal(err)
	}
	edit(&run)
	raw, err = json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "sample.json")
	if err := os.WriteFile(dst, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestD2VerifyHistoricalLayouts(t *testing.T) {
	result, err := verifyRuns([]string{parallel, chunks, tensors, hashRun, conversion, serial})
	if err != nil {
		t.Fatal(err)
	}
	if result.(map[string]int)["groups_checked"] != 5 {
		t.Fatal(result)
	}
	for _, tc := range []struct {
		file   string
		change func(*verificationRun)
	}{
		{hashRun, func(v *verificationRun) { v.Result.WeightRoot = "other" }},
		{chunks, func(v *verificationRun) { v.Result.Inodes-- }},
		{tensors, func(v *verificationRun) { v.Result.ReadBytes-- }},
		{conversion, func(v *verificationRun) { v.Result.Tensors[0].ByteLen = math.MaxUint64 }},
		{conversion, func(v *verificationRun) { v.Profile = "compact" }},
	} {
		changed := editSample(t, tc.file, tc.change)
		if _, err := verifyRuns([]string{changed, conversion}); err == nil {
			t.Errorf("accepted changed %s", tc.file)
		}
	}
}

func TestD2VerifyRejectsInconsistentExam(t *testing.T) {
	for name, change := range map[string]func(*verificationRun){
		"steps":    func(v *verificationRun) { v.Result.Steps-- },
		"gas":      func(v *verificationRun) { v.Result.TotalGas++ },
		"length":   func(v *verificationRun) { v.Result.ExamBytes++ },
		"overflow": func(v *verificationRun) { v.Result.Docs[1].Tokens = math.MaxUint64 },
		"empty":    func(v *verificationRun) { v.Result.Docs = nil },
		"workers":  func(v *verificationRun) { v.Result.Active = 1 },
		"profile":  func(v *verificationRun) { v.Profile = "typo" },
		"exam":     func(v *verificationRun) { v.Exam = "canary" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyRuns([]string{editSample(t, parallel, change)}); err == nil {
				t.Fatal("accepted inconsistent exam")
			}
		})
	}
	// One micro-nat does not change the rounded loss per byte.
	changed := editSample(t, parallel, func(v *verificationRun) { v.Result.TotalLoss++ })
	if _, err := verifyRuns([]string{serial, changed}); err == nil {
		t.Fatal("ignored a change in total loss")
	}
}

func TestD2VerifyProfileAndAssignment(t *testing.T) {
	// Reuse the real document lengths to exercise the schedule independently
	// of VM execution. These temporary records are not benchmark evidence.
	one := editSample(t, serial, func(v *verificationRun) { v.Profile = "compact" })
	two := editSample(t, parallel, func(v *verificationRun) {
		v.Profile = "compact"
		v.Result.Balance = true
		v.Result.Groups = [][]int{{6, 5, 7, 0}, {2, 4, 3, 1, 8}}
	})
	if _, err := verifyRuns([]string{one, two}); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyRuns([]string{one, serial}); err == nil {
		t.Fatal("mixed compact with historical default")
	}
	for _, groups := range [][][]int{nil, {{6, 5, 7, 0}, {2, 4, 3, 1, 0}}, {{0, 1, 2, 3, 4}, {5, 6, 7, 8}}} {
		changed := editSample(t, two, func(v *verificationRun) { v.Result.Groups = groups })
		if _, err := verifyRuns([]string{changed}); err == nil {
			t.Fatalf("accepted assignment %v", groups)
		}
	}
}
