package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/evalvm"
)

func TestD2PairedClockOutput(t *testing.T) {
	brain := syntheticBrain()
	gas, err := brain.Validate(limits)
	if err != nil {
		t.Fatal(err)
	}
	docs := []evalvm.ExamDocument{{Tokens: []uint32{0, 1, 1}}, {Tokens: []uint32{0, 1}}}
	for _, solo := range []bool{false, true} {
		tick := time.Unix(0, 0)
		now := func() time.Time {
			tick = tick.Add(time.Second)
			return tick
		}
		result, err := evaluatePrepared(brain, docs, gas, "test", "fixture", "full-128", 2, solo, true, now)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		v := verificationRun{Exam: "full-128"}
		if err := json.Unmarshal(data, &v.Result); err != nil {
			t.Fatal(err)
		}
		if len(v.Result.Docs) != len(docs) {
			t.Fatal("missing documents")
		}
		for _, d := range v.Result.Docs {
			if (d.SoloRealtime != nil) != solo || (d.SoloSeconds != nil) != solo {
				t.Fatal("unexpected solo timing fields")
			}
		}
		if err := v.checkTiming(true); err != nil {
			t.Fatal(err)
		}
		if v.Result.Seconds != 1 || *v.Result.Realtime != 1 {
			t.Fatal("timing windows differ or include extra work")
		}
	}
}

// A tiny workload can finish between two ticks on Windows. Never return
// a non-finite tokens_per_second value or invent a positive duration.
func TestD2ZeroElapsed(t *testing.T) {
	brain := syntheticBrain()
	gas, err := brain.Validate(limits)
	if err != nil {
		t.Fatal(err)
	}
	docs := []evalvm.ExamDocument{{Tokens: []uint32{0, 1, 1}}}
	frozen := func() time.Time { return time.Unix(10, 0) }
	if _, err := evaluatePrepared(brain, docs, gas, "test", "fixture", "canary", 1, false, false, frozen); err == nil || !strings.Contains(err.Error(), "duration") {
		t.Fatalf("expected a zero-duration error before computing rates, got %v", err)
	}
}

func TestD2ClockDisagreement(t *testing.T) {
	for _, tc := range []struct {
		mono, real, budget float64
		reject             bool
	}{
		{20194.825, 24131.31, 21600, true},
		{675, 675.001, 675, true},
		{21600.001, 21600, 21600, true},
		{23, 22, 0, true},
		{20, 21, 0, true},
		{1, 0, 0, true},
		{-1, 1, 0, true},
		{674.99, 675, 675, false},
		{22000, 22000.01, 21600, false},
	} {
		err := checkClocks(tc.mono, &tc.real, tc.budget, true)
		if (err != nil) != tc.reject {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestD2VerifyPairedTimings(t *testing.T) {
	legacy, err := run([]string{"verify", serial})
	if err != nil || legacy.(map[string]int)["legacy_exams_without_realtime"] != 1 {
		t.Fatalf("legacy record: %v %v", legacy, err)
	}
	if _, err := run([]string{"verify", "-require-realtime", serial}); err == nil {
		t.Fatal("strict resume accepted single-clock sample")
	}
	ref := editSample(t, serial, func(v *verificationRun) { v.Machine.Role = "reference" })
	if _, err := verifyRuns([]string{ref}); err == nil {
		t.Fatal("reference accepted single-clock sample")
	}
	paired := editSample(t, serial, func(v *verificationRun) {
		v.Result.Realtime = &v.Result.Seconds
		for i := range v.Result.Docs {
			d := &v.Result.Docs[i]
			d.SoloRealtime = d.SoloSeconds
		}
	})
	slower := editSample(t, paired, func(v *verificationRun) {
		v.Result.Seconds++
		*v.Result.Realtime += 1
		*v.Result.Docs[0].SoloSeconds += 1
		*v.Result.Docs[0].SoloRealtime += 1
	})
	if _, err := run([]string{"verify", "-require-realtime", paired, slower}); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*verificationRun){
		"missing":  func(v *verificationRun) { v.Result.Seconds = 0 },
		"straddle": func(v *verificationRun) { v.Result.Seconds = 21600; *v.Result.Realtime = 21600.01 },
		"solo gap": func(v *verificationRun) { *v.Result.Docs[1].SoloRealtime += 10 },
		"partial":  func(v *verificationRun) { v.Result.Docs[2].SoloRealtime = nil },
		"removed": func(v *verificationRun) {
			for i := range v.Result.Docs {
				v.Result.Docs[i].SoloRealtime, v.Result.Docs[i].SoloSeconds = nil, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := editSample(t, paired, edit)
			if _, err := run([]string{"verify", "-require-realtime", paired, bad}); err == nil || !strings.Contains(err.Error(), bad) {
				t.Fatalf("no diagnostic identifying the bad sample: %v", err)
			}
		})
	}
}
