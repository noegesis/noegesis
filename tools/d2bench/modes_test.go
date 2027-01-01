package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFull544DeclaredModes(t *testing.T) {
	raw, err := os.ReadFile(serial)
	if err != nil {
		t.Fatal(err)
	}
	var one verificationRun
	if err := json.Unmarshal(raw, &one); err != nil {
		t.Fatal(err)
	}
	two, both := one, one
	two.Procs = 2
	both.Procs, both.Workers = 2, 2
	var ok full544Set
	for _, v := range []verificationRun{both, one, two} {
		if err := ok.add(&v); err != nil {
			t.Fatal(err)
		}
	}
	if len(ok.seen) != 3 {
		t.Fatal("incomplete set")
	}
	for name, edit := range map[string]func(*verificationRun){
		"duplicate":        func(v *verificationRun) { v.Procs = 1 },
		"other host":       func(v *verificationRun) { v.Machine.ID += "x" },
		"missing identity": func(v *verificationRun) { v.Machine.Kernel = "" },
		"role":             func(v *verificationRun) { v.Machine.Role = "reference" },
		"head":             func(v *verificationRun) { v.HeadBefore = strings.Repeat("1", 40); v.HeadAfter = v.HeadBefore },
		"trial":            func(v *verificationRun) { v.Trial = 2 },
		"other format":     func(v *verificationRun) { v.Profile = "compact" },
		"other quant":      func(v *verificationRun) { v.Quantization = "q4" },
		"other context":    func(v *verificationRun) { v.KV = 512 },
		"unsupported":      func(v *verificationRun) { v.Procs = 3 },
		"reversed":         func(v *verificationRun) { v.Procs, v.Workers = 1, 2 },
		"wrong exam":       func(v *verificationRun) { v.Exam = "full-128" },
	} {
		t.Run(name, func(t *testing.T) {
			var set full544Set
			if err := set.add(&one); err != nil {
				t.Fatal(err)
			}
			v := two
			edit(&v)
			if set.add(&v) == nil {
				t.Fatal("accepted mismatched record")
			}
		})
	}
	for _, args := range [][]string{{serial, parallel}, {serial, serial, serial}, {serial, parallel, serial, parallel}} {
		if _, err := run(append([]string{"verify", "-require-full544"}, args...)); err == nil || !strings.Contains(err.Error(), "three records") {
			t.Fatalf("incomplete input: %v", err)
		}
	}
}
