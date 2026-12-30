package main

import (
	"fmt"
	"math"
)

// These comparisons flag inconsistent evidence, not a performance verdict.
// Only the canary and full-544 correspond to the F2/F3 examples in
// docs/measurements/D2-EDGE-REFERENCE.md. Never reject a slow but sound run.
func checkClocks(seconds float64, realtime *float64, budget float64, required bool) error {
	if seconds <= 0 {
		return fmt.Errorf("missing or nonpositive monotonic duration")
	}
	if realtime == nil {
		if required {
			return fmt.Errorf("missing realtime duration")
		}
		return nil
	}
	// Flag a one-second clock gap in either direction, or even a smaller
	// discrepancy when the two readings would change a budget comparison.
	if *realtime <= 0 || math.Abs(*realtime-seconds) >= 1 ||
		(budget > 0 && (seconds <= budget) != (*realtime <= budget)) {
		return fmt.Errorf("inconsistent clocks (monotonic %.9fs, realtime %.9fs), check suspend or clock changes and remeasure", seconds, *realtime)
	}
	return nil
}

func (run *verificationRun) checkTiming(required bool) error {
	r := &run.Result
	var budget float64
	switch run.Exam {
	case "canary":
		budget = 675
	case "full-544":
		budget = 21600
	}
	required = required || run.Machine.Role != "developer"
	if err := checkClocks(r.Seconds, r.Realtime, budget, required); err != nil {
		return fmt.Errorf("group: %w", err)
	}
	// The runner always records the separate solo pass for full-544.
	// Unlike the process timer, neither group clock spans that pass.
	solo := r.Docs[0].SoloSeconds != nil || (required && run.Exam == "full-544")
	for i, d := range r.Docs {
		if !solo && d.SoloSeconds == nil && d.SoloRealtime == nil {
			continue
		}
		if !solo || d.SoloSeconds == nil || (r.Realtime == nil) != (d.SoloRealtime == nil) {
			return fmt.Errorf("document %d: inconsistent solo timing coverage", i)
		}
		if err := checkClocks(*d.SoloSeconds, d.SoloRealtime, 0, required); err != nil {
			return fmt.Errorf("document %d: %w", i, err)
		}
	}
	return nil
}
