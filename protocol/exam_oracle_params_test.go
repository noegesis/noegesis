package protocol

import "testing"

func TestSpec004ExamOracleParamSetHashDeterministic(t *testing.T) {
	p1 := DefaultExamOracleParams()
	p2 := DefaultExamOracleParams()
	h1 := p1.ParamSetHash()
	h2 := p2.ParamSetHash()
	if h1 != h2 || h1.IsZero() {
		t.Fatalf("ParamSetHash not deterministic: %s vs %s", h1.Hex(), h2.Hex())
	}
	// Changing any single *calibrate* parameter must change ParamSetHash.
	p2.TrimBps++
	if p2.ParamSetHash() == h1 {
		t.Fatalf("ParamSetHash did not commit TrimBps change")
	}
}
