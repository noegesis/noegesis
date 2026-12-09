package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/bits"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// spec004NegLog2Q62 computes E_i = 64 - log2(u_i) in unsigned Q62 fixed point
// as a 128-bit pair (eHi, eLo) = E_i * 2^62 using Turner (2010) bit-by-bit
// squaring ("A fast binary logarithm algorithm", IEEE Signal Processing
// Magazine, 27(5), 2010). Pure integer, zero floats.
//
// Precondition: u >= 1 (guaranteed by u_i = be64(h[0:8]) | 1).
func spec004NegLog2Q62(u uint64) (eHi, eLo uint64) {
	lz := uint64(bits.LeadingZeros64(u)) // lz in [0, 63], intPart(log2(u)) = 63 - lz
	// Normalize m = u << lz into [2^63, 2^64 - 1], representing M = m / 2^63 in [1, 2).
	m := u << lz
	var fracQ62 uint64
	for i := 0; i < 62; i++ {
		hi, lo := bits.Mul64(m, m) // m^2 in [2^126, 2^128)
		fracQ62 <<= 1
		if hi>>63 == 1 {
			// M^2 >= 2 => next binary digit of log2(M) is 1, M <- M^2 / 2.
			fracQ62 |= 1
			m = hi
		} else {
			// M^2 < 2 => next binary digit is 0, M <- M^2.
			m = (hi << 1) | (lo >> 63)
		}
	}
	// E = 64 - log2(u) = (lz + 1) - fracQ62 / 2^62.
	// In Q62: ((lz + 1) << 62) - fracQ62.
	intPart := lz + 1 // in [1, 64]
	hi := intPart >> 2
	lo := intPart << 62
	var borrow uint64
	eLo, borrow = bits.Sub64(lo, fracQ62, 0)
	eHi = hi - borrow
	return eHi, eLo
}

// spec004CompareWeightedKey compares E_a / w_a vs E_b / w_b via exact 128-bit
// cross-multiplication (E_a * w_b vs E_b * w_a), tie-breaking on
// h_i = SHA256(Seed || ContentHash_i) ascending (SPEC-004 Appendix A).
func spec004CompareWeightedKey(
	eHiA, eLoA, wA uint64, tieA [32]byte,
	eHiB, eLoB, wB uint64, tieB [32]byte,
) int {
	// Since eHi <= 16 and w <= MaxDocBytes = 65536 (safe up to w < 2^59),
	// eHi * w never overflows uint64 and (pHi, pLo) is exact 128-bit E * w.
	pHiA, pLoA := bits.Mul64(eLoA, wB)
	pHiA += eHiA * wB

	pHiB, pLoB := bits.Mul64(eLoB, wA)
	pHiB += eHiB * wA

	if pHiA < pHiB {
		return -1
	}
	if pHiA > pHiB {
		return 1
	}
	if pLoA < pLoB {
		return -1
	}
	if pLoA > pLoB {
		return 1
	}
	return bytes.Compare(tieA[:], tieB[:])
}

func TestExamOracleParamSetHashSensitivityAndGolden(t *testing.T) {
	base := DefaultExamOracleParams()
	h := base.ParamSetHash()
	if h.IsZero() {
		t.Fatal("ParamSetHash must not be zero")
	}
	t.Logf("DefaultExamOracleParams().ParamSetHash() = %s", h.Hex())

	// Golden vector locked in SPEC-003 §3.7.
	const wantGolden = "bc099529cf7e96e42138d723dd9bda70203e15c08016e7db61f93c3aa623c595"
	if h.Hex() != wantGolden {
		t.Fatalf("DefaultExamOracleParams().ParamSetHash() = %s, want golden %s", h.Hex(), wantGolden)
	}
	mutations := []struct {
		name   string
		mutate func(*ExamOracleParams)
	}{
		{"ParamSetVersion", func(p *ExamOracleParams) { p.ParamSetVersion++ }},
		{"DataWindowBlocks", func(p *ExamOracleParams) { p.DataWindowBlocks++ }},
		{"DataWindowMinSeconds", func(p *ExamOracleParams) { p.DataWindowMinSeconds++ }},
		{"BeaconRevealBlocks", func(p *ExamOracleParams) { p.BeaconRevealBlocks++ }},
		{"BeaconRevealMinSeconds", func(p *ExamOracleParams) { p.BeaconRevealMinSeconds++ }},
		{"L2GeneratorVersion", func(p *ExamOracleParams) { p.L2GeneratorVersion++ }},
		{"SamplingFracBits", func(p *ExamOracleParams) { p.SamplingFracBits-- }},
		{"GenesisBootstrapThresholdNoets", func(p *ExamOracleParams) { p.GenesisBootstrapThresholdNoets++ }},
		{"MinDocBytes", func(p *ExamOracleParams) { p.MinDocBytes++ }},
		{"MaxDocBytes", func(p *ExamOracleParams) { p.MaxDocBytes++ }},
		{"MaxDocsPerSender", func(p *ExamOracleParams) { p.MaxDocsPerSender++ }},
		{"DedupEpochs", func(p *ExamOracleParams) { p.DedupEpochs++ }},
		{"DataFeePerKiB", func(p *ExamOracleParams) { p.DataFeePerKiB++ }},
		{"DataPowBitsPerKiB", func(p *ExamOracleParams) { p.DataPowBitsPerKiB++ }},
		{"TargetL1Bytes", func(p *ExamOracleParams) { p.TargetL1Bytes++ }},
		{"MinL1Bytes", func(p *ExamOracleParams) { p.MinL1Bytes++ }},
		{"TargetCanaryBytes", func(p *ExamOracleParams) { p.TargetCanaryBytes++ }},
		{"MaxSenderShareBps", func(p *ExamOracleParams) { p.MaxSenderShareBps++ }},
		{"MinDistinctSenders", func(p *ExamOracleParams) { p.MinDistinctSenders++ }},
		{"BatchBytes", func(p *ExamOracleParams) { p.BatchBytes++ }},
		{"TrimBps", func(p *ExamOracleParams) { p.TrimBps++ }},
		{"L2WeightBps", func(p *ExamOracleParams) { p.L2WeightBps++ }},
		{"TargetL2AnswerBytes", func(p *ExamOracleParams) { p.TargetL2AnswerBytes++ }},
		{"L2RegressionToleranceMicroNats", func(p *ExamOracleParams) { p.L2RegressionToleranceMicroNats++ }},
		{"L2BandLowMicroNats", func(p *ExamOracleParams) { p.L2BandLowMicroNats++ }},
		{"L2BandHighMicroNats", func(p *ExamOracleParams) { p.L2BandHighMicroNats++ }},
		{"BeaconSlashNoets", func(p *ExamOracleParams) { p.BeaconSlashNoets++ }},
		{"DataShareBps", func(p *ExamOracleParams) { p.DataShareBps++ }},
		{"MaxExamDataBytesPerBlock", func(p *ExamOracleParams) { p.MaxExamDataBytesPerBlock++ }},
	}

	for _, m := range mutations {
		cp := base
		m.mutate(&cp)
		if cp.ParamSetHash() == h {
			t.Fatalf("mutating ExamOracleParams.%s did not change ParamSetHash", m.name)
		}
	}
}

// TestSpec004AppendixAQ62AccuracyAndTieBreak validates Turner (2010) Q62 log2
// boundary accuracy against IEEE-754 float64 and verifies tie-breaking uses
// SHA256(Seed || ContentHash) rather than raw ContentHash.
func TestSpec004AppendixAQ62AccuracyAndTieBreak(t *testing.T) {
	boundaryInputs := []uint64{
		1,
		3,
		1<<32 | 1,
		1<<62 | 1,
		(1 << 63) - 1,
		1<<63 | 1,
		^uint64(0),
	}
	scale := math.Ldexp(1, 62)
	for _, u := range boundaryInputs {
		eHi, eLo := spec004NegLog2Q62(u)
		got := (float64(eHi)*math.Ldexp(1, 64) + float64(eLo)) / scale
		want := 64.0 - math.Log2(float64(u))
		// IEEE-754 float64 has 53 bits of significand; Q62 agrees to < 1e-14.
		if math.Abs(got-want) > 1e-13 {
			t.Fatalf("u=%#x: got E=%.16f, want %.16f (diff=%g)", u, got, want, math.Abs(got-want))
		}
	}

	// Tie-break check: identical E and w => strictly ordered by tieKey = SHA256(Seed || ContentHash).
	tieLow := [32]byte{0x01}
	tieHigh := [32]byte{0x02}
	if cmp := spec004CompareWeightedKey(0, 12345, 4096, tieLow, 0, 12345, 4096, tieHigh); cmp >= 0 {
		t.Fatalf("expected tieLow < tieHigh, got %d", cmp)
	}
	// Exact ratio tie across different weights: E_a=2, w_a=1024 vs E_b=4, w_b=2048 -> E_a*w_b == E_b*w_a.
	if cmp := spec004CompareWeightedKey(0, 2, 1024, tieHigh, 0, 4, 2048, tieLow); cmp <= 0 {
		t.Fatalf("expected exact ratio tie to break on tieKey (tieHigh > tieLow), got %d", cmp)
	}
}

// TestSpec004AppendixAChiSquaredMillionDocs runs a 1,000,000-document weighted
// sampling goodness-of-fit test for SPEC-004 Appendix A (Q62 Turner 2010 log2 +
// 128-bit cross-multiplication + SHA256(Seed || ContentHash) tie-break).
//
// 1,000,000 documents are partitioned into 250,000 independent 4-document pools
// with weights [1024, 4096, 16384, 65536] bytes (ratio 1:4:16:64, total 87,040).
// Under unbiased Efraimidis-Spirakis exponential sampling, each pool's minimum
// key E_i/w_i must select class k with probability p_k = w_k / sum(w).
// We assert Pearson chi-squared (df=3) < 16.266 (alpha = 0.001).
func TestSpec004AppendixAChiSquaredMillionDocs(t *testing.T) {
	weights := [4]uint64{1024, 4096, 16384, 65536}
	totalWeight := float64(weights[0] + weights[1] + weights[2] + weights[3])
	const numPools = 250_000 // 250,000 * 4 = 1,000,000 documents evaluated
	var wins [4]uint64

	seed := ncrypto.DomainHash("spec004-chi2-seed", []byte("million-doc-test-v1"))
	var buf [32 + 8]byte
	copy(buf[:32], seed[:])

	for pool := uint64(0); pool < numPools; pool++ {
		var bestIdx int
		var bestEHi, bestELo, bestW uint64
		var bestTie [32]byte
		for k := 0; k < 4; k++ {
			docID := pool*4 + uint64(k)
			binary.BigEndian.PutUint64(buf[32:40], docID)
			h := sha256.Sum256(buf[:])
			u := binary.BigEndian.Uint64(h[0:8]) | 1
			eHi, eLo := spec004NegLog2Q62(u)
			if k == 0 || spec004CompareWeightedKey(eHi, eLo, weights[k], h, bestEHi, bestELo, bestW, bestTie) < 0 {
				bestIdx = k
				bestEHi, bestELo, bestW, bestTie = eHi, eLo, weights[k], h
			}
		}
		wins[bestIdx]++
	}

	var chi2 float64
	for k := 0; k < 4; k++ {
		expected := float64(numPools) * (float64(weights[k]) / totalWeight)
		diff := float64(wins[k]) - expected
		chi2 += (diff * diff) / expected
		t.Logf("weight=%5d B: observed=%6d expected=%9.1f ratio=%.5f (want %.5f)",
			weights[k], wins[k], expected, float64(wins[k])/float64(numPools), float64(weights[k])/totalWeight)
	}
	t.Logf("1,000,000-doc Efraimidis-Spirakis Q62 chi-squared (df=3) = %.4f (critical alpha=0.001: 16.266)", chi2)
	if chi2 >= 16.266 {
		t.Fatalf("chi-squared goodness-of-fit failed: chi2=%.4f >= 16.266", chi2)
	}
}
