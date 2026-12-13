package protocol

import (
	"encoding/binary"
	"errors"
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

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
		eHi, eLo := NegLog2Q62(u)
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
	if cmp := CompareWeightedKeys(0, 12345, 4096, tieLow, 0, 12345, 4096, tieHigh); cmp >= 0 {
		t.Fatalf("expected tieLow < tieHigh, got %d", cmp)
	}
	// Exact ratio tie across different weights: E_a=2, w_a=1024 vs E_b=4, w_b=2048 -> E_a*w_b == E_b*w_a.
	if cmp := CompareWeightedKeys(0, 2, 1024, tieHigh, 0, 4, 2048, tieLow); cmp <= 0 {
		t.Fatalf("expected exact ratio tie to break on tieKey (tieHigh > tieLow), got %d", cmp)
	}

	// Round-9 P2 #8: ExamOracleParams.Validate() enforces single-source
	// evalvm.MaxDocBytes (65536) ceiling so protocol parameters cannot exceed
	// evalvm's document limit, while RankWeightedDocs / SelectWeightedDocs
	// independently enforce the 2^60-1 arithmetic overflow bound.
	pOK := DefaultExamOracleParams()
	pOK.MaxDocBytes = evalvm.MaxDocBytes
	if err := pOK.Validate(); err != nil {
		t.Fatalf("MaxDocBytes = evalvm.MaxDocBytes should pass Validate(), got %v", err)
	}
	pOverVM := DefaultExamOracleParams()
	pOverVM.MaxDocBytes = evalvm.MaxDocBytes + 1
	if err := pOverVM.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("MaxDocBytes = evalvm.MaxDocBytes+1 MUST fail Validate() with ErrInvalidPolicy, got %v", err)
	}
	pOver := DefaultExamOracleParams()
	pOver.MaxDocBytes = uint64(1) << 60 // 2^60 -> also overflows 16*w in uint64!
	if err := pOver.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("MaxDocBytes = 2^60 MUST fail Validate() with ErrInvalidPolicy, got %v", err)
	}

	seed := ncrypto.DomainHash("spec004-bounds", []byte("seed"))
	docA := ncrypto.DomainHash("spec004-bounds", []byte("docA"))
	if _, err := RankWeightedDocs(seed, []WeightedDocCandidate{{ContentHash: docA, Weight: 0}}); !errors.Is(err, ErrInvalidSamplingWeight) {
		t.Fatalf("Weight=0 must fail RankWeightedDocs with ErrInvalidSamplingWeight, got %v", err)
	}
	if _, err := RankWeightedDocs(seed, []WeightedDocCandidate{{ContentHash: docA, Weight: uint64(1) << 60}}); !errors.Is(err, ErrInvalidSamplingWeight) {
		t.Fatalf("Weight=2^60 must fail RankWeightedDocs with ErrInvalidSamplingWeight, got %v", err)
	}
	// Maximum safe weight 2^60 - 1 succeeds cleanly without overflow even when eHi=16 (u=1).
	eHiMax, eLoMax := NegLog2Q62(1)
	if eHiMax != 16 || eLoMax != 0 {
		t.Fatalf("NegLog2Q62(1) = (%d, %d), want (16, 0)", eHiMax, eLoMax)
	}
	if cmp := CompareWeightedKeys(eHiMax, eLoMax, MaxExamDocBytesBound, tieLow, eHiMax, eLoMax, MaxExamDocBytesBound, tieHigh); cmp >= 0 {
		t.Fatalf("CompareWeightedKeys at max safe weight 2^60-1 overflowed or misordered: cmp=%d", cmp)
	}
	if _, err := SelectWeightedDocs(seed, []WeightedDocCandidate{{ContentHash: docA, Weight: MaxExamDocBytesBound}}, 1); err != nil {
		t.Fatalf("SelectWeightedDocs at max safe weight 2^60-1 failed: %v", err)
	}
}

// TestSpec004AppendixAChiSquaredMillionDocs runs a first-draw marginal
// goodness-of-fit test across 250,000 independent 4-document pools (1,000,000
// document draws) directly through the production protocol.SelectWeightedDocs
// function (SPEC-004 Appendix A, Round-8 P2 #12). Note: this checks first-draw
// marginal class frequencies; full multi-select without-replacement ordering is
// verified separately in TestSpec004AppendixAMultiSelectWithoutReplacementDistribution.
func TestSpec004AppendixAChiSquaredMillionDocs(t *testing.T) {
	weights := [4]uint64{1024, 4096, 16384, 65536}
	totalWeight := float64(weights[0] + weights[1] + weights[2] + weights[3])
	const numPools = 250_000 // 250,000 * 4 = 1,000,000 documents evaluated
	var wins [4]uint64

	baseDocs := make([]WeightedDocCandidate, 4)
	weightToClass := make(map[ncrypto.Hash]int, 4)
	for k := 0; k < 4; k++ {
		h := ncrypto.DomainHash("spec004-chi2-doc", []byte{byte(k)})
		baseDocs[k] = WeightedDocCandidate{ContentHash: h, Weight: weights[k]}
		weightToClass[h] = k
	}

	var seedBuf [8]byte
	for pool := uint64(0); pool < numPools; pool++ {
		binary.BigEndian.PutUint64(seedBuf[:], pool)
		poolSeed := ncrypto.DomainHash("spec004-chi2-pool-seed-v2", seedBuf[:])
		selected, err := SelectWeightedDocs(poolSeed, baseDocs, 1)
		if err != nil || len(selected) != 1 {
			t.Fatalf("pool %d SelectWeightedDocs(k=1) failed: len=%d err=%v", pool, len(selected), err)
		}
		wins[weightToClass[selected[0].ContentHash]]++
	}

	var chi2 float64
	for k := 0; k < 4; k++ {
		expected := float64(numPools) * (float64(weights[k]) / totalWeight)
		diff := float64(wins[k]) - expected
		chi2 += (diff * diff) / expected
		t.Logf("weight=%5d B: observed=%6d expected=%9.1f ratio=%.5f (want %.5f)",
			weights[k], wins[k], expected, float64(wins[k])/float64(numPools), float64(weights[k])/totalWeight)
	}
	t.Logf("250k-pool (1M docs) production SelectWeightedDocs first-draw chi-squared (df=3) = %.4f (critical alpha=0.001: 16.266)", chi2)
	if chi2 >= 16.266 {
		t.Fatalf("first-draw marginal chi-squared failed: chi2=%.4f >= 16.266", chi2)
	}
}

// TestSpec004AppendixAMultiSelectWithoutReplacementDistribution verifies
// Round-7 P1 #9: multi-document weighted sampling WITHOUT replacement via
// protocol.SelectWeightedDocs matches the exact Plackett-Luce joint permutation
// distribution across all 4! = 24 complete orderings (df=23) and all 12 ordered
// k=2 prefix pairs (df=11).
func TestSpec004AppendixAMultiSelectWithoutReplacementDistribution(t *testing.T) {
	weights := [4]uint64{1024, 2048, 4096, 8192}
	docs := make([]WeightedDocCandidate, 4)
	idByHash := make(map[ncrypto.Hash]int, 4)
	for i := 0; i < 4; i++ {
		h := ncrypto.DomainHash("spec004-wo-repl-doc", []byte{byte(i)})
		docs[i] = WeightedDocCandidate{ContentHash: h, Weight: weights[i]}
		idByHash[h] = i
	}

	// Enumerate all 24 full permutations of {0,1,2,3} and compute exact
	// Plackett-Luce without-replacement probabilities:
	//   P(a,b,c,d) = (w_a/W) * (w_b/(W-w_a)) * (w_c/(W-w_a-w_b))
	var perms [][4]int
	permIndex := make(map[[4]int]int, 24)
	for a := 0; a < 4; a++ {
		for b := 0; b < 4; b++ {
			if b == a {
				continue
			}
			for c := 0; c < 4; c++ {
				if c == a || c == b {
					continue
				}
				d := 6 - a - b - c
				p := [4]int{a, b, c, d}
				permIndex[p] = len(perms)
				perms = append(perms, p)
			}
		}
	}
	if len(perms) != 24 {
		t.Fatalf("expected 24 permutations, got %d", len(perms))
	}

	const numTrials = 120_000
	permObs := make([]uint64, 24)
	pairObs := make(map[[2]int]uint64, 12)
	var seedBuf [8]byte

	for trial := uint64(0); trial < numTrials; trial++ {
		binary.BigEndian.PutUint64(seedBuf[:], trial)
		seed := ncrypto.DomainHash("spec004-wo-repl-seed", seedBuf[:])
		selected, err := SelectWeightedDocs(seed, docs, 4)
		if err != nil {
			t.Fatalf("trial %d SelectWeightedDocs: %v", trial, err)
		}
		if len(selected) != 4 {
			t.Fatalf("trial %d expected 4 selected docs, got %d", trial, len(selected))
		}
		var order [4]int
		for i, d := range selected {
			order[i] = idByHash[d.ContentHash]
		}
		permObs[permIndex[order]]++
		pairObs[[2]int{order[0], order[1]}]++
	}

	// Check 1: Full 24-permutation without-replacement chi-squared (df=23, alpha=0.001 crit = 49.728).
	totalW := float64(weights[0] + weights[1] + weights[2] + weights[3])
	var chi2Perm float64
	for idx, p := range perms {
		wa := float64(weights[p[0]])
		wb := float64(weights[p[1]])
		wc := float64(weights[p[2]])
		prob := (wa / totalW) * (wb / (totalW - wa)) * (wc / (totalW - wa - wb))
		exp := float64(numTrials) * prob
		diff := float64(permObs[idx]) - exp
		chi2Perm += (diff * diff) / exp
	}
	t.Logf("Multi-select without-replacement full 4-perm chi-squared (%d trials, df=23) = %.4f (critical alpha=0.001: 49.728)", numTrials, chi2Perm)
	if chi2Perm >= 49.728 {
		t.Fatalf("full 4-permutation without-replacement chi-squared failed: %.4f >= 49.728", chi2Perm)
	}

	// Check 2: Ordered k=2 prefix without-replacement chi-squared (df=11, alpha=0.001 crit = 31.264).
	var chi2Pair float64
	for a := 0; a < 4; a++ {
		for b := 0; b < 4; b++ {
			if a == b {
				continue
			}
			wa := float64(weights[a])
			wb := float64(weights[b])
			prob := (wa / totalW) * (wb / (totalW - wa))
			exp := float64(numTrials) * prob
			diff := float64(pairObs[[2]int{a, b}]) - exp
			chi2Pair += (diff * diff) / exp
		}
	}
	t.Logf("Multi-select without-replacement k=2 ordered-pair chi-squared (%d trials, df=11) = %.4f (critical alpha=0.001: 31.264)", numTrials, chi2Pair)
	if chi2Pair >= 31.264 {
		t.Fatalf("k=2 ordered-pair without-replacement chi-squared failed: %.4f >= 31.264", chi2Pair)
	}

	// Verify k < len(docs) returns exact prefix without mutating input.
	seedCheck := ncrypto.DomainHash("spec004-wo-repl-prefix", []byte("check"))
	origFirst := docs[0]
	top2, err := SelectWeightedDocs(seedCheck, docs, 2)
	if err != nil || len(top2) != 2 {
		t.Fatalf("SelectWeightedDocs(k=2) failed: len=%d err=%v", len(top2), err)
	}
	all4, err := RankWeightedDocs(seedCheck, docs)
	if err != nil || top2[0] != all4[0] || top2[1] != all4[1] {
		t.Fatalf("SelectWeightedDocs(k=2) must equal prefix of RankWeightedDocs")
	}
	if docs[0] != origFirst {
		t.Fatalf("RankWeightedDocs/SelectWeightedDocs mutated caller's input slice")
	}
}
