package evalvm

import (
	"errors"
	"math"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func r8UniformByteBrain(vocab uint32) *Brain {
	return &Brain{
		Name: "r8-p2-11-uniform",
		Program: &Program{
			VocabSize:    vocab,
			RegisterDims: []uint32{vocab},
			OutputReg:    0,
			Instructions: []Instruction{{Op: OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{{Rows: 1, Cols: vocab, Format: TensorFormatDenseQ16, Values: make([]int32, vocab)}},
		},
	}
}

// TestR8_P2_11_CrossBatchMultibyteTokenNeverProducesZeroByteBatch verifies
// Round-8 P2 #11: multi-byte tokens straddling BatchBytes boundaries (or
// ScoreMask masking an entire bucket) NEVER emit 0-byte batches that would
// cause division by zero in SPEC-004 §6.2.
func TestR8_P2_11_CrossBatchMultibyteTokenNeverProducesZeroByteBatch(t *testing.T) {
	brain := r8UniformByteBrain(16)
	limits := TierDesktop()

	// Case A: 4095 single-byte steps followed by 1 two-byte token (total 4097 B, BatchBytes=4096).
	// byteOff of final step is 4095 -> floor(4095/4096) == 0; previously allocated bucket 1 with ByteCount==0!
	toksA := make([]uint32, 4097)
	lensA := make([]uint64, 4096)
	for i := 0; i < 4095; i++ {
		lensA[i] = 1
	}
	lensA[4095] = 2 // straddles 4096 boundary -> totalRawBytes = 4097
	resA, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  ncrypto.DomainHash("test/r8-p2-11", []byte("caseA")),
		Tokens:       toksA,
		StepByteLens: lensA,
		BatchBytes:   4096,
	}}, limits)
	if err != nil {
		t.Fatalf("Case A EvaluateDocuments: %v", err)
	}
	if len(resA.Batches) != 1 || resA.Batches[0].ByteCount != 4097 || resA.Batches[0].BatchIndex != 0 {
		t.Fatalf("Case A expected 1 non-empty batch with 4097 bytes, got %+v", resA.Batches)
	}
	rawTotalsA, rawCountsA, err := aggregateRawByteBatches(make([]int64, len(lensA)), lensA, 4096)
	if err != nil {
		t.Fatalf("Case A aggregateRawByteBatches: %v", err)
	}
	if len(rawCountsA) != 1 || rawCountsA[0] != 4097 || len(rawTotalsA) != 1 {
		t.Fatalf("Case A aggregateRawByteBatches parity failed: counts=%v", rawCountsA)
	}

	// Case B: huge multi-byte token skipping entire intermediate buckets (BatchBytes=10, lens=[9, 25, 4]).
	// Offsets: 0 (bucket 0, +9), 9 (bucket 0, +25 -> off 34), 34 (bucket 3, +4 -> off 38).
	// Buckets 1 and 2 are empty and MUST be omitted with sequential BatchIndex 0, 1!
	lensB := []uint64{9, 25, 4}
	resB, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  ncrypto.DomainHash("test/r8-p2-11", []byte("caseB")),
		Tokens:       []uint32{0, 1, 2, 3},
		StepByteLens: lensB,
		BatchBytes:   10,
	}}, limits)
	if err != nil {
		t.Fatalf("Case B EvaluateDocuments: %v", err)
	}
	if len(resB.Batches) != 2 {
		t.Fatalf("Case B expected 2 non-empty batches (skipping empty buckets 1 & 2), got %+v", resB.Batches)
	}
	if resB.Batches[0].BatchIndex != 0 || resB.Batches[0].ByteCount != 34 ||
		resB.Batches[1].BatchIndex != 1 || resB.Batches[1].ByteCount != 4 {
		t.Fatalf("Case B unexpected compacted batches: %+v", resB.Batches)
	}
	for _, b := range resB.Batches {
		if b.ByteCount == 0 || b.ScoredSteps == 0 {
			t.Fatalf("Case B emitted 0-byte batch: %+v", b)
		}
		_ = b.TotalMicroNats / int64(b.ByteCount) // SPEC-004 §6.2 division must never divide by zero
	}

	// Case C: Layer 2 ScoreMask masks out ALL steps in bucket 0 (16 prompt bytes unscored, 16 answer bytes scored).
	toksC := make([]uint32, 33)
	maskC := make([]bool, 32)
	for i := 16; i < 32; i++ {
		maskC[i] = true
	}
	resC, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash: ncrypto.DomainHash("test/r8-p2-11", []byte("caseC")),
		Tokens:      toksC,
		ScoreMask:   maskC,
		BatchBytes:  16,
	}}, limits)
	if err != nil {
		t.Fatalf("Case C EvaluateDocuments: %v", err)
	}
	if len(resC.Batches) != 1 || resC.Batches[0].BatchIndex != 0 || resC.Batches[0].ByteCount != 16 {
		t.Fatalf("Case C expected single compacted scored batch (ByteCount=16), got %+v", resC.Batches)
	}
}

// TestR8_P2_11_StepByteLensOverflowAndMaxDocBytesRejectWithoutPanic verifies
// Round-8 P2 #11: overflowing or oversized StepByteLens sums MUST fail cleanly
// with ErrInvalidExam and NEVER panic on uint64/int wraparound or allocation.
func TestR8_P2_11_StepByteLensOverflowAndMaxDocBytesRejectWithoutPanic(t *testing.T) {
	brain := r8UniformByteBrain(16)
	limits := TierDesktop()

	badCases := []struct {
		name string
		lens []uint64
	}{
		{"uint64_wraparound", []uint64{math.MaxUint64 - 1, 5}},
		{"int_overflow_numBatches", []uint64{1 << 62, 1 << 62}},
		{"single_step_over_max_doc_bytes", []uint64{MaxDocBytes + 1, 1}},
		{"sum_exceeds_max_doc_bytes_by_1", []uint64{MaxDocBytes, 1}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := ExamDocument{
				ContentHash:  ncrypto.DomainHash("test/r8-p2-11-ovf", []byte(tc.name)),
				Tokens:       make([]uint32, len(tc.lens)+1),
				StepByteLens: tc.lens,
				BatchBytes:   4096,
			}
			if _, err := EvaluateDocuments(brain, []ExamDocument{doc}, limits); !errors.Is(err, ErrInvalidExam) {
				t.Fatalf("%s: expected ErrInvalidExam, got %v", tc.name, err)
			}
			// Direct aggregateRawByteBatches must also return ErrInvalidExam on
			// overflowing inputs (never silently return empty slice + nil error).
			totals, counts, aggErr := aggregateRawByteBatches(make([]int64, len(tc.lens)), tc.lens, 4096)
			if tc.name == "uint64_wraparound" || tc.name == "int_overflow_numBatches" {
				if !errors.Is(aggErr, ErrInvalidExam) || totals != nil || counts != nil {
					t.Fatalf("%s: aggregateRawByteBatches must fail with ErrInvalidExam, got err=%v totals=%v counts=%v", tc.name, aggErr, totals, counts)
				}
			}
		})
	}

	// Oversized aggregateRawByteBatches (> MaxRawExamBytes) MUST return ErrInvalidExam, not empty slice + nil!
	if totals, counts, err := aggregateRawByteBatches([]int64{0, 0}, []uint64{MaxRawExamBytes, 1}, 4096); !errors.Is(err, ErrInvalidExam) || totals != nil || counts != nil {
		t.Fatalf("aggregateRawByteBatches > MaxRawExamBytes must return ErrInvalidExam, got err=%v totals=%v counts=%v", err, totals, counts)
	}

	// Exact MaxDocBytes boundary MUST succeed cleanly.
	exactDoc := ExamDocument{
		ContentHash:  ncrypto.DomainHash("test/r8-p2-11-exact", []byte("exact")),
		Tokens:       []uint32{0, 1, 2},
		StepByteLens: []uint64{MaxDocBytes / 2, MaxDocBytes / 2},
		BatchBytes:   4096,
	}
	res, err := EvaluateDocuments(brain, []ExamDocument{exactDoc}, limits)
	if err != nil {
		t.Fatalf("exact MaxDocBytes doc should succeed, got %v", err)
	}
	if res.TotalScoredBytes != MaxDocBytes {
		t.Fatalf("expected TotalScoredBytes=%d, got %d", MaxDocBytes, res.TotalScoredBytes)
	}

	// Round-9 P2 #8: native mode raw document length cap is aligned strictly to
	// MaxDocBytes (65536 bytes; 65537 bytes MUST be rejected in both
	// BuildTokenizedExamDocument and validateExamDocument).
	if _, err := BuildTokenizedExamDocument(ncrypto.Hash{}, make([]byte, MaxDocBytes+1), nil, 4096); !errors.Is(err, ErrInvalidExam) {
		t.Fatalf("BuildTokenizedExamDocument native len=MaxDocBytes+1 (65537) must fail with ErrInvalidExam, got %v", err)
	}
	if _, err := BuildTokenizedExamDocument(ncrypto.Hash{}, make([]byte, MaxDocBytes), nil, 4096); err != nil {
		t.Fatalf("BuildTokenizedExamDocument native len=MaxDocBytes (65536) should pass, got %v", err)
	}
	if _, _, _, err := validateExamDocument(ExamDocument{
		ContentHash: ncrypto.DomainHash("test/r9-native-cap", []byte("over")),
		Tokens:      make([]uint32, MaxDocBytes+1),
		BatchBytes:  4096,
	}, 256); !errors.Is(err, ErrInvalidExam) {
		t.Fatalf("validateExamDocument native len(Tokens)=MaxDocBytes+1 (65537) must fail with ErrInvalidExam, got %v", err)
	}
	if _, _, _, err := validateExamDocument(ExamDocument{
		ContentHash: ncrypto.DomainHash("test/r9-native-cap", []byte("exact")),
		Tokens:      make([]uint32, MaxDocBytes),
		BatchBytes:  4096,
	}, 256); err != nil {
		t.Fatalf("validateExamDocument native len(Tokens)=MaxDocBytes (65536) should pass, got %v", err)
	}
}

// TestR8_P2_11_NativeFirstByteNotPredictedParity verifies SPEC-004 §6.1:
// in native 256-byte mode (tok == nil), byte 0 is initial conditioning context
// and is NOT predicted (ScoredBytes == len(rawDoc)-1), matching EvaluateRawBytes.
func TestR8_P2_11_NativeFirstByteNotPredictedParity(t *testing.T) {
	brain := r8UniformByteBrain(256)
	raw := make([]byte, 100)
	for i := range raw {
		raw[i] = byte(i)
	}
	doc, err := BuildTokenizedExamDocument(ncrypto.DomainHash("test/native-first", raw), raw, nil, DefaultBatchBytes)
	if err != nil {
		t.Fatalf("BuildTokenizedExamDocument: %v", err)
	}
	docRes, err := EvaluateDocuments(brain, []ExamDocument{doc}, TierDesktop())
	if err != nil {
		t.Fatalf("EvaluateDocuments: %v", err)
	}
	rawRes, err := EvaluateRawBytes(brain, nil, raw, TierDesktop())
	if err != nil {
		t.Fatalf("EvaluateRawBytes: %v", err)
	}
	if docRes.TotalScoredBytes != uint64(len(raw)-1) {
		t.Fatalf("native mode must score len(raw)-1=%d bytes (byte 0 unpredicted), got %d", len(raw)-1, docRes.TotalScoredBytes)
	}
	if len(rawRes.BatchByteCounts) != 1 || rawRes.BatchByteCounts[0] != uint64(len(raw)-1) {
		t.Fatalf("EvaluateRawBytes native BatchByteCounts=%v, want [%d]", rawRes.BatchByteCounts, len(raw)-1)
	}
	if docRes.TotalMicroNats != rawRes.Eval.TotalMicroNats || docRes.LossInt64 != rawRes.LossPerByteMicroNats {
		t.Fatalf("native parity mismatch: doc=(%d,%d) raw=(%d,%d)",
			docRes.TotalMicroNats, docRes.LossInt64, rawRes.Eval.TotalMicroNats, rawRes.LossPerByteMicroNats)
	}
}
