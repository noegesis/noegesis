package evalvm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// makeStatefulRecurrentTestBrain builds a deterministic recurrent brain with
// persistent state register 1 updated via OpSSMScanStep, so any cross-document
// state leak would immediately change subsequent documents' logits and losses.
func makeStatefulRecurrentTestBrain() *Brain {
	// Vocab = 4, Reg0 = embed(4), Reg1 = persistent state(4), Reg2 = out(4)
	embed := []int32{
		Scale, 0, 0, 0,
		0, Scale, 0, 0,
		0, 0, Scale, 0,
		0, 0, 0, Scale,
	}
	decay := []int32{Scale / 2, Scale / 2, Scale / 2, Scale / 2}
	// Linear head mapping persistent state h -> next-token logits (cyclic shift +1)
	head := []int32{
		0, 2 * Scale, 0, 0,
		0, 0, 2 * Scale, 0,
		0, 0, 0, 2 * Scale,
		2 * Scale, 0, 0, 0,
	}
	return &Brain{
		Name: "spec004-stateful-ssm",
		Program: &Program{
			VocabSize:    4,
			RegisterDims: []uint32{4, 4, 4},
			StateRegs:    []uint16{1}, // Persistent recurrent state!
			OutputReg:    2,
			Instructions: []Instruction{
				{Op: OpEmbedLookup, Dst: 0, WeightID: 0},
				{Op: OpSSMScanStep, Dst: 1, SrcA: 0, SrcB: 0, WeightID: 1}, // h = 0.5*h + x*x
				{Op: OpMatVec, Dst: 2, SrcA: 1, WeightID: 2},               // logits = W_head * h
			},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{
				{Rows: 4, Cols: 4, Format: TensorFormatDenseQ16, Values: embed},
				{Rows: 1, Cols: 4, Format: TensorFormatDenseQ16, Values: decay},
				{Rows: 4, Cols: 4, Format: TensorFormatDenseQ16, Values: head},
			},
		},
	}
}

func makeSpec004GoldenDocs() []ExamDocument {
	docs := make([]ExamDocument, 0, 12)
	// 10 L1 documents of varied lengths (including >4096 steps to test multi-batch + trailing short batch)
	lengths := []int{5000, 4097, 2500, 1200, 4100, 3000, 500, 4096, 2048, 1500}
	for i, n := range lengths {
		toks := make([]uint32, n)
		for k := 0; k < n; k++ {
			toks[k] = uint32((k + i) % 4)
		}
		docs = append(docs, ExamDocument{
			ContentHash: ncrypto.DomainHash("spec004-golden-doc", []byte{byte(i)}),
			Tokens:      toks,
		})
	}
	// 2 L2 masked documents (prompt bytes excluded from loss, answer bytes scored)
	for j := 0; j < 2; j++ {
		toks := make([]uint32, 65) // 64 steps: first 48 prompt (unscored), last 16 answer (scored)
		mask := make([]bool, 64)
		for k := 0; k < 65; k++ {
			toks[k] = uint32((k*3 + j) % 4)
		}
		for k := 48; k < 64; k++ {
			mask[k] = true
		}
		docs = append(docs, ExamDocument{
			ContentHash: ncrypto.DomainHash("spec004-golden-l2", []byte{byte(j)}),
			Tokens:      toks,
			ScoreMask:   mask,
		})
	}
	return docs
}

// TestSpec004EvaluateDocumentsIsolationMaskAndT10Parallelism verifies SPEC-004
// §6.1, §6.5, §10 Step 5, and §11 T10:
//  1. Fresh-state per-document isolation on a stateful recurrent brain (no context spill).
//  2. Per-document 4096-byte batch splitting (including trailing short batch, never crossing docs).
//  3. Layer 2 ScoreMask (prompt updates persistent state; ONLY answer steps contribute to loss).
//  4. T10: GOMAXPROCS=1 vs GOMAXPROCS=8 produces bit-identical per-batch totals & TraceRoot.
//  5. Cross-platform golden vector lock (evalvm/testdata/spec004_eval_docs_golden_vectors.json).
func TestSpec004EvaluateDocumentsIsolationMaskAndT10Parallelism(t *testing.T) {
	brain := makeStatefulRecurrentTestBrain()
	limits := TierEdge()

	// 1. Fresh-state isolation test: evaluating docB alone MUST yield the exact
	//    same TotalMicroNats & TraceRoot as evaluating [docA, docB] even though
	//    the brain carries persistent recurrent state in Register 1.
	docA := ExamDocument{
		ContentHash: ncrypto.DomainHash("iso", []byte("A")),
		Tokens:      []uint32{3, 3, 3, 3, 2, 2, 1, 0},
	}
	docB := ExamDocument{
		ContentHash: ncrypto.DomainHash("iso", []byte("B")),
		Tokens:      []uint32{0, 1, 2, 3, 0, 1, 2, 3},
	}
	aloneB, err := EvaluateDocuments(brain, []ExamDocument{docB}, limits)
	if err != nil {
		t.Fatalf("EvaluateDocuments(aloneB): %v", err)
	}
	pairAB, err := EvaluateDocuments(brain, []ExamDocument{docA, docB}, limits)
	if err != nil {
		t.Fatalf("EvaluateDocuments(pairAB): %v", err)
	}
	if pairAB.Docs[1].TotalMicroNats != aloneB.Docs[0].TotalMicroNats ||
		pairAB.Docs[1].TraceRoot != aloneB.Docs[0].TraceRoot {
		t.Fatalf("cross-document context leak detected! alone=(%d, %s) pair[1]=(%d, %s)",
			aloneB.Docs[0].TotalMicroNats, aloneB.Docs[0].TraceRoot.Short(),
			pairAB.Docs[1].TotalMicroNats, pairAB.Docs[1].TraceRoot.Short())
	}

	// 2. Layer 2 ScoreMask test: prompt steps MUST condition persistent state
	//    while contributing ZERO to TotalMicroNats / ScoredSteps!
	//    Two docs with identical answer suffix but DIFFERENT prompt prefix must
	//    have ScoredSteps == len(answer) and DIFFERENT answer loss (proving
	//    prompt conditioned the recurrent state) while unmasked total > masked total.
	prompt1 := []uint32{0, 0, 0, 0, 1, 2, 3, 0}
	prompt2 := []uint32{3, 3, 3, 3, 1, 2, 3, 0}
	mask := []bool{false, false, false, false, true, true, true} // 3 answer steps
	m1, err := EvaluateDocuments(brain, []ExamDocument{{ContentHash: docA.ContentHash, Tokens: prompt1, ScoreMask: mask}}, limits)
	if err != nil {
		t.Fatalf("masked eval 1: %v", err)
	}
	m2, err := EvaluateDocuments(brain, []ExamDocument{{ContentHash: docA.ContentHash, Tokens: prompt2, ScoreMask: mask}}, limits)
	if err != nil {
		t.Fatalf("masked eval 2: %v", err)
	}
	unmasked, err := EvaluateDocuments(brain, []ExamDocument{{ContentHash: docA.ContentHash, Tokens: prompt1}}, limits)
	if err != nil {
		t.Fatalf("unmasked eval: %v", err)
	}
	if m1.TotalScoredSteps != 3 || m2.TotalScoredSteps != 3 {
		t.Fatalf("expected 3 scored answer steps, got %d / %d", m1.TotalScoredSteps, m2.TotalScoredSteps)
	}
	if m1.TotalMicroNats >= unmasked.TotalMicroNats {
		t.Fatalf("masked answer-only loss %d should be strictly less than full unmasked loss %d", m1.TotalMicroNats, unmasked.TotalMicroNats)
	}
	if m1.TotalMicroNats == m2.TotalMicroNats {
		t.Fatalf("prompt failed to condition persistent recurrent state: both yielded %d", m1.TotalMicroNats)
	}
	// Reject invalid masks (wrong length or zero scored steps)
	if _, err := EvaluateDocuments(brain, []ExamDocument{{Tokens: prompt1, ScoreMask: []bool{true}}}, limits); !errors.Is(err, ErrInvalidExam) {
		t.Fatalf("expected ErrInvalidExam for mismatched ScoreMask len, got %v", err)
	}
	if _, err := EvaluateDocuments(brain, []ExamDocument{{Tokens: prompt1, ScoreMask: make([]bool, 7)}}, limits); !errors.Is(err, ErrInvalidExam) {
		t.Fatalf("expected ErrInvalidExam for all-false ScoreMask, got %v", err)
	}

	// 3. T10: Parallel determinism (GOMAXPROCS=1 vs GOMAXPROCS=8) + within-doc batch boundaries!
	goldenDocs := makeSpec004GoldenDocs()
	prevProcs := runtime.GOMAXPROCS(1)
	res1, err := EvaluateDocuments(brain, goldenDocs, limits)
	if err != nil {
		runtime.GOMAXPROCS(prevProcs)
		t.Fatalf("GOMAXPROCS=1 EvaluateDocuments: %v", err)
	}
	runtime.GOMAXPROCS(8)
	res8, err := EvaluateDocuments(brain, goldenDocs, limits)
	runtime.GOMAXPROCS(prevProcs)
	if err != nil {
		t.Fatalf("GOMAXPROCS=8 EvaluateDocuments: %v", err)
	}

	// Verify doc 0 (5000 tokens = 4999 steps) split into 2 batches: 4096 + 903 (trailing short batch)
	if len(res1.Docs[0].Batches) != 2 || res1.Docs[0].Batches[0].ByteCount != 4096 || res1.Docs[0].Batches[1].ByteCount != 903 {
		t.Fatalf("unexpected doc 0 batching: %+v", res1.Docs[0].Batches)
	}

	if res1.LossInt64 != res8.LossInt64 ||
		res1.TotalMicroNats != res8.TotalMicroNats ||
		res1.TotalScoredSteps != res8.TotalScoredSteps ||
		res1.TotalGas != res8.TotalGas ||
		res1.TraceRoot != res8.TraceRoot ||
		len(res1.Batches) != len(res8.Batches) {
		t.Fatalf("T10 FAILED: GOMAXPROCS=1 vs 8 divergence!\n  1: loss=%d total=%d root=%s\n  8: loss=%d total=%d root=%s",
			res1.LossInt64, res1.TotalMicroNats, res1.TraceRoot.Hex(),
			res8.LossInt64, res8.TotalMicroNats, res8.TraceRoot.Hex())
	}
	for i := range res1.Batches {
		if res1.Batches[i] != res8.Batches[i] {
			t.Fatalf("T10 FAILED: batch %d mismatch: %+v vs %+v", i, res1.Batches[i], res8.Batches[i])
		}
	}

	// 4. Cross-platform golden vector check
	gvPath := filepath.Join("testdata", "spec004_eval_docs_golden_vectors.json")
	type evalDocsGolden struct {
		Spec             string   `json:"spec"`
		TotalMicroNats   int64    `json:"total_micro_nats"`
		TotalScoredSteps uint64   `json:"total_scored_steps"`
		LossInt64        int64    `json:"loss_int64"`
		TotalGas         uint64   `json:"total_gas"`
		TraceRoot        string   `json:"trace_root"`
		BatchTotals      []int64  `json:"batch_totals"`
		DocTraceRoots    []string `json:"doc_trace_roots"`
	}
	if os.Getenv("UPDATE_SPEC004_EVAL_DOCS_GOLDEN") == "1" {
		outGV := evalDocsGolden{
			Spec:             "SPEC-004-EvaluateDocuments-T10",
			TotalMicroNats:   res1.TotalMicroNats,
			TotalScoredSteps: res1.TotalScoredSteps,
			LossInt64:        res1.LossInt64,
			TotalGas:         res1.TotalGas,
			TraceRoot:        res1.TraceRoot.Hex(),
			BatchTotals:      make([]int64, len(res1.Batches)),
			DocTraceRoots:    make([]string, len(res1.Docs)),
		}
		for i, b := range res1.Batches {
			outGV.BatchTotals[i] = b.TotalMicroNats
		}
		for i, d := range res1.Docs {
			outGV.DocTraceRoots[i] = d.TraceRoot.Hex()
		}
		b, err := json.MarshalIndent(outGV, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(gvPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(gvPath)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", gvPath, err)
	}
	var gv evalDocsGolden
	if err := json.Unmarshal(raw, &gv); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if res1.TotalMicroNats != gv.TotalMicroNats ||
		res1.TotalScoredSteps != gv.TotalScoredSteps ||
		res1.LossInt64 != gv.LossInt64 ||
		res1.TotalGas != gv.TotalGas ||
		res1.TraceRoot.Hex() != gv.TraceRoot {
		t.Fatalf("SPEC-004 EvaluateDocuments golden vector mismatch!\n  got:  total=%d steps=%d loss=%d gas=%d root=%s\n  want: total=%d steps=%d loss=%d gas=%d root=%s",
			res1.TotalMicroNats, res1.TotalScoredSteps, res1.LossInt64, res1.TotalGas, res1.TraceRoot.Hex(),
			gv.TotalMicroNats, gv.TotalScoredSteps, gv.LossInt64, gv.TotalGas, gv.TraceRoot)
	}
	if len(res1.Batches) != len(gv.BatchTotals) {
		t.Fatalf("batch count mismatch: got %d, want %d", len(res1.Batches), len(gv.BatchTotals))
	}
	for i, wantB := range gv.BatchTotals {
		if res1.Batches[i].TotalMicroNats != wantB {
			t.Fatalf("batch %d TotalMicroNats = %d, want %d", i, res1.Batches[i].TotalMicroNats, wantB)
		}
	}
	for i, wantR := range gv.DocTraceRoots {
		if res1.Docs[i].TraceRoot.Hex() != wantR {
			t.Fatalf("doc %d TraceRoot = %s, want %s", i, res1.Docs[i].TraceRoot.Hex(), wantR)
		}
	}
}

// TestP1_10_EvaluateDocumentsRawByteBatchingScoredBytesAndTraceRootBinding
// verifies Architect P1 #10c:
//  1. Masked Layer 2 documents count ONLY scored bytes in Batch.ByteCount (unscored prompt = 0).
//  2. Multi-byte tokenized documents slice 4096B batches by raw byte offset matching EvaluateRawBytes.
//  3. Multi-document TraceRoot binds both leaf index be32(idx) and leaf count be32(len).
func TestP1_10_EvaluateDocumentsRawByteBatchingScoredBytesAndTraceRootBinding(t *testing.T) {
	brain := makeStatefulRecurrentTestBrain()
	limits := TierEdge()

	// 1. Masked L2 doc: 48 unscored prompt steps + 16 scored answer steps -> ByteCount MUST be 16 (not 64!).
	toks := make([]uint32, 65)
	mask := make([]bool, 64)
	for i := 0; i < 65; i++ {
		toks[i] = uint32(i % 4)
	}
	for i := 48; i < 64; i++ {
		mask[i] = true
	}
	resMask, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash: ncrypto.DomainHash("p1-10-mask", []byte("l2")),
		Tokens:      toks,
		ScoreMask:   mask,
	}}, limits)
	if err != nil {
		t.Fatalf("EvaluateDocuments masked: %v", err)
	}
	if len(resMask.Docs[0].Batches) != 1 || resMask.Docs[0].Batches[0].ByteCount != 16 || resMask.TotalScoredBytes != 16 {
		t.Fatalf("expected ByteCount=16 (scored bytes only), got batch=%+v totalScoredBytes=%d",
			resMask.Docs[0].Batches, resMask.TotalScoredBytes)
	}

	// 2. Multi-byte StepByteLens (4 bytes per token): 1200 steps * 4 B = 4800 raw bytes ->
	//    Batch 0 covers byteOff in [0, 4096) => 1024 steps = 4096 bytes;
	//    Batch 1 covers byteOff in [4096, 4800) => 176 steps = 704 bytes.
	bpeToks := make([]uint32, 1201)
	stepLens := make([]uint64, 1200)
	for i := range bpeToks {
		bpeToks[i] = uint32(i % 4)
	}
	for i := range stepLens {
		stepLens[i] = 4
	}
	resBPE, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  ncrypto.DomainHash("p1-10-bpe", []byte("raw-4096")),
		Tokens:       bpeToks,
		StepByteLens: stepLens,
	}}, limits)
	if err != nil {
		t.Fatalf("EvaluateDocuments multi-byte: %v", err)
	}
	if len(resBPE.Docs[0].Batches) != 2 ||
		resBPE.Docs[0].Batches[0].ByteCount != 4096 || resBPE.Docs[0].Batches[0].ScoredSteps != 1024 ||
		resBPE.Docs[0].Batches[1].ByteCount != 704 || resBPE.Docs[0].Batches[1].ScoredSteps != 176 {
		t.Fatalf("expected raw-byte 4096+704 split for 4B/token doc, got %+v", resBPE.Docs[0].Batches)
	}

	// Cross-check BuildTokenizedExamDocument + EvaluateDocuments against EvaluateRawBytes
	// using a real lossless multi-byte ByteTokenizer on a 5000-byte raw exam.
	vocab := make([][]byte, 258)
	for b := 0; b < 256; b++ {
		vocab[b] = []byte{byte(b)}
	}
	vocab[256] = []byte("abcd") // 4-byte merged BPE token
	vocab[257] = []byte{0x00}   // BOS
	tok, err := newByteTokenizer(vocab, 257, true)
	if err != nil {
		t.Fatalf("newByteTokenizer: %v", err)
	}
	bpeBrain := &Brain{
		Name: "bpe-uniform-258",
		Program: &Program{
			VocabSize:    258,
			RegisterDims: []uint32{258},
			OutputReg:    0,
			Instructions: []Instruction{{Op: OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{{Rows: 1, Cols: 258, Format: TensorFormatDenseQ16, Values: make([]int32, 258)}},
		},
	}
	rawExam := make([]byte, 5000)
	for i := 0; i < 5000; i++ {
		rawExam[i] = byte('a' + (i % 4))
	}
	rawRes, err := EvaluateRawBytes(bpeBrain, tok, rawExam, TierDesktop())
	if err != nil {
		t.Fatalf("EvaluateRawBytes: %v", err)
	}
	docTok, err := BuildTokenizedExamDocument(ncrypto.DomainHash("raw-parity", rawExam), rawExam, tok, DefaultBatchBytes)
	if err != nil {
		t.Fatalf("BuildTokenizedExamDocument: %v", err)
	}
	docRes, err := EvaluateDocuments(bpeBrain, []ExamDocument{docTok}, TierDesktop())
	if err != nil {
		t.Fatalf("EvaluateDocuments(tokenized): %v", err)
	}
	if len(rawRes.BatchTotalsMicroNats) != len(docRes.Docs[0].Batches) ||
		len(rawRes.BatchByteCounts) != len(docRes.Docs[0].Batches) ||
		len(docRes.Docs[0].Batches) != 2 ||
		docRes.Docs[0].Batches[0].TotalMicroNats != rawRes.BatchTotalsMicroNats[0] ||
		docRes.Docs[0].Batches[1].TotalMicroNats != rawRes.BatchTotalsMicroNats[1] ||
		docRes.Docs[0].Batches[0].ByteCount != rawRes.BatchByteCounts[0] ||
		docRes.Docs[0].Batches[1].ByteCount != rawRes.BatchByteCounts[1] ||
		docRes.Docs[0].Batches[0].ByteCount != 4096 ||
		docRes.Docs[0].Batches[1].ByteCount != 904 ||
		docRes.LossInt64 != rawRes.LossPerByteMicroNats {
		t.Fatalf("EvaluateDocuments != EvaluateRawBytes full trailing-batch parity: docBatches=%+v rawTotals=%v rawCounts=%v docLoss=%d rawLoss=%d",
			docRes.Docs[0].Batches, rawRes.BatchTotalsMicroNats, rawRes.BatchByteCounts, docRes.LossInt64, rawRes.LossPerByteMicroNats)
	}

	// 3. TraceRoot leaf-index, leaf-count, and StepByteLens binding checks:
	rA := ncrypto.DomainHash("doc-root", []byte("A"))
	rB := ncrypto.DomainHash("doc-root", []byte("B"))
	sA := HashStepByteLens(4, nil)
	sB := HashStepByteLens(4, []uint64{2, 2, 2, 2})
	if ComputeMultiDocTraceRoot([]ncrypto.Hash{rA, rB}, []ncrypto.Hash{sA, sA}) ==
		ComputeMultiDocTraceRoot([]ncrypto.Hash{rB, rA}, []ncrypto.Hash{sA, sA}) {
		t.Fatal("ComputeMultiDocTraceRoot must distinguish swapped document order")
	}
	if ComputeMultiDocTraceRoot([]ncrypto.Hash{rA}, []ncrypto.Hash{sA}) ==
		ComputeMultiDocTraceRoot([]ncrypto.Hash{rA, rA}, []ncrypto.Hash{sA, sA}) {
		t.Fatal("ComputeMultiDocTraceRoot must distinguish different leaf counts")
	}
	if ComputeMultiDocTraceRoot([]ncrypto.Hash{rA}, []ncrypto.Hash{sA}) ==
		ComputeMultiDocTraceRoot([]ncrypto.Hash{rA}, []ncrypto.Hash{sB}) {
		t.Fatal("ComputeMultiDocTraceRoot must distinguish different StepByteLens hashes in leaf")
	}
}

// TestP1_8_UnifiedTrailingBatchAndStepByteLensTraceRootBinding verifies Round-7 P1 #8:
//  1. Adversarial fraud-proof test: identical ContentHash + Tokens + ScoreMask +
//     TotalMicroNats with different StepByteLens (yielding different LossInt64 /
//     batch byte counts) MUST produce distinct DocEvalResult.TraceRoot AND
//     distinct MultiDocEvalResult.TraceRoot.
//  2. Implicit nil StepByteLens and explicit all-1 StepByteLens commit identically.
//  3. EvaluateRawBytes (both native tok==nil and BPE tok!=nil) and EvaluateDocuments
//     preserve trailing short batches identically across <4096 B, exact 4096 B, and >4096 B.
func TestP1_8_UnifiedTrailingBatchAndStepByteLensTraceRootBinding(t *testing.T) {
	brain := makeStatefulRecurrentTestBrain()
	limits := TierEdge()

	toks := []uint32{0, 1, 2, 3, 0, 1, 2, 3}
	docHash := ncrypto.DomainHash("p1-8-step-lens", []byte("same-tokens"))

	// Implicit nil vs explicit [1,1,1,1,1,1,1] MUST produce identical TraceRoots & losses.
	resNil, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash: docHash,
		Tokens:      toks,
	}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	resOnes, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  docHash,
		Tokens:       toks,
		StepByteLens: []uint64{1, 1, 1, 1, 1, 1, 1},
	}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if resNil.TraceRoot != resOnes.TraceRoot || resNil.Docs[0].TraceRoot != resOnes.Docs[0].TraceRoot ||
		resNil.Docs[0].StepByteLensHash != resOnes.Docs[0].StepByteLensHash {
		t.Fatalf("nil and all-1 StepByteLens must commit identically: nil=%s ones=%s",
			resNil.TraceRoot.Short(), resOnes.TraceRoot.Short())
	}

	// Adversarial: same ContentHash, same Tokens, same TotalMicroNats, different StepByteLens
	// ([2,2,2,2,2,2,2] halves LossInt64; [1,3,1,1,1,1,1] vs [2,2,1,1,1,1,1] keeps same total bytes!).
	resDoubled, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  docHash,
		Tokens:       toks,
		StepByteLens: []uint64{2, 2, 2, 2, 2, 2, 2},
	}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if resDoubled.TotalMicroNats != resOnes.TotalMicroNats {
		t.Fatalf("expected identical TotalMicroNats, got %d vs %d", resDoubled.TotalMicroNats, resOnes.TotalMicroNats)
	}
	if resDoubled.LossInt64 == resOnes.LossInt64 {
		t.Fatalf("expected different per-byte LossInt64 when StepByteLens doubles, both=%d", resDoubled.LossInt64)
	}
	if resDoubled.Docs[0].TraceRoot == resOnes.Docs[0].TraceRoot {
		t.Fatalf("DocEvalResult.TraceRoot collided across different StepByteLens!")
	}
	if resDoubled.TraceRoot == resOnes.TraceRoot {
		t.Fatalf("MultiDocEvalResult.TraceRoot collided across different StepByteLens!")
	}

	resPermA, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  docHash,
		Tokens:       toks,
		StepByteLens: []uint64{1, 3, 1, 1, 1, 1, 1},
	}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	resPermB, err := EvaluateDocuments(brain, []ExamDocument{{
		ContentHash:  docHash,
		Tokens:       toks,
		StepByteLens: []uint64{2, 2, 1, 1, 1, 1, 1},
	}}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if resPermA.Docs[0].TraceRoot == resPermB.Docs[0].TraceRoot || resPermA.TraceRoot == resPermB.TraceRoot {
		t.Fatalf("TraceRoot must distinguish differing StepByteLens distributions with identical total bytes")
	}

	// Trailing short-batch parity between EvaluateRawBytes and EvaluateDocuments
	// across native (tok==nil) and BPE (tok!=nil) modes for short (<4096 B), exact (4096 B), and >4096 B exams.
	vocab := make([][]byte, 258)
	for b := 0; b < 256; b++ {
		vocab[b] = []byte{byte(b)}
	}
	vocab[256] = []byte("abcd")
	vocab[257] = []byte{0x00}
	tok, err := newByteTokenizer(vocab, 257, true)
	if err != nil {
		t.Fatal(err)
	}
	bpeBrain := &Brain{
		Name: "p1-8-parity-258",
		Program: &Program{
			VocabSize:    258,
			RegisterDims: []uint32{258},
			OutputReg:    0,
			Instructions: []Instruction{{Op: OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &Weights{
			Tensors: []WeightTensor{{Rows: 1, Cols: 258, Format: TensorFormatDenseQ16, Values: make([]int32, 258)}},
		},
	}

	for _, rawLen := range []int{1000, 4096, 5000} {
		rawExam := make([]byte, rawLen)
		for i := range rawExam {
			rawExam[i] = byte('a' + (i % 4))
		}
		for _, tc := range []struct {
			name string
			tok  *ByteTokenizer
		}{
			{"native", nil},
			{"bpe", tok},
		} {
			rawRes, err := EvaluateRawBytes(bpeBrain, tc.tok, rawExam, TierDesktop())
			if err != nil {
				t.Fatalf("len=%d %s EvaluateRawBytes: %v", rawLen, tc.name, err)
			}
			doc, err := BuildTokenizedExamDocument(ncrypto.DomainHash("p1-8-raw", rawExam), rawExam, tc.tok, DefaultBatchBytes)
			if err != nil {
				t.Fatalf("len=%d %s BuildTokenizedExamDocument: %v", rawLen, tc.name, err)
			}
			docRes, err := EvaluateDocuments(bpeBrain, []ExamDocument{doc}, TierDesktop())
			if err != nil {
				t.Fatalf("len=%d %s EvaluateDocuments: %v", rawLen, tc.name, err)
			}
			gotBatches := docRes.Docs[0].Batches
			if len(rawRes.BatchTotalsMicroNats) != len(gotBatches) || len(rawRes.BatchByteCounts) != len(gotBatches) {
				t.Fatalf("len=%d %s batch count mismatch: raw=%d doc=%d", rawLen, tc.name, len(rawRes.BatchTotalsMicroNats), len(gotBatches))
			}
			if len(gotBatches) == 0 {
				t.Fatalf("len=%d %s expected >= 1 batch (trailing short batch must be preserved)", rawLen, tc.name)
			}
			for bIdx, b := range gotBatches {
				if rawRes.BatchTotalsMicroNats[bIdx] != b.TotalMicroNats || rawRes.BatchByteCounts[bIdx] != b.ByteCount {
					t.Fatalf("len=%d %s batch %d mismatch: raw=(%d,%dB) doc=(%d,%dB)",
						rawLen, tc.name, bIdx,
						rawRes.BatchTotalsMicroNats[bIdx], rawRes.BatchByteCounts[bIdx],
						b.TotalMicroNats, b.ByteCount)
				}
			}
		}
	}
}
