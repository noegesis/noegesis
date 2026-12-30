package evalvm

import (
	"bytes"
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// DomainDocStepByteLens commits a document's canonical per-step raw byte widths
	// into both DocEvalResult.TraceRoot and MultiDocEvalResult.TraceRoot leaves.
	DomainDocStepByteLens = "noegesis/v1/doc-step-byte-lens"
	// DomainDocTrace binds a document's final step checkpoint to its StepByteLens digest.
	DomainDocTrace = "noegesis/v1/doc-trace"
	// DomainDocTraceLeaf binds each document's positional index, trace root, and StepByteLens digest.
	DomainDocTraceLeaf = "noegesis/v1/doc-trace-leaf"
	// DomainDocTraceRoot binds the document count to the Merkle root of document trace leaves.
	DomainDocTraceRoot = "noegesis/v1/doc-trace-root"

	// MaxDocBytes caps the total raw-byte span (overflow-checked sum of
	// StepByteLens) of any single ExamDocument in EvaluateDocuments /
	// BuildTokenizedExamDocument (SPEC-004 §6.1 & §9, Round-8 P2 #11).
	MaxDocBytes uint64 = 64 * 1024

	// MaxRawExamBytes caps total raw bytes accepted by aggregateRawByteBatches
	// (covering multi-document offline CLI exams up to 16 MiB without overflow).
	MaxRawExamBytes uint64 = 16 * 1024 * 1024
)

// ExamDocument is one self-contained document evaluated from a fresh VM state
// per SPEC-004 §6.1 & §6.5 (zero cross-document context spill).
type ExamDocument struct {
	ContentHash  ncrypto.Hash // Canonical document hash (derived from Tokens if zero)
	Tokens       []uint32     // Token stream of length >= 2 (steps = len(Tokens)-1)
	StepByteLens []uint64     // Optional raw byte width of each predicted token step (len == len(Tokens)-1; nil => 1 byte/step)
	ScoreMask    []bool       // Optional Layer 2 scoring mask (len == len(Tokens)-1); nil scores all steps
	BatchBytes   int          // Optional per-doc raw-byte batch size (defaults to DefaultBatchBytes = 4096)
}

// DocBatchResult holds cumulative micro-nats for one consecutive within-document
// raw-byte batch (batches never cross document boundaries; trailing batch may be shorter).
// ByteCount counts strictly scored raw bytes (excluding unscored Layer 2 prompt bytes).
type DocBatchResult struct {
	DocIndex       int
	BatchIndex     int
	TotalMicroNats int64
	ScoredSteps    uint64
	ByteCount      uint64
}

// DocEvalResult holds deterministic evaluation output for a single ExamDocument.
type DocEvalResult struct {
	DocIndex         int
	ContentHash      ncrypto.Hash
	TotalMicroNats   int64
	ScoredSteps      uint64
	ScoredBytes      uint64
	LossInt64        int64
	TotalGas         uint64
	StepByteLensHash ncrypto.Hash
	TraceRoot        ncrypto.Hash
	Batches          []DocBatchResult
}

// MultiDocEvalResult aggregates per-document and per-batch results in exact
// exam document order with index- and count-bound TraceRoot over document TraceRoots.
type MultiDocEvalResult struct {
	Docs             []DocEvalResult
	Batches          []DocBatchResult
	TotalMicroNats   int64
	TotalScoredSteps uint64
	TotalScoredBytes uint64
	LossInt64        int64
	TotalGas         uint64
	TraceRoot        ncrypto.Hash
}

// HashStepByteLens computes the canonical domain-separated SHA-256 commitment
// over a document's per-step raw-byte attribution (treating nil stepByteLens
// identically to explicit all-1 byte widths so native 1-byte/step documents
// commit identically regardless of representation; SPEC-004 §6.1).
func HashStepByteLens(steps uint64, stepByteLens []uint64) ncrypto.Hash {
	buf := make([]byte, 8+steps*8)
	binary.BigEndian.PutUint64(buf[0:8], steps)
	for t := uint64(0); t < steps; t++ {
		w := uint64(1)
		if stepByteLens != nil {
			w = stepByteLens[t]
		}
		binary.BigEndian.PutUint64(buf[8+t*8:16+t*8], w)
	}
	return ncrypto.DomainHash(DomainDocStepByteLens, buf)
}

// aggregateRawByteBatches splits per-step micro-nats into consecutive raw-byte
// batches of batchBytes, preserving the trailing short batch and attributing
// each step t to floor(byteOff_t / batchBytes). Any empty bucket (ByteCount==0,
// e.g. when a multi-byte token straddles a BatchBytes boundary) is omitted so
// every returned batch strictly satisfies ByteCount > 0 (preventing SPEC-004
// §6.2 divide-by-zero; Round-8 P2 #11). Shared by EvaluateRawBytes & EvaluateDocuments.
func aggregateRawByteBatches(stepLosses []int64, stepByteLens []uint64, batchBytes int) (totals []int64, byteCounts []uint64, err error) {
	if batchBytes <= 0 {
		return nil, nil, fmt.Errorf("%w: batchBytes must be > 0, got %d", ErrInvalidExam, batchBytes)
	}
	if len(stepLosses) == 0 {
		return nil, nil, fmt.Errorf("%w: empty stepLosses", ErrInvalidExam)
	}
	var totalRawBytes uint64
	if stepByteLens != nil {
		if len(stepByteLens) != len(stepLosses) {
			return nil, nil, fmt.Errorf("%w: stepByteLens len %d != stepLosses len %d", ErrInvalidExam, len(stepByteLens), len(stepLosses))
		}
		for i, w := range stepByteLens {
			if w == 0 {
				return nil, nil, fmt.Errorf("%w: step %d has zero byte length", ErrInvalidExam, i)
			}
			if w > MaxRawExamBytes || totalRawBytes > MaxRawExamBytes-w {
				return nil, nil, fmt.Errorf("%w: raw exam bytes exceed MaxRawExamBytes %d (at step %d, len %d)", ErrInvalidExam, MaxRawExamBytes, i, w)
			}
			totalRawBytes += w
		}
	} else {
		if uint64(len(stepLosses)) > MaxRawExamBytes {
			return nil, nil, fmt.Errorf("%w: raw exam steps %d exceed MaxRawExamBytes %d", ErrInvalidExam, len(stepLosses), MaxRawExamBytes)
		}
		totalRawBytes = uint64(len(stepLosses))
	}
	if totalRawBytes == 0 {
		return nil, nil, fmt.Errorf("%w: zero raw bytes", ErrInvalidExam)
	}
	batchSizeU := uint64(batchBytes)
	numBatches := int((totalRawBytes + batchSizeU - 1) / batchSizeU)
	rawTotals := make([]int64, numBatches)
	rawCounts := make([]uint64, numBatches)
	var byteOff uint64
	for i, loss := range stepLosses {
		stepBytes := uint64(1)
		if stepByteLens != nil {
			stepBytes = stepByteLens[i]
		}
		bIdx := int(byteOff / batchSizeU)
		byteOff += stepBytes
		rawTotals[bIdx] += loss
		rawCounts[bIdx] += stepBytes
	}
	totals = make([]int64, 0, numBatches)
	byteCounts = make([]uint64, 0, numBatches)
	for b := 0; b < numBatches; b++ {
		if rawCounts[b] == 0 {
			continue
		}
		totals = append(totals, rawTotals[b])
		byteCounts = append(byteCounts, rawCounts[b])
	}
	return totals, byteCounts, nil
}

// ComputeMultiDocTraceRoot computes the canonical multi-document TraceRoot by
// binding each leaf to its document index, document TraceRoot, and canonical
// StepByteLens digest, and binding the final root to the document leaf count:
//
//	leaf_i    = DomainHash("noegesis/v1/doc-trace-leaf", be32(i) || docRoots[i] || stepLensHashes[i])
//	TraceRoot = DomainHash("noegesis/v1/doc-trace-root", be32(len(docRoots)) || ComputeMerkleRoot(leaves))
func ComputeMultiDocTraceRoot(docRoots []ncrypto.Hash, stepLensHashes []ncrypto.Hash) ncrypto.Hash {
	leaves := make([]ncrypto.Hash, len(docRoots))
	var idxBuf [4]byte
	for i, dr := range docRoots {
		binary.BigEndian.PutUint32(idxBuf[:], uint32(i))
		var slh ncrypto.Hash
		if i < len(stepLensHashes) {
			slh = stepLensHashes[i]
		}
		leaves[i] = ncrypto.DomainHash(DomainDocTraceLeaf, idxBuf[:], dr[:], slh[:])
	}
	merkle := ncrypto.ComputeMerkleRoot(leaves)
	var cntBuf [4]byte
	binary.BigEndian.PutUint32(cntBuf[:], uint32(len(docRoots)))
	return ncrypto.DomainHash(DomainDocTraceRoot, cntBuf[:], merkle[:])
}

// BuildTokenizedExamDocument converts raw document bytes into an ExamDocument
// using the exact same lossless BOS + greedy-longest encoding and raw-byte
// span attribution as EvaluateRawBytes (SPEC-002 §4 / SPEC-004 §6.1).
// When tok == nil, native 1-byte-per-token mode is used.
func BuildTokenizedExamDocument(contentHash ncrypto.Hash, rawDoc []byte, tok *ByteTokenizer, batchBytes int) (ExamDocument, error) {
	if len(rawDoc) < 2 {
		return ExamDocument{}, ErrInvalidExam
	}
	// Align BOTH native 256-byte mode and BPE mode to the same MaxDocBytes (65536) raw-byte cap.
	if uint64(len(rawDoc)) > MaxDocBytes {
		return ExamDocument{}, fmt.Errorf("%w: doc bytes %d exceeds MaxDocBytes %d", ErrInvalidExam, len(rawDoc), MaxDocBytes)
	}
	if tok == nil {
		// Native 256-byte mode has no BOS token: byte 0 is initial context and
		// is not predicted (steps = len(rawDoc)-1, SPEC-004 §6.1).
		tokens := make([]uint32, len(rawDoc))
		for i, b := range rawDoc {
			tokens[i] = uint32(b)
		}
		return ExamDocument{
			ContentHash: contentHash,
			Tokens:      tokens,
			BatchBytes:  batchBytes,
		}, nil
	}
	encoded := tok.EncodeGreedyLongest(rawDoc)
	if len(encoded) == 0 {
		return ExamDocument{}, ErrLossyTokenizer
	}
	decoded, err := tok.Decode(encoded)
	if err != nil || !bytes.Equal(decoded, rawDoc) {
		return ExamDocument{}, ErrLossyTokenizer
	}
	seq := make([]uint32, 0, len(encoded)+1)
	seq = append(seq, tok.BOS)
	seq = append(seq, encoded...)
	stepLens := make([]uint64, len(encoded))
	for i, tid := range encoded {
		stepLens[i] = uint64(len(tok.Vocab[tid]))
	}
	return ExamDocument{
		ContentHash:  contentHash,
		Tokens:       seq,
		StepByteLens: stepLens,
		BatchBytes:   batchBytes,
	}, nil
}

func validateExamDocument(doc ExamDocument, vocabSize uint32) (steps uint64, totalRawBytes uint64, batchSize int, err error) {
	if len(doc.Tokens) < 2 {
		return 0, 0, 0, ErrInvalidExam
	}
	for i, tok := range doc.Tokens {
		if tok >= vocabSize {
			return 0, 0, 0, fmt.Errorf("%w: token %d at pos %d >= vocab %d", ErrInvalidExam, tok, i, vocabSize)
		}
	}
	steps = uint64(len(doc.Tokens) - 1)
	if doc.StepByteLens != nil {
		if uint64(len(doc.StepByteLens)) != steps {
			return 0, 0, 0, fmt.Errorf("%w: step byte lens %d != steps %d", ErrInvalidExam, len(doc.StepByteLens), steps)
		}
		for i, bl := range doc.StepByteLens {
			if bl == 0 {
				return 0, 0, 0, fmt.Errorf("%w: step %d has zero byte length", ErrInvalidExam, i)
			}
			if bl > MaxDocBytes || totalRawBytes > MaxDocBytes-bl {
				return 0, 0, 0, fmt.Errorf("%w: step byte lens sum exceeds MaxDocBytes %d (at step %d, len %d)", ErrInvalidExam, MaxDocBytes, i, bl)
			}
			totalRawBytes += bl
		}
	} else {
		// Native mode (StepByteLens == nil): len(doc.Tokens) is raw document length,
		// capped identically to BPE mode at MaxDocBytes (65536 raw bytes => <= 65535 steps).
		if uint64(len(doc.Tokens)) > MaxDocBytes {
			return 0, 0, 0, fmt.Errorf("%w: native doc bytes %d exceeds MaxDocBytes %d", ErrInvalidExam, len(doc.Tokens), MaxDocBytes)
		}
		totalRawBytes = steps
	}
	if doc.ScoreMask != nil {
		if uint64(len(doc.ScoreMask)) != steps {
			return 0, 0, 0, fmt.Errorf("%w: score mask len %d != steps %d", ErrInvalidExam, len(doc.ScoreMask), steps)
		}
		hasScored := false
		for _, ok := range doc.ScoreMask {
			if ok {
				hasScored = true
				break
			}
		}
		if !hasScored {
			return 0, 0, 0, fmt.Errorf("%w: score mask has zero scored steps", ErrInvalidExam)
		}
	}
	batchSize = doc.BatchBytes
	if batchSize <= 0 {
		batchSize = DefaultBatchBytes
	}
	return steps, totalRawBytes, batchSize, nil
}

// unscoredProgram returns a read-only execution view for a masked step.
// A final projection whose only destination is the transient output cannot
// affect the committed state. No later instruction reads it, the mask
// excludes its loss, and transient registers are cleared before reuse.
// Keep the original program for validation, gas, commitments and all other
// steps. In particular, output registers are allowed to be persistent.
func unscoredProgram(p *Program, isState []bool) Program {
	view := *p
	n := len(p.Instructions)
	if n == 0 || isState[p.OutputReg] {
		return view
	}
	last := p.Instructions[n-1]
	if last.Dst == p.OutputReg {
		switch last.Op {
		case OpMatVec, OpQMatVecQ4, OpQMatVecQ8:
			view.Instructions = p.Instructions[: n-1 : n-1]
		}
	}
	return view
}

func evaluateSingleDocument(
	brain *Brain,
	archHash, weightRoot ncrypto.Hash,
	doc ExamDocument,
	docIndex int,
	gasPerToken uint64,
	totalRawBytes uint64,
	batchSize int,
) (DocEvalResult, error) {
	p := brain.Program
	regs, isState := allocRegisters(p)
	masked := unscoredProgram(p, isState)
	withoutLogits := Brain{Program: &masked, Weights: brain.Weights}
	var maxDim uint32
	for _, d := range p.RegisterDims {
		if d > maxDim {
			maxDim = d
		}
	}
	scratch := make([]int32, maxDim)
	attnScratch := newAttnScratch(p)

	docHash := doc.ContentHash
	if docHash.IsZero() {
		docHash = (&Exam{Tokens: doc.Tokens}).Hash()
	}

	steps := uint64(len(doc.Tokens) - 1)
	batchSizeU := uint64(batchSize)
	numBatches := int((totalRawBytes + batchSizeU - 1) / batchSizeU)
	batches := make([]DocBatchResult, numBatches)
	for b := 0; b < numBatches; b++ {
		batches[b].DocIndex = docIndex
		batches[b].BatchIndex = b
	}

	// Same preimage as initCheckpoint. Only the model commitments are shared.
	prevH := ncrypto.DomainHash(DomainInit, archHash[:], weightRoot[:], docHash[:])
	var runningMicroNats int64
	var scoredSteps uint64
	var scoredBytes uint64
	var byteOff uint64
	var stateBuf []byte
	var tracker *stateMerkleTree
	if useStateMerkle(p) {
		tracker = newStateMerkleTree(p)
	} else {
		stateBuf = make([]byte, stateRegsByteLen(p))
	}

	for t := uint64(0); t < steps; t++ {
		zeroTransientRegisters(regs, isState)
		scored := doc.ScoreMask == nil || doc.ScoreMask[t]
		stepBrain := brain
		if !scored {
			stepBrain = &withoutLogits
		}
		executeTokenStep(stepBrain, regs, scratch, attnScratch, doc.Tokens[t], t, tracker)

		stepBytes := uint64(1)
		if doc.StepByteLens != nil {
			stepBytes = doc.StepByteLens[t]
		}
		bIdx := int(byteOff / batchSizeU)
		byteOff += stepBytes

		if scored {
			loss, err := CrossEntropyMicroNats(regs[p.OutputReg], doc.Tokens[t+1])
			if err != nil {
				return DocEvalResult{}, err
			}
			runningMicroNats += loss
			scoredSteps++
			scoredBytes += stepBytes
			batches[bIdx].TotalMicroNats += loss
			batches[bIdx].ScoredSteps++
			batches[bIdx].ByteCount += stepBytes
		}

		var h ncrypto.Hash
		if tracker != nil {
			h = stepCheckpointMerkle(prevH, t, runningMicroNats, tracker.UpdateAndRoot(regs))
		} else {
			stateBytes := serializeStateRegsInto(p, regs, stateBuf)
			h = stepCheckpoint(prevH, t, runningMicroNats, stateBytes)
		}
		prevH = h
	}

	// Compact out any empty buckets (ByteCount == 0), e.g. when a multi-byte
	// token straddles a BatchBytes boundary or ScoreMask masks all steps in a
	// bucket, so every emitted batch strictly satisfies ByteCount > 0 (SPEC-004 §6.2).
	nonEmptyBatches := make([]DocBatchResult, 0, len(batches))
	for _, b := range batches {
		if b.ByteCount == 0 {
			continue
		}
		b.BatchIndex = len(nonEmptyBatches)
		nonEmptyBatches = append(nonEmptyBatches, b)
	}

	stepLensHash := HashStepByteLens(steps, doc.StepByteLens)
	docTraceRoot := ncrypto.DomainHash(DomainDocTrace, prevH[:], stepLensHash[:])

	return DocEvalResult{
		DocIndex:         docIndex,
		ContentHash:      docHash,
		TotalMicroNats:   runningMicroNats,
		ScoredSteps:      scoredSteps,
		ScoredBytes:      scoredBytes,
		LossInt64:        runningMicroNats / int64(scoredBytes),
		TotalGas:         gasPerToken * steps,
		StepByteLensHash: stepLensHash,
		TraceRoot:        docTraceRoot,
		Batches:          nonEmptyBatches,
	}, nil
}

// EvaluateDocuments evaluates each document in docs from a fresh VM state
// (zero cross-document context spill), splits each document into consecutive
// raw-byte batches of BatchBytes (default 4096 B, reusing EvaluateRawBytes's
// byte-offset attribution; last batch may be shorter; never crossing document
// boundaries), counts only scored raw bytes in Batch.ByteCount, honors optional
// Layer 2 ScoreMask (prompt steps update persistent state without contributing
// to loss or ByteCount), and aggregates results deterministically in exact exam
// document order with an index- and count-bound TraceRoot.
func EvaluateDocuments(brain *Brain, docs []ExamDocument, limits TierLimits) (*MultiDocEvalResult, error) {
	gasPerToken, err := brain.Validate(limits)
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, ErrInvalidExam
	}

	rawTotals := make([]uint64, len(docs))
	batchSizes := make([]int, len(docs))
	for i, doc := range docs {
		_, totalBytes, bs, err := validateExamDocument(doc, brain.Program.VocabSize)
		if err != nil {
			return nil, fmt.Errorf("doc %d: %w", i, err)
		}
		rawTotals[i] = totalBytes
		batchSizes[i] = bs
	}

	// The model is immutable for this call. Compute both commitments only
	// after validating all inputs, never cache them across evaluations. Every
	// document still starts with fresh registers and its own checkpoint.
	archHash, weightRoot := brain.ArchHash(), brain.WeightRoot()
	docResults := make([]DocEvalResult, len(docs))
	docErrs := make([]error, len(docs))

	for i := range docs {
		docResults[i], docErrs[i] = evaluateSingleDocument(brain, archHash, weightRoot, docs[i], i, gasPerToken, rawTotals[i], batchSizes[i])
	}

	// Deterministic reduction strictly in exam document order 0..len(docs)-1.
	docRoots := make([]ncrypto.Hash, len(docs))
	stepLensHashes := make([]ncrypto.Hash, len(docs))
	var allBatches []DocBatchResult
	var totalMicroNats int64
	var totalScoredSteps uint64
	var totalScoredBytes uint64
	var totalGas uint64

	for i := range docs {
		if docErrs[i] != nil {
			return nil, fmt.Errorf("doc %d: %w", i, docErrs[i])
		}
		res := docResults[i]
		docRoots[i] = res.TraceRoot
		stepLensHashes[i] = res.StepByteLensHash
		allBatches = append(allBatches, res.Batches...)
		totalMicroNats += res.TotalMicroNats
		totalScoredSteps += res.ScoredSteps
		totalScoredBytes += res.ScoredBytes
		totalGas += res.TotalGas
	}

	return &MultiDocEvalResult{
		Docs:             docResults,
		Batches:          allBatches,
		TotalMicroNats:   totalMicroNats,
		TotalScoredSteps: totalScoredSteps,
		TotalScoredBytes: totalScoredBytes,
		LossInt64:        totalMicroNats / int64(totalScoredBytes),
		TotalGas:         totalGas,
		TraceRoot:        ComputeMultiDocTraceRoot(docRoots, stepLensHashes),
	}, nil
}
