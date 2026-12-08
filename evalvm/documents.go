package evalvm

import (
	"fmt"
	"runtime"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// ExamDocument is one self-contained document evaluated from a fresh VM state
// per SPEC-004 §6.1 & §6.5 (zero cross-document context spill).
type ExamDocument struct {
	ContentHash ncrypto.Hash // Canonical document hash (derived from Tokens if zero)
	Tokens      []uint32     // Token stream of length >= 2 (steps = len(Tokens)-1)
	ScoreMask   []bool       // Optional Layer 2 scoring mask (len == len(Tokens)-1); nil scores all steps
	BatchBytes  int          // Optional per-doc batch size (defaults to DefaultBatchBytes = 4096)
}

// DocBatchResult holds cumulative micro-nats for one consecutive within-document
// batch (batches never cross document boundaries; trailing batch may be shorter).
type DocBatchResult struct {
	DocIndex       int
	BatchIndex     int
	TotalMicroNats int64
	ScoredSteps    uint64
	ByteCount      uint64
}

// DocEvalResult holds deterministic evaluation output for a single ExamDocument.
type DocEvalResult struct {
	DocIndex       int
	ContentHash    ncrypto.Hash
	TotalMicroNats int64
	ScoredSteps    uint64
	LossInt64      int64
	TotalGas       uint64
	TraceRoot      ncrypto.Hash
	Batches        []DocBatchResult
}

// MultiDocEvalResult aggregates per-document and per-batch results in exact
// exam document order with Merkle TraceRoot over document TraceRoots.
type MultiDocEvalResult struct {
	Docs             []DocEvalResult
	Batches          []DocBatchResult
	TotalMicroNats   int64
	TotalScoredSteps uint64
	LossInt64        int64
	TotalGas         uint64
	TraceRoot        ncrypto.Hash
}

func validateExamDocument(doc ExamDocument, vocabSize uint32) (uint64, int, error) {
	if len(doc.Tokens) < 2 {
		return 0, 0, ErrInvalidExam
	}
	for i, tok := range doc.Tokens {
		if tok >= vocabSize {
			return 0, 0, fmt.Errorf("%w: token %d at pos %d >= vocab %d", ErrInvalidExam, tok, i, vocabSize)
		}
	}
	steps := uint64(len(doc.Tokens) - 1)
	if doc.ScoreMask != nil {
		if uint64(len(doc.ScoreMask)) != steps {
			return 0, 0, fmt.Errorf("%w: score mask len %d != steps %d", ErrInvalidExam, len(doc.ScoreMask), steps)
		}
		hasScored := false
		for _, ok := range doc.ScoreMask {
			if ok {
				hasScored = true
				break
			}
		}
		if !hasScored {
			return 0, 0, fmt.Errorf("%w: score mask has zero scored steps", ErrInvalidExam)
		}
	}
	batchSize := doc.BatchBytes
	if batchSize <= 0 {
		batchSize = DefaultBatchBytes
	}
	return steps, batchSize, nil
}

func evaluateSingleDocument(
	brain *Brain,
	doc ExamDocument,
	docIndex int,
	gasPerToken uint64,
	batchSize int,
) (DocEvalResult, error) {
	p := brain.Program
	regs, isState := allocRegisters(p)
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
	numBatches := (int(steps) + batchSize - 1) / batchSize
	batches := make([]DocBatchResult, numBatches)
	for b := 0; b < numBatches; b++ {
		batches[b].DocIndex = docIndex
		batches[b].BatchIndex = b
	}

	prevH := initCheckpoint(brain, docHash)
	var runningMicroNats int64
	var scoredSteps uint64
	var stateBuf []byte
	var tracker *stateMerkleTree
	if useStateMerkle(p) {
		tracker = newStateMerkleTree(p)
	} else {
		stateBuf = make([]byte, stateRegsByteLen(p))
	}

	for t := uint64(0); t < steps; t++ {
		zeroTransientRegisters(regs, isState)
		executeTokenStep(brain, regs, scratch, attnScratch, doc.Tokens[t], t, tracker)

		bIdx := int(t) / batchSize
		batches[bIdx].ByteCount++

		scored := doc.ScoreMask == nil || doc.ScoreMask[t]
		if scored {
			loss, err := CrossEntropyMicroNats(regs[p.OutputReg], doc.Tokens[t+1])
			if err != nil {
				return DocEvalResult{}, err
			}
			runningMicroNats += loss
			scoredSteps++
			batches[bIdx].TotalMicroNats += loss
			batches[bIdx].ScoredSteps++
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

	return DocEvalResult{
		DocIndex:       docIndex,
		ContentHash:    docHash,
		TotalMicroNats: runningMicroNats,
		ScoredSteps:    scoredSteps,
		LossInt64:      runningMicroNats / int64(scoredSteps),
		TotalGas:       gasPerToken * steps,
		TraceRoot:      prevH,
		Batches:        batches,
	}, nil
}

// EvaluateDocuments evaluates each document in docs from a fresh VM state
// (zero cross-document context spill), splits each document into consecutive
// batches of BatchBytes (default 4096; last batch may be shorter; never crossing
// document boundaries), honors optional Layer 2 ScoreMask (prompt steps update
// persistent state without contributing to loss), and aggregates results
// deterministically in exact exam document order (bit-identical for GOMAXPROCS=1 vs N).
func EvaluateDocuments(brain *Brain, docs []ExamDocument, limits TierLimits) (*MultiDocEvalResult, error) {
	gasPerToken, err := brain.Validate(limits)
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, ErrInvalidExam
	}

	batchSizes := make([]int, len(docs))
	for i, doc := range docs {
		_, bs, err := validateExamDocument(doc, brain.Program.VocabSize)
		if err != nil {
			return nil, fmt.Errorf("doc %d: %w", i, err)
		}
		batchSizes[i] = bs
	}

	docResults := make([]DocEvalResult, len(docs))
	docErrs := make([]error, len(docs))

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(docs) {
		workers = len(docs)
	}

	if workers == 1 {
		for i := range docs {
			docResults[i], docErrs[i] = evaluateSingleDocument(brain, docs[i], i, gasPerToken, batchSizes[i])
		}
	} else {
		jobs := make(chan int, len(docs))
		for i := range docs {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					docResults[idx], docErrs[idx] = evaluateSingleDocument(brain, docs[idx], idx, gasPerToken, batchSizes[idx])
				}
			}()
		}
		wg.Wait()
	}

	// Deterministic reduction strictly in exam document order 0..len(docs)-1.
	docRoots := make([]ncrypto.Hash, len(docs))
	var allBatches []DocBatchResult
	var totalMicroNats int64
	var totalScoredSteps uint64
	var totalGas uint64

	for i := range docs {
		if docErrs[i] != nil {
			return nil, fmt.Errorf("doc %d: %w", i, docErrs[i])
		}
		res := docResults[i]
		docRoots[i] = res.TraceRoot
		allBatches = append(allBatches, res.Batches...)
		totalMicroNats += res.TotalMicroNats
		totalScoredSteps += res.ScoredSteps
		totalGas += res.TotalGas
	}

	return &MultiDocEvalResult{
		Docs:             docResults,
		Batches:          allBatches,
		TotalMicroNats:   totalMicroNats,
		TotalScoredSteps: totalScoredSteps,
		LossInt64:        totalMicroNats / int64(totalScoredSteps),
		TotalGas:         totalGas,
		TraceRoot:        ncrypto.ComputeMerkleRoot(docRoots),
	}, nil
}
