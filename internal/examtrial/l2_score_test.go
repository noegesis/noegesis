package examtrial

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

// Rebuild from local generation. Never trust a supplied score mask.
// Split only at the two answer boundaries. Keep one context and one BOS.
func (q question) document(tok *evalvm.ByteTokenizer) (evalvm.ExamDocument, error) {
	raw, a, b := answerItem(miner.FormalTask{Prompt: q.prompt, Expected: q.answer})
	var d evalvm.ExamDocument
	if a == b || uint64(len(raw)) > evalvm.MaxDocBytes {
		return d, evalvm.ErrInvalidExam
	}
	d.ContentHash = documentHash(raw)
	d.BatchBytes = evalvm.DefaultBatchBytes
	if tok == nil {
		d.Tokens = make([]uint32, len(raw))
		d.ScoreMask = make([]bool, len(raw)-1)
		for j, c := range raw {
			d.Tokens[j] = uint32(c)
		}
		for j := a; j < b; j++ {
			d.ScoreMask[j-1] = true
		}
		return d, nil
	}
	d.Tokens = []uint32{tok.BOS}
	for j, part := range [][]byte{raw[:a], raw[a:b], raw[b:]} {
		ids := tok.EncodeGreedyLongest(part)
		decoded, err := tok.Decode(ids)
		if err != nil || !bytes.Equal(decoded, part) {
			return evalvm.ExamDocument{}, evalvm.ErrLossyTokenizer
		}
		for _, id := range ids {
			d.Tokens = append(d.Tokens, id)
			d.StepByteLens = append(d.StepByteLens, uint64(len(tok.Vocab[id])))
			d.ScoreMask = append(d.ScoreMask, j == 1)
		}
	}
	return d, nil
}

func (p paper) documents(tok *evalvm.ByteTokenizer) ([]evalvm.ExamDocument, error) {
	docs := make([]evalvm.ExamDocument, len(p.items))
	for i, q := range p.items {
		d, err := q.document(tok)
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		docs[i] = d
	}
	return docs, nil
}

type familyTotals struct{ loss, bytes int64 }
type sheet [families]familyTotals

// Only pass fresh local VM output. Preserve the byte-weighted total across
// all answers. Per-family means drive difficulty for the next trial only.
func (p paper) summarize(r *evalvm.MultiDocEvalResult) (sheet, error) {
	var sums sheet
	if r == nil || len(r.Docs) != len(p.items) || len(r.Batches) != len(p.items) {
		return sheet{}, evalvm.ErrInvalidExam
	}
	var total familyTotals
	var steps, gas uint64
	roots, widths := make([]nc.Hash, len(p.items)), make([]nc.Hash, len(p.items))
	for i, q := range p.items {
		row := r.Docs[i]
		raw, _, _ := answerItem(miner.FormalTask{Prompt: q.prompt, Expected: q.answer})
		if row.DocIndex != i || row.ContentHash != documentHash(raw) || row.ScoredBytes != uint64(len(q.answer)) || row.ScoredBytes == 0 || row.TotalMicroNats < 0 || row.TotalMicroNats > math.MaxInt64-total.loss {
			return sheet{}, evalvm.ErrInvalidExam
		}
		// Each generated exercise fits one default batch.
		if q.family < 0 || q.family >= families || row.ScoredSteps == 0 || row.ScoredSteps > row.ScoredBytes ||
			row.LossInt64 != row.TotalMicroNats/int64(row.ScoredBytes) ||
			len(row.Batches) != 1 || row.Batches[0] != r.Batches[i] ||
			row.Batches[0] != (evalvm.DocBatchResult{DocIndex: i, TotalMicroNats: row.TotalMicroNats, ScoredSteps: row.ScoredSteps, ByteCount: row.ScoredBytes}) ||
			row.TotalGas > math.MaxUint64-gas {
			return sheet{}, evalvm.ErrInvalidExam
		}
		steps += row.ScoredSteps
		gas += row.TotalGas
		roots[i], widths[i] = row.TraceRoot, row.StepByteLensHash
		sums[q.family].loss += row.TotalMicroNats
		sums[q.family].bytes += int64(row.ScoredBytes)
		total.loss += row.TotalMicroNats
		total.bytes += int64(row.ScoredBytes)
	}
	for f, s := range sums {
		if s.bytes == 0 || s.bytes != int64(p.volume[f]) {
			return sheet{}, evalvm.ErrInvalidExam
		}
	}
	if steps != r.TotalScoredSteps || gas != r.TotalGas || evalvm.ComputeMultiDocTraceRoot(roots, widths) != r.TraceRoot || total.loss != r.TotalMicroNats || total.bytes != int64(r.TotalScoredBytes) || uint64(total.bytes) < protocol.DefaultExamOracleParams().TargetL2AnswerBytes || total.loss/total.bytes != r.LossInt64 {
		return sheet{}, evalvm.ErrInvalidExam
	}
	return sums, nil
}

func nextLevels(current levels, baseline sheet) (levels, error) {
	p := protocol.DefaultExamOracleParams()
	next := current
	for i, s := range baseline {
		if s.bytes <= 0 || s.loss < 0 || current[i] > maxLevel {
			return current, errors.New("invalid baseline")
		}
		// Compare the exact rational loss to integer boundaries without multiplying.
		div, rem := s.loss/s.bytes, s.loss%s.bytes
		switch {
		case div < p.L2BandLowMicroNats:
			if current[i] == maxLevel {
				return current, errors.New("next level unavailable")
			}
			next[i]++
		case div > p.L2BandHighMicroNats || div == p.L2BandHighMicroNats && rem != 0:
			if current[i] > 0 {
				next[i]--
			}
		}
	}
	return next, nil
}

// Trial difficulty uses only the local baseline. The candidate cannot
// modify the next difficulty or select its own tasks.
func runBaseline(seed nc.Hash, l levels, h history, brain *evalvm.Brain) (levels, history, *evalvm.MultiDocEvalResult, error) {
	p, next, err := generate(seed, l, h)
	if err != nil {
		return l, h, nil, err
	}
	docs, err := p.documents(nil)
	if err != nil {
		return l, h, nil, err
	}
	res, err := evalvm.EvaluateDocuments(brain, docs, evalvm.TierEdge())
	if err != nil {
		return l, h, nil, err
	}
	sums, err := p.summarize(res)
	if err != nil {
		return l, h, nil, err
	}
	advanced, err := nextLevels(l, sums)
	if err != nil {
		return l, h, nil, err
	}
	return advanced, next, res, nil
}
