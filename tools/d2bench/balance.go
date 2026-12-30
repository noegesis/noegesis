package main

import (
	"fmt"
	"sort"

	"github.com/noegesis/noegesis/evalvm"
)

func documentGroups(docs []evalvm.ExamDocument) ([2][]int, error) {
	counts := make([]int64, len(docs))
	for i, d := range docs {
		if len(d.Tokens) < 2 {
			return [2][]int{}, fmt.Errorf("document %d: %w", i, evalvm.ErrInvalidExam)
		}
		counts[i] = int64(len(d.Tokens) - 1)
	}
	return groupsBySteps(counts), nil
}

// Keep documents whole. The original count split can put the shorter final
// document on the already smaller side. Try a stable token-count split;
// keep the original split if it has a more even workload.
func groupsBySteps(counts []int64) [2][]int {
	var original, balanced [2][]int
	var total, left int64
	order := make([]int, len(counts))
	for i, steps := range counts {
		order[i] = i
		total += steps
		side := 1
		if i < (len(counts)+1)/2 {
			side = 0
			left += steps
		}
		original[side] = append(original[side], i)
	}
	sort.SliceStable(order, func(i, j int) bool { return counts[order[i]] > counts[order[j]] })
	var assigned int64
	for pos, id := range order {
		n := counts[id]
		side := 1
		if pos == 0 || assigned+n <= total/2 {
			side = 0
			assigned += n
		}
		balanced[side] = append(balanced[side], id)
	}
	if max(assigned, total-assigned) >= max(left, total-left) {
		return original
	}
	return balanced
}

// Each result slot belongs to one worker. Restore global document and batch
// indices before computing totals and the trace in the original order.
func evaluateBalanced(brain *evalvm.Brain, docs []evalvm.ExamDocument, groups [2][]int) ([]evalvm.DocEvalResult, error) {
	// Check the partition before concurrent scatter. Every document must
	// have one writer and no document may be silently dropped.
	if len(docs) == 0 || len(groups[0])+len(groups[1]) != len(docs) {
		return nil, evalvm.ErrInvalidExam
	}
	seen := make([]bool, len(docs))
	for _, ids := range groups {
		for _, id := range ids {
			if id < 0 || id >= len(docs) || seen[id] {
				return nil, fmt.Errorf("invalid document index %d: %w", id, evalvm.ErrInvalidExam)
			}
			seen[id] = true
		}
	}
	ordered := make([]evalvm.DocEvalResult, len(docs))
	run := func(ids []int) error {
		if len(ids) == 0 {
			return nil
		}
		// The original split is contiguous. Borrow that slice directly.
		// For scattered groups copy only descriptors, never token or mask data.
		start := ids[0]
		var batch []evalvm.ExamDocument
		for i, id := range ids {
			if id != start+i {
				batch = make([]evalvm.ExamDocument, len(ids))
				for j, index := range ids {
					batch[j] = docs[index]
				}
				break
			}
		}
		if batch == nil {
			batch = docs[start : start+len(ids)]
		}
		res, err := evalvm.EvaluateDocuments(brain, batch, limits)
		if err != nil {
			return fmt.Errorf("document group %v: %w", ids, err)
		}
		for i, id := range ids {
			row := res.Docs[i]
			row.DocIndex = id
			for i := range row.Batches {
				row.Batches[i].DocIndex = id
			}
			ordered[id] = row
		}
		return nil
	}
	ch := make(chan error, 1)
	go func() { ch <- run(groups[0]) }()
	err := run(groups[1])
	if first := <-ch; first != nil {
		return nil, first
	}
	if err != nil {
		return nil, err
	}
	return ordered, nil
}
