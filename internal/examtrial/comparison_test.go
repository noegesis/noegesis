package examtrial

import (
	"cmp"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

type pair struct {
	base, candidate evalvm.DocBatchResult
	delta           int64
}

// SPEC-004 §6.2 orders by floor, including for negative differences. Only
// compare matched VM outputs. Refuse to choose how a partially trimmed
// batch should be treated until that boundary is specified.
func trimmedPairs(base, candidate []evalvm.DocBatchResult) ([]pair, error) {
	if len(base) == 0 || len(base) != len(candidate) {
		return nil, errors.New("unpaired batches")
	}
	var total uint64
	pairs := make([]pair, len(base))
	for i, b := range base {
		c := candidate[i]
		if b.DocIndex != c.DocIndex || b.BatchIndex != c.BatchIndex || b.ByteCount != c.ByteCount || b.ByteCount == 0 || b.ByteCount > evalvm.MaxRawExamBytes-total || b.TotalMicroNats < 0 || c.TotalMicroNats < 0 {
			return nil, errors.New("inconsistent batches")
		}
		total += b.ByteCount
		diff, n := b.TotalMicroNats-c.TotalMicroNats, int64(b.ByteCount)
		delta := diff / n
		if diff%n < 0 {
			delta--
		}
		pairs[i] = pair{b, c, delta}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return cmp.Or(cmp.Compare(a.delta, b.delta), cmp.Compare(a.base.DocIndex, b.base.DocIndex), cmp.Compare(a.base.BatchIndex, b.base.BatchIndex))
	})
	scaled := total * protocol.DefaultExamOracleParams().TrimBps
	if scaled%10000 != 0 {
		return nil, errors.New("fractional trim byte")
	}
	for _, low := range []bool{true, false} {
		for left := scaled / 10000; left > 0; {
			i := len(pairs) - 1
			if low {
				i = 0
			}
			n := pairs[i].base.ByteCount
			if n > left {
				return nil, errors.New("trim intersects batch")
			}
			left -= n
			if low {
				pairs = pairs[1:]
			} else {
				pairs = pairs[:i]
			}
		}
	}
	return pairs, nil
}

// Isolate the Layer 2 veto. Passing it alone is never permission to mint.
func regressionVeto(base, candidate int64) bool {
	return base < 0 || candidate < 0 || (candidate > base && candidate-base > protocol.DefaultExamOracleParams().L2RegressionToleranceMicroNats)
}

func TestGreedyTailAndLayerTwoVeto(t *testing.T) {
	var base, cand []evalvm.DocBatchResult
	// Five greedy batches are exactly 10% of bytes. The lower tail has ten
	// short batches. Dropping by batch count would yield a different result.
	for i := range 55 {
		n := uint64(4096)
		if i < 10 {
			n = 2048
		}
		b := evalvm.DocBatchResult{DocIndex: i, ByteCount: n, TotalMicroNats: 1000 * int64(n)}
		c := b
		c.TotalMicroNats -= 10 * int64(n)
		if i < 10 {
			c.TotalMicroNats = b.TotalMicroNats + 1
		}
		if i >= 50 {
			c.TotalMicroNats = 1
		}
		base = append(base, b)
		cand = append(cand, c)
	}
	kept, err := trimmedPairs(base, cand)
	if err != nil || len(kept) != 40 {
		t.Fatal(len(kept), err)
	}
	var diffs []int64
	for i, x := range kept {
		if x.base.DocIndex != i+10 || x.delta != 10 {
			t.Fatal("greedy or short batch survived", i, x)
		}
		diffs = append(diffs, x.delta)
	}
	sig := protocol.CheckBatchSignificance(diffs, make([]int64, len(diffs)), 32, 3)
	if !sig.Passed {
		t.Fatal(sig)
	}
	tolerance := protocol.DefaultExamOracleParams().L2RegressionToleranceMicroNats
	if regressionVeto(700000, 700000+tolerance) || !regressionVeto(700000, 700001+tolerance) || regressionVeto(math.MaxInt64-1, math.MaxInt64) {
		t.Fatal("regression limit")
	}
	cand[0], cand[1] = cand[1], cand[0]
	if _, err := trimmedPairs(base, cand); err == nil {
		t.Fatal("accepted reordered scores")
	}
}

func TestFloorAndUnspecifiedTrimBoundary(t *testing.T) {
	base := make([]evalvm.DocBatchResult, 10)
	for i := range base {
		base[i] = evalvm.DocBatchResult{DocIndex: i, ByteCount: 4096, TotalMicroNats: 8192}
	}
	cand := slices.Clone(base)
	cand[3].TotalMicroNats++
	cand[4].TotalMicroNats++
	kept, err := trimmedPairs(base, cand)
	if err != nil || kept[0].delta != -1 || kept[0].base.DocIndex != 4 {
		t.Fatal("negative floor or tie", err)
	}
	// With eight full batches and two half batches, 10% lands inside a batch.
	for i := 8; i < 10; i++ {
		base[i].ByteCount = 2048
		cand[i].ByteCount = 2048
	}
	if _, err := trimmedPairs(base, cand); err == nil {
		t.Fatal("silently chose a trim convention")
	}
}
