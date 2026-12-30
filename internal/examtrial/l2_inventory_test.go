package examtrial

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// Compare the same correct predictions with two kinds of wrong answer.
// Outside answers come from the other list. Within-list answers use exactly
// the requested numbers, in the order induced by the other digit. Both
// permutations have distinct keys, so no tie convention is being tested.
const inventoryStart = controlStart + controlSeeds
const inventorySeeds = 12

func inventoryQuestions(q question) ([2]question, bool) {
	var out [2]question
	items := strings.Split(strings.TrimPrefix(q.prompt, "sort ascending, no separators: "), ",")
	if len(items) != 5 {
		return out, false
	}
	var seen [2][10]bool
	for _, v := range items {
		if len(v) != 2 {
			return out, false
		}
		for k := range 2 {
			d := v[k] - '0'
			if d > 9 || seen[k][d] {
				return out, false
			}
			seen[k][d] = true
		}
	}
	for k := range 2 {
		a := slices.Clone(items)
		slices.SortFunc(a, func(x, y string) int { return cmp.Compare(x[k], y[k]) })
		out[k] = q
		out[k].prompt = fmt.Sprintf("sort ascending by digit %d (from left), no separators: %s", k+1, strings.Join(items, ","))
		out[k].answer = strings.Join(a, "")
	}
	return out, out[0].answer != out[1].answer
}

func inventoryTrials(t *testing.T, tok *evalvm.ByteTokenizer) []evalvm.ExamDocument {
	t.Helper()
	var h history
	var docs []evalvm.ExamDocument
	digest := sha256.New()
	for offset := inventoryStart; offset < inventoryStart+inventorySeeds; offset++ {
		p, next, err := generate(trialSeed(t, offset), levels{}, h)
		if err != nil {
			t.Fatal(err)
		}
		h = next
		// Match both prompts and answers before examining any model results.
		var lists [][2]question
		var key controlShape
		for _, q := range p.items {
			if q.family != sorting {
				continue
			}
			pair, ok := inventoryQuestions(q)
			if !ok {
				continue
			}
			a := shape(t, pair[0], tok)
			if a != shape(t, pair[1], tok) {
				continue
			}
			if len(lists) == 0 {
				key = a
			}
			if a != key {
				continue
			}
			lists = append(lists, pair)
			if len(lists) == 2 {
				break
			}
		}
		if len(lists) != 2 {
			t.Fatal("no matched lists", offset)
		}
		for arm := range 3 {
			for i, list := range lists {
				for j, q := range list {
					switch arm {
					case 1:
						q.answer = lists[i^1][j].answer
					case 2:
						q.answer = list[j^1].answer
					}
					if (q.answer == list[j].answer) != (arm == 0) || shape(t, q, tok) != key {
						t.Fatal("control mismatch")
					}
					line := fmt.Sprintf("%d\t%d\t%d\t%d\t%s\t%s", offset, arm, i, j, q.prompt, q.answer)
					fmt.Fprintln(digest, line)
					if os.Getenv("NOEGESIS_L2_VECTORS") == "1" {
						t.Log("INVENTORY\t" + line)
					}
					d, err := q.document(tok)
					if err != nil {
						t.Fatal(err)
					}
					docs = append(docs, d)
				}
			}
		}
	}
	t.Logf("docs=%d sha256=%x", len(docs), digest.Sum(nil))
	return docs
}

func checkInventory(t *testing.T, rows []evalvm.DocEvalResult, blind bool) {
	t.Helper()
	if len(rows) != 12*inventorySeeds {
		t.Fatal("partial trial")
	}
	for n := range inventorySeeds {
		var sums [3]int64
		var losses [3][4]int64
		for j, r := range rows[12*n : 12*(n+1)] {
			ref := rows[12*n]
			if r.DocIndex != 12*n+j || r.TotalGas != ref.TotalGas || r.ScoredBytes != 10 || r.ScoredSteps != ref.ScoredSteps || r.TraceRoot.IsZero() {
				t.Fatal("invalid paired result", n, j)
			}
			sums[j/4] += r.TotalMicroNats
			losses[j/4][j%4] = r.TotalMicroNats
		}
		if blind && (sums[0] != sums[1] || sums[0] != sums[2]) {
			t.Fatal("format advantage", sums)
		}
		t.Logf("offset=%d correct=%d outside=%d within=%d by_item=%v", inventoryStart+n, sums[0], sums[1], sums[2], losses)
	}
}

func TestInventoryBlind(t *testing.T) {
	for _, bad := range []string{"10,11,22,33,44", "10,20,30,41,52", "10,21,32,43,54"} {
		if _, ok := inventoryQuestions(question{prompt: "sort ascending, no separators: " + bad}); ok {
			t.Fatal("ambiguous or identical result", bad)
		}
	}
	b := miner.NewByteUniformBrain()
	for i := range b.Weights.Tensors[0].Values {
		b.Weights.Tensors[0].Values[i] = int32(i) * 1024
	}
	docs := inventoryTrials(t, nil)
	checkInventory(t, evaluateControls(t, b, evalvm.TierEdge(), docs, 2), true)
}

func TestInventoryModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires local D2 model")
	}
	docs := inventoryTrials(t, localTokenizer(t))
	b, err := miner.LoadBrainWithLimit(path, miner.MaxFlagshipBrainFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	limits := evalvm.TierLimits{TierID: 10, Name: "SPEC002-Flagship", MaxMemoryBytes: uint64(miner.MaxFlagshipBrainFileBytes), MaxGasPerToken: 1 << 32, MaxProgramOps: 8192}
	if _, err = b.ValidateForV11(limits); err != nil {
		t.Fatal(err)
	}
	if _, err = b.ValidateForV11(evalvm.TierEdge()); err == nil {
		t.Fatal("unexpected edge admission")
	}
	t.Logf("root=%s", b.WeightRoot().Hex())
	checkInventory(t, evaluateControls(t, b, limits, docs, 4), false)
}
