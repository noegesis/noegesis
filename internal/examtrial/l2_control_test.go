package examtrial

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// Two renderings of one sorting exercise. A swapped value list often
// contains numbers absent from the prompt. Position permutations always
// have the same symbol inventory and cannot be rejected on that basis.
func positionTask(q question) question {
	values := strings.Split(strings.TrimPrefix(q.prompt, "sort ascending, no separators: "), ",")
	idx := make([]int, len(values))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(values[a], values[b]) })
	width := len(strconv.Itoa(len(idx) - 1))
	var answer strings.Builder
	for _, i := range idx {
		fmt.Fprintf(&answer, "%0*d", width, i)
	}
	q.prompt = fmt.Sprintf("stable argsort, zero-based, %d digit(s) per index, no separators: %s", width, strings.Join(values, ","))
	q.answer = answer.String()
	return q
}

const (
	controlSeeds = 8
	controlStart = 108 // disjoint from the 8+100 exposure survey
	controlArms  = families + 1
)

type pairedTasks [2]question
type controlShape struct{ promptBytes, steps, answerBytes, scored int }

func shape(t *testing.T, q question, tok *evalvm.ByteTokenizer) controlShape {
	t.Helper()
	d, err := q.document(tok)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, yes := range d.ScoreMask {
		if yes {
			n++
		}
	}
	return controlShape{len(q.prompt), len(d.ScoreMask), len(q.answer), n}
}

// Select in generation order before loading any model. Both sorting arms
// use the exact same pair of inputs. Never pick by measured loss.
func matchedTasks(t *testing.T, p paper, tok *evalvm.ByteTokenizer) [controlArms]pairedTasks {
	t.Helper()
	var pairs [controlArms]pairedTasks
	type matchKey struct {
		family          int
		plain, position controlShape
	}
	known := make(map[matchKey]question)
	remaining := families
	for _, q := range p.items {
		f := q.family
		if pairs[f][0].answer != "" {
			continue
		}
		key := matchKey{family: f, plain: shape(t, q, tok)}
		if f == sorting {
			key.position = shape(t, positionTask(q), tok)
		}
		if prev, ok := known[key]; ok && prev.answer != q.answer {
			if f == sorting {
				a, b := positionTask(prev), positionTask(q)
				if a.answer == b.answer {
					continue
				}
				pairs[families] = pairedTasks{a, b}
			}
			pairs[f] = pairedTasks{prev, q}
			remaining--
			if remaining == 0 {
				return pairs
			}
		} else {
			known[key] = q
		}
	}
	t.Fatal("incomplete controls", remaining)
	return pairs
}

func controlSet(t *testing.T, tok *evalvm.ByteTokenizer) []evalvm.ExamDocument {
	t.Helper()
	h := history{}
	digest := sha256.New()
	var docs []evalvm.ExamDocument
	for i := range controlSeeds {
		seed := trialSeed(t, controlStart+i)
		p, next, err := generate(seed, levels{}, h)
		if err != nil {
			t.Fatal(err)
		}
		h = next
		for f, pair := range matchedTasks(t, p, tok) {
			if pair[0].answer == pair[1].answer || pair[0].key == pair[1].key {
				t.Fatal("uninformative pair")
			}
			for swap := range 2 {
				for j, q := range pair {
					q.answer = pair[j^swap].answer
					d, err := q.document(tok)
					if err != nil {
						t.Fatal(err)
					}
					if shape(t, q, tok) != shape(t, pair[0], tok) {
						t.Fatal("control shape changed")
					}
					line := fmt.Sprintf("%d\t%d\t%d\t%s\t%s", controlStart+i, f, swap, q.prompt, q.answer)
					fmt.Fprintln(digest, line)
					if os.Getenv("NOEGESIS_L2_VECTORS") == "1" {
						t.Log("CONTROL\t" + line)
					}
					docs = append(docs, d)
				}
			}
		}
	}
	// Pin the native fixture. Other tokenizers may match different pairs.
	if tok == nil && fmt.Sprintf("%x", digest.Sum(nil)) != "6a82f1ff6a05149f921ab2a40d7855ff48cca535194d4972ca2222d5b26a2602" {
		t.Fatal("control selection drift")
	}
	t.Logf("controls=%d input_sha256=%x", len(docs), digest.Sum(nil))
	return docs
}

// Keep all four evaluations of an arm together. Never merge VM state or
// override model limits on the node. Partitioning only affects offline cost.
func evaluateControls(t *testing.T, brain *evalvm.Brain, limits evalvm.TierLimits, docs []evalvm.ExamDocument, workers int) []evalvm.DocEvalResult {
	t.Helper()
	rows := make([]evalvm.DocEvalResult, len(docs))
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			lo, hi := w*len(docs)/workers, (w+1)*len(docs)/workers
			r, err := evalvm.EvaluateDocuments(brain, docs[lo:hi], limits)
			if err != nil {
				t.Error(err)
				return
			}
			for i, d := range r.Docs {
				d.DocIndex += lo
				for j := range d.Batches {
					d.Batches[j].DocIndex += lo
				}
				rows[lo+i] = d
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	return rows
}

// Each pair can contribute one win, half a win for a tie or zero.
// Compare losses only within a pair with identical scored byte counts.
// This bounded diagnostic is not an exam loss, a mint rule or a level policy.
func pairPoints(paired, swapped int64) int {
	return 1 + cmp.Compare(swapped, paired)
}

func controlScores(t *testing.T, rows []evalvm.DocEvalResult, blind bool) {
	var points [controlArms]int
	t.Helper()
	if len(rows) != 4*controlSeeds*controlArms {
		t.Fatal("partial results")
	}
	for i := 0; i < len(rows); i += 4 {
		a, b, c, d := rows[i], rows[i+1], rows[i+2], rows[i+3]
		for j, r := range rows[i : i+4] {
			if r.DocIndex != i+j || r.ScoredBytes == 0 || r.ScoredBytes != a.ScoredBytes || r.ScoredSteps != a.ScoredSteps || r.TotalGas != a.TotalGas || r.TraceRoot.IsZero() {
				t.Fatal("unmatched control", i+j)
			}
		}
		paired, swapped := a.TotalMicroNats+b.TotalMicroNats, c.TotalMicroNats+d.TotalMicroNats
		points[i/4%controlArms] += pairPoints(paired, swapped)
		if blind && paired != swapped {
			t.Fatal("prompt-blind predictor benefited", i)
		}
		t.Logf("offset=%d arm=%d bytes=%d gas=%d paired=%d swapped=%d delta=%d", controlStart+i/(4*controlArms), i/4%controlArms, a.ScoredBytes*2, a.TotalGas*2, paired, swapped, swapped-paired)
	}
	// The position arm replaces, never supplements, the value arm.
	rest := 0
	for _, n := range points[:sorting] {
		rest += n
	}
	t.Logf("twice_wins=%v values=%d positions=%d denominator=%d", points, rest+points[sorting], rest+points[families], 2*controlSeeds*families)
}

func TestTrialPositionAndBlindControls(t *testing.T) {
	for _, v := range [][2]string{{"90,11,11,95,10", "41203"}, {"20,10,12,14,16,18,21,22,23,24,25", "0102030405000607080910"}} {
		q := positionTask(question{prompt: "sort ascending, no separators: " + v[0]})
		if q.answer != v[1] {
			t.Fatal("unstable ordering or index width", q)
		}
	}
	docs := controlSet(t, nil)
	b := miner.NewByteUniformBrain()
	for c := '0'; c <= '9'; c++ {
		b.Weights.Tensors[0].Values[c] = evalvm.Scale * 8
	}
	rows := evaluateControls(t, b, evalvm.TierEdge(), docs, 2)
	controlScores(t, rows, true)
}

func TestTrialMultiSeedModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires trusted D2 artifact")
	}
	docs := controlSet(t, localTokenizer(t))
	b, err := miner.LoadBrainWithLimit(path, miner.MaxFlagshipBrainFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	limits := evalvm.TierLimits{TierID: 10, Name: "SPEC002-Flagship", MaxMemoryBytes: uint64(miner.MaxFlagshipBrainFileBytes), MaxGasPerToken: 1 << 32, MaxProgramOps: 8192}
	if _, err = b.ValidateForV11(limits); err != nil {
		t.Fatal(err)
	}
	if _, err = b.ValidateForV11(evalvm.TierEdge()); err == nil {
		t.Fatal("unexpected live admission")
	}
	t.Logf("root=%s", b.WeightRoot().Hex())
	controlScores(t, evaluateControls(t, b, limits, docs, 4), false)
}

func TestTrialOneFamilyCannotDominateControl(t *testing.T) {
	// A single huge loss gap must not outweigh six narrow reversals.
	var total int
	for f := range families {
		if f == sorting {
			total += pairPoints(0, 1<<62)
		} else {
			total += pairPoints(101, 100)
		}
	}
	if total != 2 || pairPoints(0, 0) != 1 || pairPoints(1<<62, 0) != 0 {
		t.Fatal("unbounded or biased paired diagnostic")
	}
}

func TestTrialPositionPapers(t *testing.T) {
	var h history
	rounds := historySize + 2
	if os.Getenv("NOEGESIS_L2_SURVEY") == "1" {
		rounds = historySize + 100
	}
	emit := os.Getenv("NOEGESIS_L2_VECTORS") == "1"
	var prompts [historySize]map[string]bool
	var totals [families]int
	count, spread := 0, 0
	for i := range rounds {
		p, next, err := generateTrial(trialSeed(t, i), levels{}, h, true)
		if err != nil {
			t.Fatal(err)
		}
		checkVolume(t, p)
		seen := make(map[string]bool)
		for _, q := range p.items {
			if seen[q.prompt] || h.contains(q.key) {
				t.Fatal("duplicated control", i)
			}
			for _, prior := range prompts {
				if prior[q.prompt] {
					t.Fatal("repeated prompt", i)
				}
			}
			seen[q.prompt] = true
			if q.family == sorting {
				ids := []byte(q.answer)
				slices.Sort(ids)
				if string(ids) != "01234" {
					t.Fatal("invalid permutation")
				}
			}
		}
		prompts[i%historySize] = seen
		h = next
		if i >= historySize {
			count += len(p.items)
			for f, x := range p.volume {
				totals[f] += x
			}
			spread = max(spread, slices.Max(p.volume[:])-slices.Min(p.volume[:]))
		}
	}
	t.Logf("position rounds=%d items=%d spread=%d volumes=%v", rounds-historySize, count, spread, totals)
	for v := range uint32(maxLevel + 1) {
		var l levels
		for f := range l {
			l[f] = v
		}
		p, _, err := generateTrial(trialSeed(t, 0), l, history{}, true)
		if err != nil {
			t.Fatal(err)
		}
		checkVolume(t, p)
		for _, q := range p.items {
			if q.family == sorting {
				// Invert each permutation, checking width, unique positions and stable ties.
				values := strings.Split(q.prompt[strings.LastIndex(q.prompt, ": ")+2:], ",")
				width := len(strconv.Itoa(len(values) - 1))
				if len(values) != 5+int(v) || len(q.answer) != len(values)*width {
					t.Fatal("invalid permutation width")
				}
				used := make([]bool, len(values))
				prev := -1
				for i := 0; i < len(q.answer); i += width {
					k, err := strconv.Atoi(q.answer[i : i+width])
					if err != nil || k < 0 || k >= len(values) || used[k] {
						t.Fatal("invalid index")
					}
					if prev >= 0 && (values[prev] > values[k] || values[prev] == values[k] && prev > k) {
						t.Fatal("incorrect stable order")
					}
					used[k], prev = true, k
				}
			}
			if emit {
				t.Logf("POSITION\t%d\t%d\t%s\t%s", v, q.family, q.prompt, q.answer)
			}
		}
	}
}
