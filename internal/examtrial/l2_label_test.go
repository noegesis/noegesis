package examtrial

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// Positive controls for the grid's single-digit response channel. Keep
// answerItem, answer boundaries and label balance identical. Separate
// items with the answer visible from ones requiring a translation.
const labelStart = gridStart + 112
const labelRounds = 12

func labelDocs(t *testing.T, tok *evalvm.ByteTokenizer) []evalvm.ExamDocument {
	t.Helper()
	var docs []evalvm.ExamDocument
	var shapes [2]controlShape
	seen := map[[2]int]bool{}
	digest := sha256.New()
	for n := range labelRounds {
		offset := labelStart + n
		g, _, ok := freshGrid(trialSeed(t, offset), seen)
		if !ok || !g.valid() {
			t.Fatal("invalid label grid", offset)
		}
		for arm := range 2 {
			for i, x := range g.x {
				for j := range 2 {
					y := g.x[j^1]
					for flip := range 2 {
						correct := i ^ j ^ flip
						if (x == y) != (correct != flip) {
							t.Fatal("equality key")
						}
						prompt := fmt.Sprintf("%d=%d? no=%d yes=%d", x, y, flip, 1-flip)
						if arm == 1 {
							// Both target digits appear once for each exact pair of operands.
							prompt = fmt.Sprintf("(%d,%d) copy digit %d", x, y, correct)
						}
						for wrong := range 2 {
							q := question{prompt: prompt, answer: strconv.Itoa(correct ^ wrong)}
							k := shape(t, q, tok)
							if n+i+j+flip+wrong == 0 {
								shapes[arm] = k
							}
							if k != shapes[arm] || k.answerBytes != 1 || k.scored != 1 {
								t.Fatal("unmatched labels", arm, k)
							}
							doc, err := q.document(tok)
							if err != nil {
								t.Fatal(err)
							}
							line := fmt.Sprintf("%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s", offset, arm, i, j, flip, wrong, prompt, q.answer)
							fmt.Fprintln(digest, line)
							if os.Getenv("NOEGESIS_L2_VECTORS") == "1" {
								t.Log("LABEL\t" + line)
							}
							docs = append(docs, doc)
						}
					}
				}
			}
		}
	}
	t.Logf("labels=%d docs=%d sha256=%x", labelRounds, len(docs), digest.Sum(nil))
	return docs
}

func checkLabels(t *testing.T, rows []evalvm.DocEvalResult, blind bool) {
	t.Helper()
	if len(rows) != labelRounds*32 {
		t.Fatal("missing label responses")
	}
	for n := range labelRounds {
		for arm := range 2 {
			start := n*32 + arm*16
			var losses [16]int64
			var gap int64
			for i, row := range rows[start : start+16] {
				if row.DocIndex != start+i || row.TotalGas != rows[start].TotalGas || row.TotalGas == 0 || row.ScoredBytes != 1 || row.ScoredSteps != 1 || row.TraceRoot.IsZero() {
					t.Fatal("invalid label result", n, arm, i)
				}
				losses[i] = row.TotalMicroNats
				gap += int64(2*(i%2)-1) * losses[i]
			}
			if blind && gap != 0 {
				t.Fatal("unbalanced labels", n, arm)
			}
			t.Logf("label=%d arm=%d gap=%d losses=%v", labelStart+n, arm, gap, losses)
		}
	}
}

func TestGridLabelsBlind(t *testing.T) {
	b := miner.NewByteUniformBrain()
	for i := range b.Weights.Tensors[0].Values {
		b.Weights.Tensors[0].Values[i] = int32(i) * 1024
	}
	checkLabels(t, evaluateControls(t, b, evalvm.TierEdge(), labelDocs(t, nil), 2), true)
}
func TestGridLabelsModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires trusted local model")
	}
	docs := labelDocs(t, localTokenizer(t))
	b, limits := trustedFilterModel(t, path)
	checkLabels(t, evaluateControls(t, b, limits, docs, 2), false)
}
