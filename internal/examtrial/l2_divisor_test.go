package examtrial

import (
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

// Two different gcd labels cannot both divide both original pairs:
// if each is a common divisor of the other pair, each is <= the other.
// Use an independent three-answer diagnostic. The model sees only one
// answer per document, never a list in which to choose the middle value.
// This is a sensitivity check, not an answer-prior-balanced score.
func divisorTrial(t *testing.T, p paper, tok *evalvm.ByteTokenizer) ([3]question, bool) {
	t.Helper()
	for _, q := range p.items {
		if q.family != gcd {
			continue
		}
		d, err := strconv.Atoi(q.answer)
		if err != nil || d <= 0 {
			t.Fatal("invalid reference")
		}
		if d%2 != 0 {
			continue
		}
		triplet := [3]question{q, q, q}
		triplet[1].answer = strconv.Itoa(d / 2)
		triplet[2].answer = strconv.Itoa(d + d/2)
		if !passesFilter(q, triplet[1].answer) || !passesFilter(q, triplet[2].answer) {
			continue
		}
		ref := shape(t, q, tok)
		if ref != shape(t, triplet[1], tok) || ref != shape(t, triplet[2], tok) {
			continue
		}
		return triplet, true
	}
	return [3]question{}, false
}

func commonDivisor(q question) bool {
	var x, y int
	n, err := fmt.Sscanf(q.prompt, "gcd(%d,%d)", &x, &y)
	d, e := strconv.Atoi(q.answer)
	return err == nil && e == nil && n == 2 && d > 0 && x%d == 0 && y%d == 0
}

func divisorDocs(t *testing.T, tok *evalvm.ByteTokenizer, rounds int) []evalvm.ExamDocument {
	t.Helper()
	var h history
	var docs []evalvm.ExamDocument
	for n := range rounds {
		offset := 366 + n
		var l levels
		for i := range l {
			l[i] = uint32(n % (maxLevel + 1))
		}
		p, next, err := generate(trialSeed(t, offset), l, h)
		if err != nil {
			t.Fatal(err)
		}
		h = next
		a, ok := divisorTrial(t, p, tok)
		if !ok {
			t.Fatal("no divisor control", offset)
		}
		for j, q := range a {
			if commonDivisor(q) != (j != 2) {
				t.Fatal("divisibility condition", offset, j)
			}
			if os.Getenv("NOEGESIS_L2_VECTORS") == "1" {
				t.Logf("DIVISOR\t%d\t%d\t%s\t%s", offset, j, q.prompt, q.answer)
			}
			d, err := q.document(tok)
			if err != nil {
				t.Fatal(err)
			}
			docs = append(docs, d)
		}
	}
	return docs
}

func TestProperDivisorControl(t *testing.T) {
	n := 7
	if os.Getenv("NOEGESIS_L2_SURVEY") == "1" {
		n = 112
	}
	docs := divisorDocs(t, nil, n)
	if _, ok := divisorTrial(t, paper{}, nil); ok {
		t.Fatal("empty paper")
	}
	if len(docs) != 3*n {
		t.Fatal("short control")
	}
}

func TestProperDivisorModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires trusted local model")
	}
	const rounds = 14
	docs := divisorDocs(t, localTokenizer(t), rounds)
	b, limits := trustedFilterModel(t, path)
	rows := evaluateControls(t, b, limits, docs, 3)
	if len(rows) != rounds*3 {
		t.Fatal("short trial")
	}
	for i := 0; i < len(rows); i += 3 {
		for j, r := range rows[i : i+3] {
			if r.DocIndex != i+j || r.ScoredBytes == 0 || r.ScoredBytes != rows[i].ScoredBytes || r.ScoredSteps != rows[i].ScoredSteps || r.TotalGas != rows[i].TotalGas || r.TraceRoot.IsZero() {
				t.Fatal("divisor shape", i, j)
			}
		}
		t.Logf("seed=%d correct=%d proper=%d larger=%d", 366+i/3, rows[i].TotalMicroNats, rows[i+1].TotalMicroNats, rows[i+2].TotalMicroNats)
	}
}
