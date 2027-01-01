package examtrial

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// A proper common divisor is necessarily smaller than the true GCD.
// Instead of comparing two numbers, keep the proposed divisor fixed and
// vary the operands. This is an offline diagnostic, never an exam rule.
const gridStart = 478 // after the 112 divisor controls (366..477)
const gridRounds = 24
const matchedStart = labelStart + labelRounds

type divisorGrid struct {
	x, y [2]int
	d    int
}

func drawGrid(r *rand.Rand) divisorGrid {
	// Six distinct primes > 100 keep every quotient odd and free of
	// small factors. All products fit in six decimal digits on every arch.
	primes := [...]int{101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199}
	r.Shuffle(len(primes), func(i, j int) { primes[i], primes[j] = primes[j], primes[i] })
	d := 11 + 2*r.IntN(5)
	return divisorGrid{[2]int{d * primes[0] * primes[2], d * primes[1] * primes[3]},
		[2]int{d * primes[0] * primes[4], d * primes[1] * primes[5]}, d}
}

// The two diagonal questions are false. Off-diagonal questions are true.
// Each operand therefore occurs equally often with both correct labels.
// Independently validate the arithmetic and the cheap predicates.
func (g divisorGrid) valid() bool {
	if g.d < 10 || g.d > 99 {
		return false
	}
	for i, x := range g.x {
		for j, y := range g.y {
			if x < 100000 || x > 999999 || y < 100000 || y > 999999 || x%g.d != 0 || y%g.d != 0 {
				return false
			}
			for k := 2; k <= 100; k++ {
				if (x/g.d)%k == 0 || (y/g.d)%k == 0 {
					return false
				}
			}
			a, b := x, y
			for b != 0 {
				a, b = b, a%b
			}
			if (a == g.d) != (i != j) {
				return false
			}
		}
	}
	return true
}

// A shared factor can put false pairs closer together. Match the histogram
// of normalized distances within each grid, so even a lookup table keyed by
// (divisor, distance bucket, encoding) cannot favor a label. This does not
// rule out shortcuts using finer distances or other joint features.
func (g divisorGrid) matched() bool {
	var counts [8]int
	for i, x := range g.x {
		for j, y := range g.y {
			hi, lo := max(x, y), min(x, y)
			counts[8*(hi-lo)/hi] += 2*(i^j) - 1
		}
	}
	return counts == [8]int{}
}

// Reject the entire grid before inserting anything. A collision in a
// single corner must not affect the history used by the next draw.
func freshGrid(seed [32]byte, seen map[[2]int]bool) (divisorGrid, int, bool) {
	return drawFreshGrid(seed, seen, false)
}

func drawFreshGrid(seed [32]byte, seen map[[2]int]bool, match bool) (divisorGrid, int, bool) {
	r := rand.New(rand.NewChaCha8(seed))
next:
	for attempt := range maxDraws {
		g := drawGrid(r)
		if match && !g.matched() {
			continue
		}
		var keys [4][2]int
		for i, x := range g.x {
			for j, y := range g.y {
				pair := [2]int{min(x, y), max(x, y)}
				if seen[pair] {
					continue next
				}
				keys[2*i+j] = pair
			}
		}
		for _, k := range keys {
			seen[k] = true
		}
		return g, attempt, true
	}
	return divisorGrid{}, maxDraws, false
}

func gridDocuments(t *testing.T, tok *evalvm.ByteTokenizer, rounds int) []evalvm.ExamDocument {
	t.Helper()
	var docs []evalvm.ExamDocument
	seen := make(map[[2]int]bool)
	// Exclude every pair in the original unfiltered survey, including
	// reversed operands, before drawing from fresh seeds.
	for offset := gridStart; offset < labelStart; offset++ {
		if _, _, ok := freshGrid(trialSeed(t, offset), seen); !ok {
			t.Fatal("incomplete prior survey", offset)
		}
	}
	prior := len(seen)
	digest := sha256.New()
	retries := 0
	for n := range rounds {
		offset := matchedStart + n
		g, rejected, ok := drawFreshGrid(trialSeed(t, offset), seen, true)
		retries += rejected
		if !ok || !g.valid() || !g.matched() {
			t.Fatal("invalid grid", offset)
		}
		var key controlShape
		for i, x := range g.x {
			for j, y := range g.y {
				for flip := range 2 {
					// Each exact prompt is evaluated with both answers. Reversing the
					// answer key keeps label preference separate from factual accuracy.
					prompt := fmt.Sprintf("gcd(%d,%d)=%d? no=%d yes=%d", x, y, g.d, flip, 1-flip)
					for wrong := range 2 {
						q := question{family: gcd, prompt: prompt, answer: strconv.Itoa(i ^ j ^ flip ^ wrong)}
						size := shape(t, q, tok)
						if i+j+flip+wrong == 0 {
							key = size
						}
						if size != key || size.answerBytes != 1 || size.scored != 1 {
							t.Fatal("unequal shape", offset, key, size)
						}
						doc, err := q.document(tok)
						if err != nil {
							t.Fatal(err)
						}
						docs = append(docs, doc)
						line := fmt.Sprintf("%d\t%d\t%d\t%d\t%d\t%s\t%s", offset, i, j, flip, wrong, prompt, q.answer)
						fmt.Fprintln(digest, line)
						if os.Getenv("NOEGESIS_L2_VECTORS") == "1" {
							t.Log("GRID\t" + line)
						}
					}
				}
			}
		}
	}
	if len(seen)-prior != 4*rounds {
		t.Fatal("repeated operands")
	}
	t.Logf("grids=%d documents=%d retries=%d sha256=%x", rounds, len(docs), retries, digest.Sum(nil))
	return docs
}

func checkGridRows(t *testing.T, rows []evalvm.DocEvalResult, rounds int, blind bool) {
	t.Helper()
	if len(rows) != rounds*16 {
		t.Fatal("incomplete grid")
	}
	for n := range rounds {
		batch := rows[n*16 : (n+1)*16]
		var losses [16]int64
		var gaps [2]int64
		for k, row := range batch {
			if row.DocIndex != 16*n+k || row.TotalGas != batch[0].TotalGas || row.TotalGas == 0 || row.ScoredBytes != 1 || row.ScoredSteps != 1 || row.TraceRoot.IsZero() {
				t.Fatal("bad grid result", n, k)
			}
			losses[k] = row.TotalMicroNats
			gaps[(k/2)%2] += int64(2*(k%2)-1) * losses[k]
		}
		if blind && gaps != [2]int64{} {
			t.Fatal("label prior leaked into paired loss", n, gaps)
		}
		t.Logf("grid=%d gaps=%v losses=%v", matchedStart+n, gaps, losses)
	}
}

func TestDivisorGridBlind(t *testing.T) {
	// Both diagonal differences are small, both off-diagonal ones
	// are large. Balancing just the operand frequencies would miss this.
	if (divisorGrid{x: [2]int{110011, 330033}, y: [2]int{111111, 332233}}).matched() {
		t.Fatal("distance shortcut survived")
	}
	seed := trialSeed(t, gridStart)
	g := drawGrid(rand.New(rand.NewChaCha8(seed)))
	seen := map[[2]int]bool{{min(g.x[1], g.y[1]), max(g.x[1], g.y[1])}: true}
	if next, n, ok := freshGrid(seed, seen); !ok || n == 0 || next == g || len(seen) != 5 {
		t.Fatal("partial grid retained")
	}
	r := rand.New(rand.NewChaCha8(seed))
	for range maxDraws {
		v := drawGrid(r)
		seen[[2]int{min(v.x[0], v.y[0]), max(v.x[0], v.y[0])}] = true
	}
	size := len(seen)
	if _, n, ok := freshGrid(seed, seen); ok || n != maxDraws || len(seen) != size {
		t.Fatal("did not stop on exhausted history")
	}
	if !g.valid() {
		t.Fatal(g)
	}
	changed := g
	changed.y[0]++
	if changed.valid() {
		t.Fatal("accepted a nondivisor")
	}
	changed = g
	changed.x[0] = changed.x[1]
	if changed.valid() {
		t.Fatal("accepted constant row")
	}
	changed = g
	changed.x[0], changed.x[1] = changed.x[1], changed.x[0]
	if changed.valid() {
		t.Fatal("accepted reversed truth labels")
	}
	rounds := gridRounds
	if os.Getenv("NOEGESIS_L2_SURVEY") == "1" {
		rounds = 112
	}
	docs := gridDocuments(t, nil, rounds)
	b := miner.NewByteUniformBrain()
	for i := range b.Weights.Tensors[0].Values {
		b.Weights.Tensors[0].Values[i] = int32(i) * 1024
	}
	checkGridRows(t, evaluateControls(t, b, evalvm.TierEdge(), docs, 2), rounds, true)
}

func TestDivisorGridModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires trusted local model")
	}
	docs := gridDocuments(t, localTokenizer(t), gridRounds)
	b, limits := trustedFilterModel(t, path)
	checkGridRows(t, evaluateControls(t, b, limits, docs, 2), gridRounds, false)
}
