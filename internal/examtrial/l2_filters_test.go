package examtrial

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// Offline falsification controls only. Can a cheap necessary condition
// reject a swapped answer without solving the question? These predicates
// never enter generation, VM loss, eligibility or reward calculation.
func passesFilter(q question, answer string) bool {
	if len(answer) == 0 || len(answer) != len(q.answer) || strings.Trim(answer, "0123456789") != "" {
		return false
	}
	if q.family == sorting {
		raw := strings.Split(q.prompt, ": ")
		if len(raw) != 2 {
			return false
		}
		xs := strings.Split(raw[1], ",")
		if len(answer) != 2*len(xs) {
			return false
		}
		ys := make([]string, len(xs))
		for i := range ys {
			ys[i] = answer[2*i : 2*i+2]
		}
		slices.Sort(xs)
		slices.Sort(ys)
		return slices.Equal(xs, ys)
	}
	fields := strings.FieldsFunc(q.prompt, func(r rune) bool { return r < '0' || r > '9' })
	if q.family == boolean {
		if len(fields) != 3 || strings.Trim(answer, "01") != "" {
			return false
		}
		for _, v := range fields {
			if len(v) != len(answer) {
				return false
			}
		}
		for _, i := range []int{0, len(answer) - 1} {
			if answer[i] != fields[0][i]^fields[1][i]^fields[2][i] {
				return false
			}
		}
		return true
	}
	y, err := strconv.ParseInt(answer, 10, 64)
	if err != nil || strconv.FormatInt(y, 10) != answer {
		return false
	}
	var x [5]int64
	if len(fields) > len(x) {
		return false
	}
	for i, s := range fields {
		x[i], err = strconv.ParseInt(s, 10, 64)
		if err != nil {
			return false
		}
	}
	switch q.family {
	case arithmetic:
		return len(fields) == 3 && y%10 == (x[0]%10*(x[1]%10)+x[2]%10)%10
	case modular:
		return len(fields) == 3 && y < x[2]
	case gcd:
		// Test only divisibility by small constants. Checking both full
		// remainders can distinguish any two distinct greatest divisors.
		if len(fields) != 2 || y == 0 || y > min(x[0], x[1]) {
			return false
		}
		for _, k := range []int64{2, 3, 5} {
			if (y%k == 0) != (x[0]%k == 0 && x[1]%k == 0) {
				return false
			}
		}
		return true
	case recurrence:
		return len(fields) == 5 && y < x[4]
	case bitwise:
		return len(fields) == 3 && y&^x[2] == 0
	}
	return false
}

func filterRejects(pair pairedTasks) bool {
	return !passesFilter(pair[0], pair[1].answer) || !passesFilter(pair[1], pair[0].answer)
}

// Preserve the same list for both keys. State the tie convention, so
// this remains usable even with more than ten two-digit numbers.
func digitOrders(q question) (pair pairedTasks) {
	items := strings.TrimPrefix(q.prompt, "sort ascending, no separators: ")
	for k := range 2 {
		vs := strings.Split(items, ",")
		slices.SortStableFunc(vs, func(a, b string) int { return cmp.Compare(a[k], b[k]) })
		pair[k] = q
		pair[k].prompt = fmt.Sprintf("sort ascending by digit %d (from left), keep input order on ties, no separators: %s", k+1, items)
		pair[k].answer = strings.Join(vs, "")
	}
	return pair
}

// Deterministic first fit in generator order. A map indexes shapes only.
// Do not draw another paper if one family has no match.
func filteredPairs(t *testing.T, p paper, tok *evalvm.ByteTokenizer) (plain, matched [families]pairedTasks) {
	t.Helper()
	type key struct {
		f int
		s controlShape
	}
	seen := make(map[key][]question)
	for _, q := range p.items {
		f := q.family
		if plain[f][0].answer != "" && matched[f][0].answer != "" {
			continue
		}
		if !passesFilter(q, q.answer) {
			t.Fatal("reference failed", q)
		}
		k := key{f, shape(t, q, tok)}
		for _, prev := range seen[k] {
			if prev.answer == q.answer {
				continue
			}
			pair := pairedTasks{prev, q}
			if plain[f][0].answer == "" {
				plain[f] = pair
			}
			if f == sorting {
				break
			}
			if !filterRejects(pair) {
				matched[f] = pair
				break
			}
		}
		seen[k] = append(seen[k], q)
		if f == sorting && matched[f][0].answer == "" {
			pair := digitOrders(q)
			if pair[0].answer != pair[1].answer && shape(t, pair[0], tok) == shape(t, pair[1], tok) {
				matched[f] = pair
			}
		}
	}
	for i := range families {
		if plain[i][0].answer == "" || matched[i][0].answer == "" || filterRejects(matched[i]) {
			t.Fatal("no valid pair", i)
		}
	}
	return
}

func filterDocs(t *testing.T, tok *evalvm.ByteTokenizer, rounds int) []evalvm.ExamDocument {
	t.Helper()
	var h history
	var docs []evalvm.ExamDocument
	var rejected [families]int
	digest := sha256.New()
	for n := range rounds {
		offset := 254 + n
		var l levels
		for i := range l {
			l[i] = uint32(n % (maxLevel + 1))
		}
		p, next, err := generate(trialSeed(t, offset), l, h)
		if err != nil {
			t.Fatal(err)
		}
		h = next
		checkVolume(t, p)
		a, b := filteredPairs(t, p, tok)
		for f := range families {
			if filterRejects(a[f]) {
				rejected[f]++
			}
			for arm, pair := range []pairedTasks{a[f], b[f]} {
				ref := shape(t, pair[0], tok)
				for side := range 2 {
					for i, q := range pair {
						q.answer = pair[i^side].answer
						if (q.answer == pair[i].answer) != (side == 0) || shape(t, q, tok) != ref || ((side == 0 || arm == 1) && !passesFilter(q, q.answer)) {
							t.Fatal("unbalanced or invalid control", offset, f)
						}
						line := fmt.Sprintf("%d\t%d\t%d\t%d\t%d\t%s\t%s", offset, f, arm, side, i, q.prompt, q.answer)
						fmt.Fprintln(digest, line)
						if os.Getenv("NOEGESIS_L2_VECTORS") == "1" {
							t.Log("FILTER\t" + line)
						}
						if arm == 1 {
							d, err := q.document(tok)
							if err != nil {
								t.Fatal(err)
							}
							docs = append(docs, d)
						}
					}
				}
			}
		}
	}
	if tok == nil && rounds == 112 && fmt.Sprintf("%x", digest.Sum(nil)) != "83a176240304faf17b7123ddb2b0a50e273b66ce0c0f08fe542faf6c1a739a63" {
		t.Fatal("survey selection changed")
	}
	t.Logf("rounds=%d eligible_pairs=%d rejected_plain=%v sha256=%x", rounds, rounds*families, rejected, digest.Sum(nil))
	return docs
}

func TestFilterProbe(t *testing.T) {
	rounds := 7
	if os.Getenv("NOEGESIS_L2_SURVEY") == "1" {
		rounds = 112
	}
	docs := filterDocs(t, nil, rounds)
	if len(docs) != rounds*4*families {
		t.Fatal("short trial")
	}
	b := miner.NewByteUniformBrain()
	for i := range b.Weights.Tensors[0].Values {
		b.Weights.Tensors[0].Values[i] = int32(i) * 1024
	}
	checkFilterScores(t, evaluateControls(t, b, evalvm.TierEdge(), docs, 2), rounds, true)
}

func checkFilterScores(t *testing.T, rows []evalvm.DocEvalResult, rounds int, blind bool) {
	if len(rows) != rounds*4*families {
		t.Fatal("short trial")
	}
	for i := 0; i < len(rows); i += 4 {
		var scores [4]int64
		for j, r := range rows[i : i+4] {
			if r.DocIndex != i+j || r.TotalGas != rows[i].TotalGas || r.ScoredSteps != rows[i].ScoredSteps || r.ScoredBytes != rows[i].ScoredBytes || r.ScoredBytes == 0 || r.TraceRoot.IsZero() {
				t.Fatal("mismatched result", i, j)
			}
			scores[j] = r.TotalMicroNats
		}
		gap := scores[2] + scores[3] - scores[0] - scores[1]
		if blind && gap != 0 {
			t.Fatal("answer prior", gap)
		}
		if !blind {
			t.Logf("offset=%d family=%d gap=%d scores=%v", 254+i/(families*4), i/4%families, gap, scores)
		}
	}
}

func TestFilterModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires trusted local model")
	}
	const rounds = 14
	docs := filterDocs(t, localTokenizer(t), rounds)
	b, limits := trustedFilterModel(t, path)
	checkFilterScores(t, evaluateControls(t, b, limits, docs, 3), rounds, false)
}

func trustedFilterModel(t *testing.T, path string) (*evalvm.Brain, evalvm.TierLimits) {
	t.Helper()
	b, err := miner.LoadBrainWithLimit(path, miner.MaxFlagshipBrainFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	limits := evalvm.TierLimits{TierID: 10, Name: "SPEC002-Flagship", MaxMemoryBytes: uint64(miner.MaxFlagshipBrainFileBytes), MaxGasPerToken: 1 << 32, MaxProgramOps: 8192}
	if _, err = b.ValidateForV11(limits); err != nil {
		t.Fatal(err)
	}
	if _, err = b.ValidateForV11(evalvm.TierEdge()); err == nil {
		t.Fatal("unexpected Edge admission")
	}
	t.Logf("root=%s", b.WeightRoot().Hex())
	return b, limits
}

// The middle field is an incorrect answer which nevertheless satisfies
// the cheap rule. This checks that a probe does not become a full oracle.
func TestFilterNegativeControls(t *testing.T) {
	for f, tc := range []struct{ prompt, right, plausible, impossible string }{
		{"12*15+23", "203", "103", "204"},
		{"5^3 mod 37", "14", "18", "37"},
		{"gcd(84,126)", "42", "24", "43"},
		{"x=10; repeat 3: x=(2x+1) mod 50; x?", "37", "41", "51"},
		{"decimal (52 XOR 32) AND 28", "20", "12", "13"},
		{"bitwise 001 XOR 111 XOR 010; keep width", "100", "110", "101"},
		{"sort ascending, no separators: 28,11,28", "112828", "281128", "111128"},
	} {
		q := question{family: f, prompt: tc.prompt, answer: tc.right}
		if !passesFilter(q, tc.right) || !passesFilter(q, tc.plausible) || passesFilter(q, tc.impossible) || passesFilter(q, "") {
			t.Fatal(f, tc)
		}
	}
}
