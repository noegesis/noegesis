package examtrial

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// Candidate registry for offline experiments only. Family order breaks ties.
// The byte scheduler, difficulty range and repetition window are hypotheses,
// not additions to the chain's policy or its level-zero question generator.
const (
	arithmetic = iota
	modular
	gcd
	recurrence
	bitwise
	boolean
	sorting
	families
	historySize = 8
	maxLevel    = 6
	maxDraws    = 64 // per item, including collisions
)

type levels [families]uint32
type question struct {
	family         int
	prompt, answer string
	key            nc.Hash // canonical exercise identity, independent of epoch and ordinal
}
type paper struct {
	items   []question
	volume  [families]int
	retries int
}
type history [historySize]map[nc.Hash]struct{}

func (h history) contains(key nc.Hash) bool {
	for _, set := range h {
		if _, ok := set[key]; ok {
			return true
		}
	}
	return false
}

func candidate(f int, level uint32, r *rand.Rand) question {
	// At level 6 all generated arithmetic still fits signed 64 bits.
	d := int64(level)
	pick := func(n int64) int64 { return r.Int64N(n) }
	ordered := func(n int64) (int64, int64) {
		a, b := pick(n)+2, pick(n)+2
		return min(a, b), max(a, b)
	}
	var prompt, answer, identity string
	switch f {
	case arithmetic:
		a, b := ordered(900 + 500*d)
		c := 100 + pick(900+500*d)
		prompt = fmt.Sprintf("%d*%d+%d", a, b, c)
		answer = strconv.FormatInt(a*b+c, 10)
	case modular:
		modulus := 10001 + pick(80000+10000*d)
		a, e := 2+pick(modulus-2), 3+pick(7+3*d)
		value := int64(1)
		for j := int64(0); j < e; j++ {
			value = value * a % modulus
		}
		prompt = fmt.Sprintf("%d^%d mod %d", a, e, modulus)
		answer = strconv.FormatInt(value, 10)
	case gcd:
		factor := 1000 + pick(9000+1000*d)
		a, b := ordered(300 + 200*d)
		a, b = a*factor, b*factor
		prompt = fmt.Sprintf("gcd(%d,%d)", a, b)
		for b != 0 {
			a, b = b, a%b
		}
		answer = strconv.FormatInt(a, 10)
	case recurrence:
		m := 10000 + pick(80000)
		a, c, x := 2+pick(49), 1+pick(1000), pick(m)
		steps := 3 + d
		prompt = fmt.Sprintf("x=%d; repeat %d: x=(%dx+%d) mod %d; x?", x, steps, a, c, m)
		for j := int64(0); j < steps; j++ {
			x = (a*x + c) % m
		}
		answer = strconv.FormatInt(x, 10)
	case bitwise:
		a, b := ordered(1 << (16 + d))
		mask := 1 + pick(1<<(16+d))
		prompt = fmt.Sprintf("decimal (%d XOR %d) AND %d", a, b, mask)
		answer = strconv.FormatInt((a^b)&mask, 10)
	case boolean:
		// A vector of independent binary inputs avoids the old eight-prompt set.
		width := 10 + int(d)
		a, b, c := pick(1<<width), pick(1<<width), pick(1<<width)
		// Copying a single input of the former AND-NOT/OR expression
		// predicted 7/8 of the bits. Parity needs all three inputs.
		prompt = fmt.Sprintf("bitwise %0*b XOR %0*b XOR %0*b; keep width", width, a, width, b, width, c)
		answer = fmt.Sprintf("%0*b", width, a^b^c)
		operands := []int64{a, b, c}
		slices.Sort(operands)
		identity = fmt.Sprintf("%d:%d,%d,%d", width, operands[0], operands[1], operands[2])
	case sorting:
		values := make([]int, 5+int(d))
		for i := range values {
			values[i] = 10 + r.IntN(90)
		}
		render := func(separator string) string {
			parts := make([]string, len(values))
			for i, v := range values {
				parts[i] = strconv.Itoa(v)
			}
			return strings.Join(parts, separator)
		}
		prompt = "sort ascending, no separators: " + render(",")
		slices.Sort(values)
		answer = render("") // two digits per value, no free delimiters
		identity = answer   // permutations of the same multiset are one exercise
	}
	if identity == "" {
		identity = prompt
	}
	return question{f, prompt, answer, nc.DomainHash("offline/l2/exercise", []byte{byte(f)}, []byte(identity))}
}

// The only history read is the previous eight successful trials. Construct
// a new window on success. A failed draw never partially advances history.
func generate(seed nc.Hash, l levels, prior history) (paper, history, error) {
	return generateTrial(seed, l, prior, false)
}

// Position output is a separate offline arm. Keep the original answer
// representation and its regression vectors available for comparison.
func generateTrial(seed nc.Hash, l levels, prior history, positions bool) (paper, history, error) {
	var out paper
	var rng [families]*rand.Rand
	for f, level := range l {
		if level > maxLevel {
			return paper{}, prior, errors.New("unsupported trial level")
		}
		stream := nc.DomainHash("offline/l2/draw", seed[:], []byte{byte(f), byte(level)})
		rng[f] = rand.New(rand.NewChaCha8(stream))
	}
	seen := make(map[nc.Hash]struct{})
	target := int(protocol.DefaultExamOracleParams().TargetL2AnswerBytes)
	for total := 0; total < target; {
		// Every item has at least one answer byte. No truncation or score padding.
		f := 0
		for i := 1; i < families; i++ {
			if out.volume[i] < out.volume[f] {
				f = i
			}
		}
		accepted := false
		for attempt := 0; attempt < maxDraws; attempt++ {
			q := candidate(f, l[f], rng[f])
			if _, dup := seen[q.key]; dup || prior.contains(q.key) {
				out.retries++
				continue
			}
			if positions && f == sorting {
				q = positionTask(q)
			}
			if q.answer == "" {
				return paper{}, prior, errors.New("empty answer")
			}
			seen[q.key] = struct{}{}
			out.items = append(out.items, q)
			out.volume[f] += len(q.answer)
			total += len(q.answer)
			accepted = true
			break
		}
		if !accepted {
			return paper{}, prior, errors.New("question space exhausted")
		}
	}
	var next history
	next[0] = seen
	copy(next[1:], prior[:historySize-1])
	return out, next, nil
}
