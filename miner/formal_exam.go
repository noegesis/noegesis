package miner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	DomainLayer2Formal   = "noegesis/v0/layer2-formal"
	DomainLayer2ExamRoot = "noegesis/v0/layer2-exam-root"
)

var (
	ErrInvalidFormalSuite = errors.New("miner: invalid or tampered Layer 2 formal exam suite")
)

// FormalTask is a single zero-oracle, deterministically generated formal math,
// logic, or algorithmic reasoning problem seeded by blockhash(H_exam).
type FormalTask struct {
	Index         int    `json:"index"`
	Category      string `json:"category"`
	Prompt        string `json:"prompt"`
	Expected      string `json:"expected"`
	CanonicalLine string `json:"canonical_line"`
}

// FormalExamSuite is a complete Layer 2 zero-oracle exam suite deterministically
// derived solely from (Epoch, FutureBlockHash). Every Neuron on Earth generates
// the exact same suite bit-for-bit at H_exam with zero external feeds or trust.
type FormalExamSuite struct {
	Epoch           uint64         `json:"epoch"`
	FutureBlockHash ncrypto.Hash   `json:"future_block_hash"`
	ExamRoot        ncrypto.Hash   `json:"exam_root"`
	TaskCount       int            `json:"task_count"`
	ByteLen         int            `json:"byte_len"`
	CategoryCounts  map[string]int `json:"category_counts"`
	Tasks           []FormalTask   `json:"tasks"`
	RawBytes        []byte         `json:"-"`
}

// FormalTaskOutcome records one pure-integer autoregressive ExactMatch check.
type FormalTaskOutcome struct {
	Index     int    `json:"index"`
	Category  string `json:"category"`
	Prompt    string `json:"prompt"`
	Expected  string `json:"expected"`
	Generated string `json:"generated"`
	Solved    bool   `json:"solved"`
}

// FormalExactMatchReport summarizes pure-integer ExactMatch reasoning accuracy
// beyond cross-entropy on a Layer 2 FormalExamSuite.
type FormalExactMatchReport struct {
	ExamRoot       ncrypto.Hash        `json:"exam_root"`
	Solved         int                 `json:"solved"`
	Total          int                 `json:"total"`
	AccuracyBps    int                 `json:"accuracy_bps"`
	CategorySolved map[string]int      `json:"category_solved"`
	CategoryTotal  map[string]int      `json:"category_total"`
	Outcomes       []FormalTaskOutcome `json:"outcomes"`
}

// sha256CTR is a zero-dependency, ISA-independent deterministic PRNG driven
// exclusively by SHA-256 counter blocks so every CPU generates identical tasks.
type sha256CTR struct {
	seed    ncrypto.Hash
	counter uint64
	buf     [32]byte
	pos     int
}

func newSHA256CTR(epoch uint64, futureBlockHash ncrypto.Hash) *sha256CTR {
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	seed := ncrypto.DomainHash(DomainLayer2Formal, epBuf[:], futureBlockHash[:])
	return &sha256CTR{seed: seed, pos: 32}
}

func (r *sha256CTR) nextU64() uint64 {
	if r.pos+8 > len(r.buf) {
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], r.counter)
		r.counter++
		r.buf = ncrypto.DomainHash(DomainLayer2Formal, r.seed[:], ctr[:])
		r.pos = 0
	}
	v := binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8])
	r.pos += 8
	return v
}

func (r *sha256CTR) intRange(lo, hi int64) int64 {
	if hi <= lo {
		return lo
	}
	span := uint64(hi - lo + 1)
	return lo + int64(r.nextU64()%span)
}

func intGCD(a, b int64) int64 {
	if a < 0 {
		a = -a
	}
	if b < 0 {
		b = -b
	}
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func modPowInt64(base, exp, mod int64) int64 {
	if mod <= 1 {
		return 0
	}
	res := int64(1)
	b := ((base % mod) + mod) % mod
	e := exp
	for e > 0 {
		if (e & 1) == 1 {
			res = (res * b) % mod
		}
		b = (b * b) % mod
		e >>= 1
	}
	return res
}

// GenerateLayer2FormalExam deterministically synthesizes numTasks zero-oracle
// math, modular algebra, bitwise logic, boolean SAT, recurrence, and sorting
// problems from (epoch, futureBlockHash) per Axiom 2 & Gene 3.
func GenerateLayer2FormalExam(epoch uint64, futureBlockHash ncrypto.Hash, numTasks int) (*FormalExamSuite, error) {
	if futureBlockHash.IsZero() {
		return nil, fmt.Errorf("%w: zero future block hash", ErrInvalidFormalSuite)
	}
	if numTasks <= 0 {
		numTasks = 28 // 4 tasks per category across 7 formal domains
	}
	if numTasks > 512 {
		numTasks = 512
	}

	rng := newSHA256CTR(epoch, futureBlockHash)
	tasks := make([]FormalTask, 0, numTasks)
	catCounts := make(map[string]int)
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "# Noegesis Layer 2 Formal Exam | Epoch %d | Seed %s\n", epoch, futureBlockHash.Hex()[:16])

	for i := 0; i < numTasks; i++ {
		var cat, prompt, expected string
		switch i % 7 {
		case 0: // Multi-term exact integer arithmetic
			cat = "arith"
			a := rng.intRange(11, 97)
			b := rng.intRange(3, 19)
			c := rng.intRange(5, 89)
			ans := a*b + c
			prompt = fmt.Sprintf("Compute: (%d * %d) + %d = ", a, b, c)
			expected = fmt.Sprintf("%d", ans)

		case 1: // Modular exponentiation
			cat = "modpow"
			base := rng.intRange(2, 17)
			exp := rng.intRange(3, 9)
			mod := rng.intRange(7, 31)
			ans := modPowInt64(base, exp, mod)
			prompt = fmt.Sprintf("Compute: (%d^%d) mod %d = ", base, exp, mod)
			expected = fmt.Sprintf("%d", ans)

		case 2: // Euclidean GCD
			cat = "gcd"
			g := rng.intRange(2, 17)
			a := g * rng.intRange(3, 29)
			b := g * rng.intRange(3, 29)
			ans := intGCD(a, b)
			prompt = fmt.Sprintf("Compute: gcd(%d, %d) = ", a, b)
			expected = fmt.Sprintf("%d", ans)

		case 3: // Linear modular recurrence
			cat = "recurrence"
			x0 := rng.intRange(1, 9)
			x1 := rng.intRange(1, 9)
			c := rng.intRange(1, 4)
			d := rng.intRange(1, 4)
			mod := rng.intRange(11, 29)
			x2 := (c*x1 + d*x0) % mod
			x3 := (c*x2 + d*x1) % mod
			x4 := (c*x3 + d*x2) % mod
			prompt = fmt.Sprintf("Recurrence: x0=%d, x1=%d, x[n]=(%d*x[n-1]+%d*x[n-2]) mod %d. x[4] = ", x0, x1, c, d, mod)
			expected = fmt.Sprintf("%d", x4)

		case 4: // Bitwise XOR/AND hex circuit
			cat = "bitwise"
			a := uint16(rng.intRange(0x100, 0xFFF))
			b := uint16(rng.intRange(0x100, 0xFFF))
			mask := uint16(rng.intRange(0x03F, 0x7FF))
			ans := (a ^ b) & mask
			prompt = fmt.Sprintf("Bitwise hex: (0x%03X ^ 0x%03X) & 0x%03X = 0x", a, b, mask)
			expected = fmt.Sprintf("%X", ans)

		case 5: // 3-variable boolean circuit evaluation
			cat = "boolean"
			p := rng.intRange(0, 1)
			q := rng.intRange(0, 1)
			r := rng.intRange(0, 1)
			notQ := int64(1) - q
			ans := (p & notQ) ^ r
			prompt = fmt.Sprintf("Logic: P=%d, Q=%d, R=%d => ((P AND NOT Q) XOR R) = ", p, q, r)
			expected = fmt.Sprintf("%d", ans)

		case 6: // Deterministic integer array sorting
			cat = "sort"
			nums := make([]int, 5)
			for k := range nums {
				nums[k] = int(rng.intRange(1, 99))
			}
			sorted := append([]int(nil), nums...)
			sort.Ints(sorted)
			prompt = fmt.Sprintf("Sort ascending: [%d, %d, %d, %d, %d] => [", nums[0], nums[1], nums[2], nums[3], nums[4])
			expected = fmt.Sprintf("%d, %d, %d, %d, %d]", sorted[0], sorted[1], sorted[2], sorted[3], sorted[4])
		}

		line := prompt + expected
		catCounts[cat]++
		tasks = append(tasks, FormalTask{
			Index:         i,
			Category:      cat,
			Prompt:        prompt,
			Expected:      expected,
			CanonicalLine: line,
		})
		raw.WriteString(line)
		raw.WriteByte('\n')
	}

	rawBytes := raw.Bytes()
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	examRoot := ncrypto.DomainHash(DomainLayer2ExamRoot, epBuf[:], futureBlockHash[:], rawBytes)

	return &FormalExamSuite{
		Epoch:           epoch,
		FutureBlockHash: futureBlockHash,
		ExamRoot:        examRoot,
		TaskCount:       len(tasks),
		ByteLen:         len(rawBytes),
		CategoryCounts:  catCounts,
		Tasks:           tasks,
		RawBytes:        rawBytes,
	}, nil
}

// VerifyFormalSuiteIntegrity independently re-derives the Layer 2 suite from
// (Epoch, FutureBlockHash, TaskCount) and asserts bit-exact ExamRoot & RawBytes.
func VerifyFormalSuiteIntegrity(suite *FormalExamSuite) error {
	if suite == nil || suite.TaskCount <= 0 || len(suite.Tasks) != suite.TaskCount {
		return ErrInvalidFormalSuite
	}
	rebuilt, err := GenerateLayer2FormalExam(suite.Epoch, suite.FutureBlockHash, suite.TaskCount)
	if err != nil {
		return err
	}
	if rebuilt.ExamRoot != suite.ExamRoot || !bytes.Equal(rebuilt.RawBytes, suite.RawBytes) {
		return fmt.Errorf("%w: ExamRoot or RawBytes mismatch", ErrInvalidFormalSuite)
	}
	return nil
}

// EvaluateFormalExactMatch executes deterministic pure-integer greedy generation
// over Layer 2 formal reasoning prompts and scores ExactMatch accuracy against
// mathematically verified answers (completely beyond cross-entropy).
func EvaluateFormalExactMatch(
	brain *evalvm.Brain,
	tok *evalvm.ByteTokenizer,
	suite *FormalExamSuite,
	limits evalvm.TierLimits,
	maxTasks int,
) (*FormalExactMatchReport, error) {
	if err := VerifyFormalSuiteIntegrity(suite); err != nil {
		return nil, err
	}
	n := len(suite.Tasks)
	if maxTasks > 0 && maxTasks < n {
		n = maxTasks
	}

	rep := &FormalExactMatchReport{
		ExamRoot:       suite.ExamRoot,
		Total:          n,
		CategorySolved: make(map[string]int),
		CategoryTotal:  make(map[string]int),
		Outcomes:       make([]FormalTaskOutcome, 0, n),
	}

	for i := 0; i < n; i++ {
		task := suite.Tasks[i]
		rep.CategoryTotal[task.Category]++

		var promptToks []uint32
		var genSteps int
		if tok != nil {
			promptToks = append([]uint32{tok.BOS}, tok.EncodeGreedyLongest([]byte(task.Prompt))...)
			expToks := tok.EncodeGreedyLongest([]byte(task.Expected))
			genSteps = len(expToks) + 2
			if genSteps < 4 {
				genSteps = 4
			}
			if genSteps > 20 {
				genSteps = 20
			}
		} else {
			promptToks = make([]uint32, len(task.Prompt))
			for j := 0; j < len(task.Prompt); j++ {
				promptToks[j] = uint32(task.Prompt[j])
			}
			genSteps = len(task.Expected) + 1
		}

		res, err := evalvm.InferGreedy(brain, promptToks, genSteps, 1, limits)
		if err != nil {
			return nil, fmt.Errorf("formal exact-match task %d (%s): %w", i, task.Category, err)
		}

		var genText string
		if tok != nil {
			dec, err := tok.Decode(res.GeneratedTokens)
			if err == nil {
				genText = string(dec)
			}
		} else {
			b := make([]byte, len(res.GeneratedTokens))
			for j, tid := range res.GeneratedTokens {
				b[j] = byte(tid)
			}
			genText = string(b)
		}

		// Trim optional leading space or trailing newline/punctuation for exact answer comparison
		cleaned := strings.TrimLeft(genText, " ")
		if nl := strings.IndexByte(cleaned, '\n'); nl >= 0 {
			cleaned = cleaned[:nl]
		}
		cleaned = strings.TrimSpace(cleaned)
		solved := cleaned == task.Expected || strings.HasPrefix(cleaned, task.Expected+" ") || strings.HasPrefix(cleaned, task.Expected+"\n")
		if solved {
			rep.Solved++
			rep.CategorySolved[task.Category]++
		}
		rep.Outcomes = append(rep.Outcomes, FormalTaskOutcome{
			Index:     task.Index,
			Category:  task.Category,
			Prompt:    task.Prompt,
			Expected:  task.Expected,
			Generated: cleaned,
			Solved:    solved,
		})
	}

	if rep.Total > 0 {
		rep.AccuracyBps = (rep.Solved * 10000) / rep.Total
	}
	return rep, nil
}
