package examtrial

import (
	"bytes"
	"crypto/sha256"
	"os"
	"testing"
	"unicode/utf8"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

// Optional offline rehearsal with a trusted D2 model, tokenizer and source
// corpus. The sender identities are simulated. This is not a D2 timing trial.
func TestLocalModelCanary(t *testing.T) {
	path := os.Getenv("NOEGESIS_TRIAL_BRAIN")
	if path == "" {
		t.Skip("requires local model, tokenizer and corpus")
	}
	s := corpusSample(t)
	p := protocol.DefaultExamOracleParams()
	tok := localTokenizer(t)
	brain, err := miner.LoadBrainWithLimit(path, miner.MaxFlagshipBrainFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := brain.ValidateForV11(evalvm.TierEdge()); err == nil {
		t.Fatal("unexpected live Edge admission")
	}
	limits := evalvm.TierLimits{TierID: 10, Name: "SPEC002-Flagship", MaxMemoryBytes: uint64(miner.MaxFlagshipBrainFileBytes), MaxGasPerToken: 1 << 32, MaxProgramOps: 8192}
	var docs []evalvm.ExamDocument
	for _, d := range s.docs[:s.canary] {
		doc, err := evalvm.BuildTokenizedExamDocument(d.hash, d.content, tok, int(p.BatchBytes))
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, doc)
		t.Logf("document=%s steps=%d", d.hash.Hex(), len(doc.Tokens)-1)
	}
	t.Logf("sampled=%d senders=%d tokenizer=%s weight_root=%s", s.size, s.senders, tok.Hash().Hex(), brain.WeightRoot().Hex())
	result, err := evalvm.EvaluateDocuments(brain, docs, limits)
	if err != nil {
		t.Fatal(err)
	}
	if result.TotalScoredBytes != p.TargetCanaryBytes || len(result.Docs) != s.canary || result.TraceRoot.IsZero() {
		t.Fatal("invalid canary result")
	}
	t.Logf("scored_bytes=%d steps=%d total_micro_nats=%d trace=%s", result.TotalScoredBytes, result.TotalScoredSteps, result.TotalMicroNats, result.TraceRoot.Hex())
}

// A boolean step mask cannot score a fraction of a token. Report these
// cases without assigning any split or rounding rule to the protocol.
func TestLocalAnswerBoundaries(t *testing.T) {
	path := os.Getenv("NOEGESIS_TRIAL_TOKENIZER")
	if path == "" {
		t.Skip("requires local tokenizer")
	}
	tok := localTokenizer(t)
	tasks := formalPrefix(t)
	var crossed, start, end, scored int
	for _, task := range tasks {
		body, a, b := answerItem(task)
		scored += checkSegmentedItem(t, tok, task)
		doc, err := evalvm.BuildTokenizedExamDocument(nc.Hash{}, body, tok, evalvm.DefaultBatchBytes)
		if err != nil {
			t.Fatal(err)
		}
		offset := 0
		mixed := false
		for _, width := range doc.StepByteLens {
			next := offset + int(width)
			if offset < a && a < next {
				start++
				mixed = true
			}
			if offset < b && b < next {
				end++
				mixed = true
			}
			offset = next
		}
		if offset != len(body) {
			t.Fatal("tokenizer lost bytes")
		}
		if mixed {
			crossed++
		}
	}
	t.Logf("tokenizer=%s items=%d ambiguous_items=%d crossing_start=%d crossing_end=%d segmented_answer_bytes=%d", tok.Hash().Hex(), len(tasks), crossed, start, end, scored)
}

func localTokenizer(t *testing.T) *evalvm.ByteTokenizer {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("NOEGESIS_TRIAL_TOKENIZER"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := evalvm.ParseHFTokenizerJSON(raw)
	if err != nil {
		tok, err = evalvm.ParseHFTokenizerJSONUTF8(raw)
	}
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// Experiment only: force two boundaries within one continuous document,
// preserving a single BOS and all prompt context. This changes the token
// sequence and would require specification before it could be used for scoring.
func checkSegmentedItem(t *testing.T, tok *evalvm.ByteTokenizer, task miner.FormalTask) int {
	t.Helper()
	raw, a, b := answerItem(task)
	d := evalvm.ExamDocument{Tokens: []uint32{tok.BOS}}
	for i, segment := range [][]byte{raw[:a], raw[a:b], raw[b:]} {
		for _, id := range tok.EncodeGreedyLongest(segment) {
			d.Tokens = append(d.Tokens, id)
			d.StepByteLens = append(d.StepByteLens, uint64(len(tok.Vocab[id])))
			d.ScoreMask = append(d.ScoreMask, i == 1)
		}
	}
	decoded, err := tok.Decode(d.Tokens[1:])
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatal("item not preserved", task.Index, err)
	}
	var answer []byte
	pos := 0
	for j, width := range d.StepByteLens {
		next := pos + int(width)
		if d.ScoreMask[j] {
			if pos < a || next > b {
				t.Fatal("scored outside answer", task.Index)
			}
			answer = append(answer, raw[pos:next]...)
		}
		pos = next
	}
	if string(answer) != task.Expected {
		t.Fatal("lost answer bytes", task.Index)
	}
	return len(answer)
}

func TestTokenSpanningBothBoundaries(t *testing.T) {
	vocab := make([][]byte, 256)
	for i := range vocab {
		vocab[i] = []byte{byte(i)}
	}
	vocab = append(vocab, []byte(" 42\n"))
	tok, err := evalvm.NewByteTokenizer(vocab, 0)
	if err != nil {
		t.Fatal(err)
	}
	task := miner.FormalTask{Prompt: "6 x 7", Expected: "42"}
	body, _, _ := answerItem(task)
	if ids := tok.EncodeGreedyLongest(body); ids[len(ids)-1] != 256 {
		t.Fatal("fixture did not cross boundaries")
	}
	if checkSegmentedItem(t, tok, task) != 2 {
		t.Fatal("wrong byte count")
	}
}

func corpusSample(t *testing.T) selection {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("NOEGESIS_TRIAL_CORPUS"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("corpus_sha256=%x", sha256.Sum256(raw))
	// Keep whole fixed-size UTF-8 documents. Skip a candidate on a split rune.
	var pool []contribution
	seen := make(map[nc.Hash]bool)
	for len(raw) >= 4096 && len(pool) < 200 {
		b := raw[:4096]
		raw = raw[4096:]
		h := documentHash(b)
		if !utf8.Valid(b) || seen[h] {
			continue
		}
		seen[h] = true
		d := document(len(pool), len(b), byte(len(pool)%32))
		d.content, d.hash = b, h
		pool = append(pool, d)
	}
	s := sample(t, pool)
	p := protocol.DefaultExamOracleParams()
	if len(pool) != 200 || !s.sufficient || s.size != p.TargetL1Bytes || s.canary != 4 {
		t.Fatal("incomplete trial corpus", len(pool), s.size, s.canary)
	}
	t.Logf("selected_sha256=%s", sampleDigest(s))
	return s
}

func TestLocalCorpusReplay(t *testing.T) {
	if os.Getenv("NOEGESIS_TRIAL_CORPUS") == "" {
		t.Skip("requires pinned D2 corpus")
	}
	s := corpusSample(t)
	if sampleDigest(s) != "6d5024cbc89ce3e47a01f0672169661a0f8bfbd79a42372974a24c828bb44028" {
		t.Fatal("unexpected sample for D2 corpus 1faec13d")
	}
}
