package examtrial

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"
	"time"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

func fixedTrial(t *testing.T) paper {
	t.Helper()
	beacon, err := schedule().beacon(transcript())
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := generate(beacon.seed, levels{}, history{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTrialTokenizer(t *testing.T) {
	if os.Getenv("NOEGESIS_TRIAL_TOKENIZER") == "" {
		t.Skip("requires local tokenizer")
	}
	tok := localTokenizer(t)
	p := fixedTrial(t)
	docs, err := p.documents(tok)
	if err != nil {
		t.Fatal(err)
	}
	steps, scored, answers, mixed := 0, 0, 0, 0
	for i, q := range p.items {
		d := docs[i]
		steps += len(d.ScoreMask)
		raw, a, b := answerItem(miner.FormalTask{Prompt: q.prompt, Expected: q.answer})
		if d.Tokens[0] != tok.BOS || len(d.Tokens) != len(d.ScoreMask)+1 {
			t.Fatal("bad context", i)
		}
		pos := 0
		for j, yes := range d.ScoreMask {
			end := pos + int(d.StepByteLens[j])
			if end > len(raw) || string(tok.Vocab[d.Tokens[j+1]]) != string(raw[pos:end]) || yes != (pos >= a && end <= b) || (pos < a && end > a) || (pos < b && end > b) {
				t.Fatal("ambiguous mask", i, j)
			}
			if yes {
				answers += end - pos
				scored++
			}
			pos = end
		}
		if pos != len(raw) {
			t.Fatal("lost bytes", i)
		}
		pos = 0
		for _, id := range tok.EncodeGreedyLongest(raw) {
			end := pos + len(tok.Vocab[id])
			if pos < a && end > a || pos < b && end > b {
				mixed++
				break
			}
			pos = end
		}
	}
	t.Logf("items=%d steps=%d answer_steps=%d answer_bytes=%d unsegmented_crossings=%d", len(docs), steps, scored, answers, mixed)
}

// Opt-in paired measurement: run the same seven whole tasks in both builds.
// The digest covers all per-step width commitments, totals, gas and traces.
func TestTrialLocalModel(t *testing.T) {
	path := os.Getenv("NOEGESIS_L2_BRAIN")
	if path == "" {
		t.Skip("requires trusted D2 artifact")
	}
	tok := localTokenizer(t)
	p := fixedTrial(t)
	p.items = p.items[:families]
	docs, err := p.documents(tok)
	if err != nil {
		t.Fatal(err)
	}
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
	steps, answers := 0, 0
	for i, d := range docs {
		steps += len(d.ScoreMask)
		answers += len(p.items[i].answer)
	}
	t.Logf("root=%s docs=%d steps=%d answers=%d", b.WeightRoot().Hex(), len(docs), steps, answers)
	before := nc.DomainHashCallCount()
	start := time.Now()
	res, err := evalvm.EvaluateDocuments(b, docs, limits)
	elapsed := time.Since(start)
	count := nc.DomainHashCallCount() - before
	if err != nil {
		t.Fatal(err)
	}
	if res.TotalScoredBytes != uint64(answers) || res.TraceRoot.IsZero() {
		t.Fatal("incomplete result")
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("result_sha256=%x trace=%s gas=%d loss_total=%d hashes=%d elapsed_ms=%d", sha256.Sum256(raw), res.TraceRoot.Hex(), res.TotalGas, res.TotalMicroNats, count, elapsed.Milliseconds())
}
