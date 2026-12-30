package examtrial

import (
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"testing"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func TestTrialWindowAndExhaustion(t *testing.T) {
	seed := trialSeed(t, 0)
	var h history
	stream := nc.DomainHash("offline/l2/draw", seed[:], []byte{arithmetic, 0})
	rng := rand.New(rand.NewChaCha8(stream))
	oldest := make(map[nc.Hash]struct{})
	for range maxDraws {
		oldest[candidate(arithmetic, 0, rng).key] = struct{}{}
	}
	h[historySize-1] = maps.Clone(oldest)
	for _, l := range []levels{{}, {sorting: maxLevel + 1}} {
		p, after, err := generate(seed, l, h)
		if err == nil || !reflect.DeepEqual(p, paper{}) || !reflect.DeepEqual(h, after) || !maps.Equal(h[historySize-1], oldest) {
			t.Fatal("failed draw advanced history or issued a partial paper")
		}
	}
	_, expired, err := generate(trialSeed(t, 1), levels{}, h)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _, err := generate(seed, levels{}, expired)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := oldest[fresh.items[0].key]; !ok {
		t.Fatal("expired item remained excluded")
	}
	// Reusing a beacon must not replay an accepted paper on exhaustion.
	if _, _, err = generate(trialSeed(t, 1), levels{}, expired); err == nil {
		t.Fatal("replayed a full paper")
	}
}

func TestTrialBandBoundaries(t *testing.T) {
	params := protocol.DefaultExamOracleParams()
	low, high := params.L2BandLowMicroNats, params.L2BandHighMicroNats
	current := levels{2, 2, 2, 2, 0, 0, 1}
	s := sheet{{low*3 - 1, 3}, {low * 3, 3}, {high * 3, 3}, {high*3 + 1, 3}, {high + 1, 1}, {0, 1}, {high*3 - 1, 3}}
	if next, err := nextLevels(current, s); err != nil || next != (levels{3, 2, 2, 1, 0, 1, 1}) {
		t.Fatal(next, err)
	}
	current[sorting] = maxLevel
	for _, bad := range []familyTotals{{0, 1}, {0, 0}, {-1, 10}} {
		s[sorting] = bad
		if got, err := nextLevels(current, s); err == nil || got != current {
			t.Fatal("partial difficulty change", bad, got)
		}
	}
}

func TestTrialFullReplay(t *testing.T) {
	p := fixedTrial(t)
	b, err := schedule().beacon(transcript())
	if err != nil {
		t.Fatal(err)
	}
	brain := miner.NewByteUniformBrain()
	for i := range brain.Weights.Tensors[0].Values {
		brain.Weights.Tensors[0].Values[i] = int32(i) * 1024
	}
	next, h, r, err := runBaseline(b.seed, levels{}, history{}, brain)
	if err != nil {
		t.Fatal(err)
	}
	if len(h[0]) != len(p.items) || int(r.TotalScoredBytes) != checkVolume(t, p) {
		t.Fatal("partial baseline")
	}
	docs, err := p.documents(nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range docs {
		q := p.items[i]
		start := len(q.prompt) + len("\nA: ")
		for j, m := range d.ScoreMask {
			if m != (j+1 >= start && j+1 < start+len(q.answer)) {
				t.Fatal("wrong answer mask", i, j)
			}
		}
	}
	var wg sync.WaitGroup
	for worker := range 2 {
		wg.Go(func() {
			lo, hi := len(docs)*worker/2, len(docs)*(worker+1)/2
			sub, err := evalvm.EvaluateDocuments(brain, docs[lo:hi], evalvm.TierEdge())
			if err != nil {
				t.Error(err)
				return
			}
			for j, d := range sub.Docs {
				d.DocIndex += lo
				for k := range d.Batches {
					d.Batches[k].DocIndex += lo
				}
				if !reflect.DeepEqual(d, r.Docs[lo+j]) {
					t.Error("shard divergence", lo+j)
					return
				}
			}
		})
	}
	wg.Wait()
	if r.TraceRoot.Hex() != "59f1108c9fd18bdc45644e0512f3b849015ca6f7db29a52deb5677e23034962a" || r.TotalGas != 178872576 || r.TotalMicroNats != 239994887866 || next != (levels{}) {
		t.Fatal("offline baseline vector drift")
	}
	t.Logf("tasks=%d bytes=%d loss=%d gas=%d trace=%s next=%v", len(p.items), r.TotalScoredBytes, r.TotalMicroNats, r.TotalGas, r.TraceRoot.Hex(), next)
	for i, tamper := range []func(*evalvm.MultiDocEvalResult){
		func(f *evalvm.MultiDocEvalResult) { f.Docs = f.Docs[1:] },
		func(f *evalvm.MultiDocEvalResult) { f.Docs[0], f.Docs[1] = f.Docs[1], f.Docs[0] },
		func(f *evalvm.MultiDocEvalResult) { f.Docs[0].ContentHash[0] ^= 1 },
		func(f *evalvm.MultiDocEvalResult) { f.Docs[0].ScoredBytes++ },
		func(f *evalvm.MultiDocEvalResult) { f.Docs[0].ScoredSteps = 0 },
		func(f *evalvm.MultiDocEvalResult) { f.Docs[0].TotalMicroNats = -1 },
		func(f *evalvm.MultiDocEvalResult) { f.Batches[0].ByteCount++ },
		func(f *evalvm.MultiDocEvalResult) { f.TotalGas++ },
		func(f *evalvm.MultiDocEvalResult) { f.TotalMicroNats++ },
		func(f *evalvm.MultiDocEvalResult) { f.TraceRoot[0] ^= 1 },
	} {
		forged := *r
		forged.Docs = slices.Clone(r.Docs)
		forged.Batches = slices.Clone(r.Batches)
		tamper(&forged)
		if _, err := p.summarize(&forged); err == nil {
			t.Fatal("accepted inconsistent result", i)
		}
	}
	bad := miner.NewByteUniformBrain()
	bad.Program.VocabSize = 1
	if l, h2, out, err := runBaseline(trialSeed(t, 2), levels{}, h, bad); err == nil || l != (levels{}) || !reflect.DeepEqual(h, h2) || out != nil {
		t.Fatal("failed evaluation advanced trial")
	}
}

func TestTrialBoundaryTokens(t *testing.T) {
	vocab := make([][]byte, 256)
	for i := range vocab {
		vocab[i] = []byte{byte(i)}
	}
	// Unsegmented greedy encoding would swallow both answer boundaries.
	vocab = append(vocab, nil, []byte(" 1"), []byte("2\n"), []byte("12"))
	tok, err := evalvm.NewByteTokenizer(vocab, 256)
	if err != nil {
		t.Fatal(err)
	}
	q := question{prompt: "6+6", answer: "12"}
	raw := tok.EncodeGreedyLongest([]byte("6+6\nA: 12\n"))
	if !slices.Contains(raw, 257) || !slices.Contains(raw, 258) {
		t.Fatal("missing boundary collision")
	}
	d, err := q.document(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Tokens, []uint32{256, '6', '+', '6', '\n', 'A', ':', ' ', 259, '\n'}) ||
		!slices.Equal(d.ScoreMask, []bool{false, false, false, false, false, false, false, true, false}) ||
		d.StepByteLens[7] != 2 {
		t.Fatal("mixed token was charged, lost or reset context", d)
	}
}
