package evalvm

import (
	"reflect"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// A hostile submission can change an unused row while keeping the same
// architecture, predictions, document bytes and even the same Brain pointer.
func TestDocumentCommitmentsDoNotSurviveWeightMutation(t *testing.T) {
	b := makeStatefulRecurrentTestBrain()
	docs := []ExamDocument{{Tokens: []uint32{0, 1, 0}}, {Tokens: []uint32{1, 0, 1}}}
	run := func() *MultiDocEvalResult {
		r, err := EvaluateDocuments(b, docs, TierEdge())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := run()
	b.Weights.Tensors[0].Values[15]++
	second := run()
	if first.TraceRoot == second.TraceRoot || !reflect.DeepEqual(first.Batches, second.Batches) || first.TotalGas != second.TotalGas {
		t.Fatal("weight mutation must change the commitment but not predictions")
	}
	for i, d := range docs {
		exam := &Exam{Tokens: d.Tokens}
		ref, err := Evaluate(b, exam, TierEdge())
		if err != nil {
			t.Fatal(err)
		}
		widths := HashStepByteLens(exam.Steps(), nil)
		expected := ncrypto.DomainHash(DomainDocTrace, ref.TraceRoot[:], widths[:])
		if second.Docs[i].TraceRoot != expected {
			t.Fatal("stale weight root", i)
		}
	}
	b.Weights.Tensors[0].Values[15]--
	if !reflect.DeepEqual(run(), first) {
		t.Fatal("model changes poisoned later calls")
	}
}

func TestDocumentCommitmentIsolation(t *testing.T) {
	docs := []ExamDocument{
		{ContentHash: ncrypto.Hash{1}, Tokens: []uint32{0, 1, 2, 0}, ScoreMask: []bool{false, true, false}, StepByteLens: []uint64{1, 4, 1}, BatchBytes: 2},
		{ContentHash: ncrypto.Hash{2}, Tokens: []uint32{0, 1, 2, 0}, ScoreMask: []bool{false, true, false}, StepByteLens: []uint64{1, 4, 1}, BatchBytes: 2},
		{Tokens: []uint32{1, 2, 3, 0, 1}},
	}
	docs = append(docs, docs[0])
	for _, b := range []*Brain{makeStatefulRecurrentTestBrain(), makeLargeKVRingBrain(2, 32, 256)} {
		r, err := EvaluateDocuments(b, docs, TierFlagship())
		if err != nil {
			t.Fatal(err)
		}
		if r.Docs[0].TraceRoot == r.Docs[1].TraceRoot || r.Docs[0].TraceRoot != r.Docs[3].TraceRoot {
			t.Fatal("document identity lost or state carried over")
		}
		for i := range docs {
			one, err := EvaluateDocuments(b, docs[i:i+1], TierFlagship())
			if err != nil {
				t.Fatal(err)
			}
			d := one.Docs[0]
			d.DocIndex = i
			for j := range d.Batches {
				d.Batches[j].DocIndex = i
			}
			if !reflect.DeepEqual(d, r.Docs[i]) {
				t.Fatal("document differs from fresh evaluation", i)
			}
		}
		invalid := append([]ExamDocument(nil), docs...)
		invalid[len(invalid)-1].Tokens = []uint32{0, b.Program.VocabSize}
		if got, err := EvaluateDocuments(b, invalid, TierFlagship()); err == nil || got != nil {
			t.Fatal("invalid suffix yielded partial results")
		}
	}
}

func BenchmarkShortDocuments(b *testing.B) {
	brain := makeLargeKVRingBrain(1, 64, 64)
	docs := make([]ExamDocument, 128)
	for i := range docs {
		docs[i] = ExamDocument{Tokens: []uint32{uint32(i % 16), 3, 4, 5}, ScoreMask: []bool{false, true, false}}
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := EvaluateDocuments(brain, docs, TierFlagship()); err != nil {
			b.Fatal(err)
		}
	}
}
