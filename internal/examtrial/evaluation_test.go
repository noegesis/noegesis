package examtrial

import (
	"bytes"
	"reflect"
	"sync"
	"testing"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

// The existing v0 generator supplies level-zero examples only. Neither its
// v0 root nor the VM trace below is a Phase B ExamRoot.
func formalPrefix(t *testing.T) []miner.FormalTask {
	t.Helper()
	beacon, err := schedule().beacon(transcript())
	if err != nil {
		t.Fatal(err)
	}
	s, err := miner.GenerateLayer2FormalExam(schedule().epoch, beacon.seed, 512)
	if err != nil {
		t.Fatal(err)
	}
	if err := miner.VerifyFormalSuiteIntegrity(s); err != nil {
		t.Fatal(err)
	}
	return s.Tasks
}

func answerItem(task miner.FormalTask) (body []byte, start, end int) {
	prefix := task.Prompt + "\nA: "
	return []byte(prefix + task.Expected + "\n"), len(prefix), len(prefix) + len(task.Expected)
}

func TestLevelZeroAnswerMaskAndParallelReplay(t *testing.T) {
	tasks := formalPrefix(t)
	if !reflect.DeepEqual(tasks, formalPrefix(t)) {
		t.Fatal("non-deterministic items")
	}
	var docs []evalvm.ExamDocument
	var answers uint64
	for _, task := range tasks {
		raw, a, b := answerItem(task)
		doc, err := evalvm.BuildTokenizedExamDocument(nc.Hash{}, raw, nil, evalvm.DefaultBatchBytes)
		if err != nil {
			t.Fatal(err)
		}
		// Native step j predicts byte j+1. Neither delimiter is scored.
		doc.ScoreMask = make([]bool, len(doc.Tokens)-1)
		var selected []byte
		for j := range doc.ScoreMask {
			doc.ScoreMask[j] = a <= j+1 && j+1 < b
			if doc.ScoreMask[j] {
				selected = append(selected, byte(doc.Tokens[j+1]))
			}
		}
		if !bytes.Equal(selected, []byte(task.Expected)) {
			t.Fatal("wrong answer span", task.Index)
		}
		answers += uint64(b - a)
		docs = append(docs, doc)
	}
	// Nonuniform integer logits make incorrect byte positions observable.
	brain := miner.NewByteUniformBrain()
	for i := range brain.Weights.Tensors[0].Values {
		brain.Weights.Tensors[0].Values[i] = int32(i) * 1024
	}
	serial, err := evalvm.EvaluateDocuments(brain, docs, evalvm.TierEdge())
	if err != nil {
		t.Fatal(err)
	}
	if serial.TotalScoredBytes != answers || len(serial.Batches) != len(tasks) {
		t.Fatal("prompt counted", serial.TotalScoredBytes, answers)
	}
	roots := make([]nc.Hash, len(docs))
	widths := make([]nc.Hash, len(docs))
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Go(func() {
			for i := worker; i < len(docs); i += 4 {
				single, err := evalvm.EvaluateDocuments(brain, docs[i:i+1], evalvm.TierEdge())
				if err != nil {
					t.Error(err)
					return
				}
				d := single.Docs[0]
				d.DocIndex = i
				for j := range d.Batches {
					d.Batches[j].DocIndex = i
				}
				if d.ScoredBytes != uint64(len(tasks[i].Expected)) || !reflect.DeepEqual(d, serial.Docs[i]) {
					t.Error("document diverged", i)
					return
				}
				roots[i], widths[i] = d.TraceRoot, d.StepByteLensHash
			}
		})
	}
	wg.Wait()
	if evalvm.ComputeMultiDocTraceRoot(roots, widths) != serial.TraceRoot {
		t.Fatal("parallel reduction changed root")
	}
	t.Logf("level=0 tasks=%d answers=%d target=%d trace=%s", len(tasks), answers, protocol.DefaultExamOracleParams().TargetL2AnswerBytes, serial.TraceRoot.Hex())
}
