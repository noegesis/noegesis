package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"github.com/noegesis/noegesis/evalvm"
)

func syntheticBrain() *evalvm.Brain {
	return &evalvm.Brain{
		Program: &evalvm.Program{
			VocabSize: 2, RegisterDims: []uint32{2}, OutputReg: 0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpEmbedLookup}},
		},
		Weights: &evalvm.Weights{Tensors: []evalvm.WeightTensor{{
			Rows: 2, Cols: 2, Format: evalvm.TensorFormatDenseQ16,
			Values: []int32{evalvm.Scale, 0, 0, evalvm.Scale},
		}}},
	}
}

func TestExamKeepsUTF8Boundaries(t *testing.T) {
	source := bytes.Repeat([]byte("界"), 50_000)
	docs, err := examDocs(source, "full-128")
	if err != nil {
		t.Fatal(err)
	}
	var offset int
	for _, doc := range docs {
		if !utf8.Valid(doc) || len(doc) > int(evalvm.MaxDocBytes) ||
			!bytes.Equal(doc, source[offset:offset+len(doc)]) {
			t.Fatalf("invalid split at byte %d", offset)
		}
		offset += len(doc)
	}
}

func TestParallelGroupsPreserveDocumentResults(t *testing.T) {
	brain := syntheticBrain()
	docs := []evalvm.ExamDocument{{Tokens: []uint32{0, 0}}, {Tokens: []uint32{0, 1}}, {Tokens: []uint32{1, 1}}}
	serial, _, err := evaluateGroups(brain, docs, 1)
	if err != nil {
		t.Fatal(err)
	}
	parallel, active, err := evaluateGroups(brain, docs, 2)
	if err != nil {
		t.Fatal(err)
	}
	if active != 2 {
		t.Fatalf("active workers = %d", active)
	}
	for i, doc := range parallel {
		if doc.TraceRoot != serial[i].TraceRoot || doc.LossInt64 != serial[i].LossInt64 {
			t.Fatalf("document %d differs in loss or trace", i)
		}
	}
}

func TestTensorLayoutWritesExactChunkPayload(t *testing.T) {
	tensor := evalvm.WeightTensor{Rows: 1, Cols: 1025, Format: evalvm.TensorFormatDenseQ16, Values: make([]int32, 1025)}
	tensor.Values[1024] = -99
	path := filepath.Join(t.TempDir(), "tensor")
	if err := writeTensorFile(path, tensor); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := tensor.ChunkBytes(0)
	if err != nil {
		t.Fatal(err)
	}
	last, err := tensor.ChunkBytes(1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, append(first, last...)) {
		t.Fatal("disk bytes differ from the canonical chunk payloads")
	}
}
