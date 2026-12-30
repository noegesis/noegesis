package main

import (
	"reflect"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

func TestD2BalancedRestoresDocuments(t *testing.T) {
	sizes := []int{19718, 18502, 19532, 18918, 19495, 21326, 21490, 20806, 11359}
	docs := make([]evalvm.ExamDocument, len(sizes))
	for i, n := range sizes {
		docs[i].Tokens = make([]uint32, n+1)
		docs[i].Tokens[n] = uint32(i % 2)
	}
	g, err := documentGroups(docs)
	if err != nil || !reflect.DeepEqual(g, [2][]int{{6, 5, 7, 0}, {2, 4, 3, 1, 8}}) {
		t.Fatalf("groups %v err %v", g, err)
	}
	for i := range docs {
		docs[i].Tokens = docs[i].Tokens[:i+2]
		docs[i].BatchBytes = 2
	}
	b := syntheticBrain()
	want, err := evalvm.EvaluateDocuments(b, docs, limits)
	if err != nil {
		t.Fatal(err)
	}
	got, err := evaluateBalanced(b, docs, g)
	if err != nil || !reflect.DeepEqual(got, want.Docs) {
		t.Fatalf("document order, trace, or batch changed: %v", err)
	}
	for _, id := range []int{6, 2} {
		docs[id].Tokens[1] = 31
		if partial, err := evaluateBalanced(b, docs, g); err == nil || partial != nil {
			t.Fatalf("accepted invalid token in doc %d", id)
		}
		docs[id].Tokens[1] = 0
	}
}
func TestD2BalanceKeepsBetterSplit(t *testing.T) {
	d := make([]evalvm.ExamDocument, 4)
	for i, n := range []int{2, 6, 3, 5} {
		d[i].Tokens = make([]uint32, n)
	}
	g, err := documentGroups(d)
	if err != nil || !reflect.DeepEqual(g, [2][]int{{0, 1}, {2, 3}}) {
		t.Fatalf("groups %v err %v", g, err)
	}
	d[3].Tokens = nil
	if _, err := documentGroups(d); err == nil {
		t.Fatal("accepted missing tokens")
	}
	if _, err := run([]string{"eval", "-balance"}); err == nil {
		t.Fatal("accepted balance with one worker")
	}
}

func TestBalancedRejectsBrokenPartition(t *testing.T) {
	docs := make([]evalvm.ExamDocument, 4)
	for i := range docs {
		docs[i] = evalvm.ExamDocument{Tokens: []uint32{uint32(i % 2), 1, 0, 1}, ScoreMask: []bool{true, false, true}, StepByteLens: []uint64{1, uint64(i + 1), 2}, BatchBytes: 2}
	}
	b := syntheticBrain()
	for _, g := range [][2][]int{
		{{0, 1}, {2}}, {{0, 1}, {1, 2}}, {{0, 0}, {2, 3}}, {{-1, 1}, {2, 3}}, {{0, 1}, {2, 4}},
	} {
		if got, err := evaluateBalanced(b, docs, g); err == nil || got != nil {
			t.Fatal("bad partition yielded results", g)
		}
	}
	g := [2][]int{{3, 0}, {1, 2}}
	want, err := evalvm.EvaluateDocuments(b, docs, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range [][2][]int{g, {{0, 1}, {2, 3}}, {{2, 3}, {0, 1}}, {{3, 1}, {2, 0}}} {
		got, err := evaluateBalanced(b, docs, group)
		if err != nil || !reflect.DeepEqual(got, want.Docs) {
			t.Fatal("changed masks, widths, order or traces", group, err)
		}
	}
	for _, i := range []int{0, 2} {
		docs[i].Tokens[3] = 2
		if rows, err := evaluateBalanced(b, docs, g); err == nil || rows != nil {
			t.Fatal("invalid worker suffix yielded partial result", i)
		}
		docs[i].Tokens[3] = 1
	}
}

func BenchmarkBalancedShortDocuments(b *testing.B) {
	docs := make([]evalvm.ExamDocument, 128)
	for i := range docs {
		docs[i] = evalvm.ExamDocument{Tokens: []uint32{uint32(i % 2), 1, 0, 1}, ScoreMask: []bool{false, true, true}}
	}
	g, err := documentGroups(docs)
	if err != nil {
		b.Fatal(err)
	}
	model := syntheticBrain()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := evaluateBalanced(model, docs, g); err != nil {
			b.Fatal(err)
		}
	}
}
