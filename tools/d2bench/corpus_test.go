package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestD2VerifyExamShape(t *testing.T) {
	// Keep all score totals intact. Relabelling both fields used to bypass
	// the size check, as did moving bytes between two documents.
	for name, edit := range map[string]func(*verificationRun){
		"label":  func(v *verificationRun) { v.Exam = "full-128"; v.Result.Exam = v.Exam },
		"length": func(v *verificationRun) { v.Result.Docs[0].Bytes--; v.Result.Docs[1].Bytes++ },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyRuns([]string{editSample(t, serial, edit)}); err == nil {
				t.Fatal("accepted wrong exam shape")
			}
		})
	}
}

func TestD2VerifyCorpus(t *testing.T) {
	// First cut lands one byte before the end of a four-byte rune.
	first := bytes.Repeat([]byte("a"), (64<<10)-3)
	second := append([]byte("😀"), bytes.Repeat([]byte("b"), (64<<10)-4)...)
	corpus := bytes.Join([][]byte{first, second, []byte("end")}, nil)
	const rev = "fixture"
	var v verificationRun
	v.Exam = "full-128"
	r := &v.Result
	r.CorpusRevision = rev
	r.Exam = v.Exam
	r.TraceRoot = "trace"
	v.Workers, r.Active = 1, 1
	r.Tokens, r.Steps, r.GasPerToken, r.TotalGas = 2, 2, 1, 2
	for _, raw := range [][]byte{first, second} {
		r.Docs = append(r.Docs, evalDoc{SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Bytes: uint64(len(raw)), Tokens: 1})
		r.ExamBytes += uint64(len(raw))
	}
	if err := v.validateExam(); err != nil {
		t.Fatal(err)
	}
	if err := v.checkCorpus(rev, corpus); err != nil {
		t.Fatal(err)
	}
	if err := v.checkCorpus("other", corpus); err == nil {
		t.Fatal("accepted another revision")
	}
	if err := v.checkCorpus(rev, first); err == nil {
		t.Fatal("accepted incomplete corpus")
	}
	a, b := r.Docs[0], r.Docs[1]
	r.Docs[0], r.Docs[1] = b, a
	if err := v.checkCorpus(rev, corpus); err == nil {
		t.Fatal("accepted reversed order")
	}
	r.Docs[0], r.Docs[1] = a, b
	r.Docs[0].Bytes++
	if err := v.checkCorpus(rev, corpus); err == nil {
		t.Fatal("accepted wrong byte count inside UTF-8 allowance")
	}
	r.Docs[0] = a
	r.Docs[1].SHA256 = strings.Repeat("f", 64)
	if err := v.checkCorpus(rev, corpus); err == nil {
		t.Fatal("accepted another document")
	}
}

func TestD2VerifyCorpusFlag(t *testing.T) {
	// No historical Git objects are required for unit tests or M1-only runs.
	args := []string{"verify", "-corpus-rev", "invalid"}
	if _, err := run(append(args, conversion)); err != nil {
		t.Fatal(err)
	}
	if _, err := run(append(args, serial)); err == nil || !strings.Contains(err.Error(), "load corpus") {
		t.Fatalf("expected corpus error, got %v", err)
	}
}
