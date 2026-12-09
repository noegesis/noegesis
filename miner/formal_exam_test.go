package miner

import (
	"bytes"
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func TestLayer2FormalExamDeterminismCausalityAndIntegrity(t *testing.T) {
	bh1 := ncrypto.DomainHash("h-exam-test", []byte("block-100"))
	bh2 := ncrypto.DomainHash("h-exam-test", []byte("block-101"))

	s1a, err := GenerateLayer2FormalExam(7, bh1, 28)
	if err != nil {
		t.Fatalf("GenerateLayer2FormalExam 1a: %v", err)
	}
	s1b, err := GenerateLayer2FormalExam(7, bh1, 28)
	if err != nil {
		t.Fatalf("GenerateLayer2FormalExam 1b: %v", err)
	}
	// 1. Strict bit-exact determinism across independent Neurons (zero oracle)
	if s1a.ExamRoot != s1b.ExamRoot || !bytes.Equal(s1a.RawBytes, s1b.RawBytes) {
		t.Fatalf("non-deterministic Layer 2 formal exam: %s != %s", s1a.ExamRoot.Short(), s1b.ExamRoot.Short())
	}
	if len(s1a.CategoryCounts) != 7 {
		t.Fatalf("expected all 7 formal categories, got %v", s1a.CategoryCounts)
	}
	if err := VerifyFormalSuiteIntegrity(s1a); err != nil {
		t.Fatalf("VerifyFormalSuiteIntegrity failed on valid suite: %v", err)
	}

	// 2. Axiom 2 Arrow-of-Time sensitivity: changing futureBlockHash or epoch changes ExamRoot & tasks
	sDiffBH, err := GenerateLayer2FormalExam(7, bh2, 28)
	if err != nil {
		t.Fatal(err)
	}
	if sDiffBH.ExamRoot == s1a.ExamRoot {
		t.Fatalf("different futureBlockHash produced identical Layer 2 ExamRoot!")
	}
	sDiffEp, err := GenerateLayer2FormalExam(8, bh1, 28)
	if err != nil {
		t.Fatal(err)
	}
	if sDiffEp.ExamRoot == s1a.ExamRoot {
		t.Fatalf("different epoch produced identical Layer 2 ExamRoot!")
	}

	// 3. Tamper detection: flipping 1 byte of RawBytes MUST fail VerifyFormalSuiteIntegrity
	tampered := *s1a
	tampered.RawBytes = append([]byte(nil), s1a.RawBytes...)
	tampered.RawBytes[len(tampered.RawBytes)-2] ^= 0x01
	if err := VerifyFormalSuiteIntegrity(&tampered); !errors.Is(err, ErrInvalidFormalSuite) {
		t.Fatalf("expected ErrInvalidFormalSuite on tampered RawBytes, got %v", err)
	}

	// 4. End-to-end pure-integer evaluation (both Loss/Byte_int64 and ExactMatch verifier)
	baseline := NewByteUniformBrain()
	byteRes, err := evalvm.EvaluateRawBytes(baseline, nil, s1a.RawBytes, evalvm.TierDesktop())
	if err != nil {
		t.Fatalf("EvaluateRawBytes on Layer 2 formal exam: %v", err)
	}
	if byteRes.LossPerByteMicroNats <= 0 {
		t.Fatalf("unexpected non-positive loss %d", byteRes.LossPerByteMicroNats)
	}
	emRep, err := EvaluateFormalExactMatch(baseline, nil, s1a, evalvm.TierDesktop(), 7)
	if err != nil {
		t.Fatalf("EvaluateFormalExactMatch: %v", err)
	}
	if emRep.Total != 7 {
		t.Fatalf("expected 7 exact-match tasks evaluated, got %d", emRep.Total)
	}
	t.Logf("LAYER 2 ZERO-ORACLE FORMAL EXAM VERIFIED: ExamRoot=%s | Tasks=%d | Bytes=%d | BaselineBPB=%.3f | Sample=%q",
		s1a.ExamRoot.Short(), s1a.TaskCount, s1a.ByteLen, MicroNatsToBitsPerByte(byteRes.LossPerByteMicroNats), s1a.Tasks[0].CanonicalLine)
}
