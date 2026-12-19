package protocol

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

const (
	// DomainExamRootV1 is the Wire v11 domain separator for unified ExamRoot v1
	// commitments (SPEC-003 §4.5.8 #2).
	DomainExamRootV1 = "noegesis/v1/exam-root"

	// MaxExamNameBytesV11 is the maximum allowed byte length of a Wire v11 exam
	// name (counted strictly in UTF-8 bytes, not Unicode runes; SPEC-003 §4.5.8 #2 R6).
	MaxExamNameBytesV11 = 256

	// ErrInvalidExamName is returned when a Wire v11 exam name violates
	// 1 <= len(name) <= 256 bytes or strict RFC 3629 UTF-8 validity.
	// Declared as const (immutable ncrypto.SentinelError) per Consensus Invariant P0 #6.
	ErrInvalidExamName = ncrypto.SentinelError("protocol: exam name must be 1..256 bytes of valid UTF-8")
)

// ValidateExamNameV11 enforces the Wire v11 exam-name rule (SPEC-003 §4.1 #4,
// §4.5.8 #2 R6): 1 <= len(name) <= 256 bytes (byte length, not rune count) and
// strict RFC 3629 UTF-8 validity via evalvm.IsValidUTF8. Valid UTF-8 sequences
// such as NUL, BOM, and whitespace are permitted.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func ValidateExamNameV11(name string) error {
	if len(name) == 0 || len(name) > MaxExamNameBytesV11 {
		return fmt.Errorf("%w: byte length %d out of [1, %d]", ErrInvalidExamName, len(name), MaxExamNameBytesV11)
	}
	if !evalvm.IsValidUTF8([]byte(name)) {
		return fmt.Errorf("%w: invalid UTF-8 byte sequence", ErrInvalidExamName)
	}
	return nil
}

// CanonicalExamRootV1 computes the unified Wire v11 ExamRoot commitment
// (SPEC-003 §4.5.8 #2):
//
//	DomainHashFields("noegesis/v1/exam-root",
//	    be64(epoch),
//	    futureBlockHash[32],
//	    canaryHash[32],
//	    fullHash[32],
//	    UTF8(name))
//
// Note the normative field order: canaryHash precedes fullHash (opposite of
// Wire v10 ComputeCanonicalExamRoot). ValidateExamNameV11 is checked first; on
// error, returns (ncrypto.Hash{}, err).
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func CanonicalExamRootV1(epoch uint64, futureBlockHash, canaryHash, fullHash ncrypto.Hash, name string) (ncrypto.Hash, error) {
	if err := ValidateExamNameV11(name); err != nil {
		return ncrypto.Hash{}, err
	}
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	return ncrypto.DomainHashFields(
		DomainExamRootV1,
		epBuf[:],
		futureBlockHash[:],
		canaryHash[:],
		fullHash[:],
		[]byte(name),
	), nil
}

// FinalizeFutureRealityV11 is the Wire v11 Stage 2 transition (Commit ->
// FutureReality -> Reveal) using unified CanonicalExamRootV1 with name taken
// strictly from fullExam.Name (SPEC-003 §4.5.8 #2 R6; canaryExam.Name is never
// inspected or committed).
//
// All checks (stage, non-zero futureBlockHash, non-nil exams with Steps() > 0,
// ValidateExamNameV11(fullExam.Name)) and ExamRoot v1 derivation run before any
// engine state is mutated. On invalid name, returns ErrInvalidExam wrapping
// ErrInvalidExamName with stage unchanged at StageCommit and ExamRoot() == 0.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func (e *EpochEngine) FinalizeFutureRealityV11(futureBlockHash ncrypto.Hash, canaryExam, fullExam *evalvm.Exam) error {
	return e.finalizeFutureReality(futureBlockHash, canaryExam, fullExam, func(epoch uint64, fbHash ncrypto.Hash, canary, full *evalvm.Exam) (ncrypto.Hash, error) {
		if err := ValidateExamNameV11(full.Name); err != nil {
			return ncrypto.Hash{}, fmt.Errorf("%w: %w", ErrInvalidExam, err)
		}
		root, err := CanonicalExamRootV1(epoch, fbHash, canary.Hash(), full.Hash(), full.Name)
		if err != nil {
			return ncrypto.Hash{}, fmt.Errorf("%w: %w", ErrInvalidExam, err)
		}
		return root, nil
	})
}
