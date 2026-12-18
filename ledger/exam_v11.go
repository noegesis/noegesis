package ledger

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// ValidateV11 enforces all Wire v10 BlockExamPayload structural and size checks
// (Validate()) plus the Wire v11 exam-name rule (1 <= len(Name) <= 256 bytes of
// valid UTF-8 via protocol.ValidateExamNameV11; SPEC-003 §4.1 #4, §4.5.8 #2 R6).
// On name failure, returns ErrExamPayloadInvalid wrapping protocol.ErrInvalidExamName.
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func (p *BlockExamPayload) ValidateV11() error {
	if err := p.Validate(); err != nil {
		return err
	}
	if err := protocol.ValidateExamNameV11(p.Name); err != nil {
		return fmt.Errorf("%w: %w", ErrExamPayloadInvalid, err)
	}
	return nil
}

// CanonicalExamRootV11 validates p with ValidateV11 and computes the unified
// Wire v11 ExamRoot via protocol.CanonicalExamRootV1 using p.Name verbatim
// (never reading FullExam().Name and never applying the v10 "block-exam" empty
// name fallback; SPEC-003 §4.5.8 #2 R6).
//
// Guaranteed to match protocol.EpochEngine.ExamRoot() after
// FinalizeFutureRealityV11(futureBlockHash, p.CanaryExam(), p.FullExam()).
//
// Test-only until Wire v11 cutover (docs/WIRE-V11-PLAN.md item 22).
func (p *BlockExamPayload) CanonicalExamRootV11(epoch uint64, futureBlockHash ncrypto.Hash) (ncrypto.Hash, error) {
	if err := p.ValidateV11(); err != nil {
		return ncrypto.Hash{}, err
	}
	root, err := protocol.CanonicalExamRootV1(epoch, futureBlockHash, p.CanaryExam().Hash(), p.FullExam().Hash(), p.Name)
	if err != nil {
		return ncrypto.Hash{}, fmt.Errorf("%w: %w", ErrExamPayloadInvalid, err)
	}
	return root, nil
}
