package miner

import (
	"io"

	"github.com/noegesis/noegesis/evalvm"
)

// DecodeBrainV11 decodes a canonical .noe v2 binary under the default 64 MiB cap
// by calling DecodeBrainWithLimit and then applying the Wire v11 strict checks
// (SPEC-006 §6.1, §6.1.1: leading UTF-8 BOM rejection and Q8/Q4 cols alignment).
// Test-only until Wire v11 cutover (plan item 22); DecodeBrain behavior is unchanged.
func DecodeBrainV11(data []byte) (*evalvm.Brain, error) {
	return DecodeBrainWithLimitV11(data, MaxBrainFileBytes)
}

// DecodeBrainWithLimitV11 decodes a canonical .noe v2 binary under maxBytes by
// delegating to DecodeBrainWithLimit (without duplicating decoder logic) and
// enforcing evalvm.ValidateBrainStrictV11.
func DecodeBrainWithLimitV11(data []byte, maxBytes int64) (*evalvm.Brain, error) {
	b, err := DecodeBrainWithLimit(data, maxBytes)
	if err != nil {
		return nil, err
	}
	if err := evalvm.ValidateBrainStrictV11(b); err != nil {
		return nil, err
	}
	return b, nil
}

// EncodeBrainV11 enforces evalvm.ValidateBrainStrictV11 before delegating to
// EncodeBrain. Test-only until Wire v11 cutover (plan item 22).
func EncodeBrainV11(b *evalvm.Brain) ([]byte, error) {
	if err := evalvm.ValidateBrainStrictV11(b); err != nil {
		return nil, err
	}
	return EncodeBrain(b)
}

// WriteBrainV11 enforces evalvm.ValidateBrainStrictV11 before delegating to
// WriteBrain. Test-only until Wire v11 cutover (plan item 22).
func WriteBrainV11(w io.Writer, b *evalvm.Brain) error {
	if err := evalvm.ValidateBrainStrictV11(b); err != nil {
		return err
	}
	return WriteBrain(w, b)
}
