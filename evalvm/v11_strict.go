package evalvm

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// ErrLeadingUTF8BOM is returned by Wire v11 strict container validation when
	// a Brain.Name begins with the 3-byte UTF-8 BOM sequence 0xEF 0xBB 0xBF
	// (SPEC-006 §6.1.1).
	ErrLeadingUTF8BOM = ncrypto.SentinelError("evalvm: brain name must not start with UTF-8 BOM (0xEF 0xBB 0xBF)")

	// ErrMisalignedQuantizedCols is returned by Wire v11 strict validation when a
	// block-quantized tensor's storage cols is not a positive multiple of its
	// block word width (9 for Q8_B32, 5 for Q4_B32; SPEC-006 §6.1).
	ErrMisalignedQuantizedCols = ncrypto.SentinelError("evalvm: block-quantized tensor cols misaligned (Q8_B32 requires cols%9==0, Q4_B32 requires cols%5==0)")
)

// ValidateBrainNameV11 enforces the Wire v11 SPEC-006 §6.1.1 rule rejecting a
// leading UTF-8 BOM (0xEF 0xBB 0xBF) on Brain.Name. A BOM sequence appearing
// after byte 0 (in the middle of the name) is permitted.
func ValidateBrainNameV11(name string) error {
	if len(name) >= 3 && name[0] == 0xEF && name[1] == 0xBB && name[2] == 0xBF {
		return ErrLeadingUTF8BOM
	}
	return nil
}

// ValidateTensorFormatAlignmentV11 enforces the Wire v11 SPEC-006 §6.1 admission
// alignment rules on block-quantized storage word counts:
//   - Q8_B32 (0x02): cols must be a positive multiple of 9;
//   - Q4_B32 (0x03): cols must be a positive multiple of 5;
//   - DENSE_Q16 (0x01): any positive cols is valid.
func ValidateTensorFormatAlignmentV11(t WeightTensor) error {
	switch t.Format {
	case TensorFormatDenseQ16:
		return nil
	case TensorFormatQ8B32:
		if t.Cols == 0 || t.Cols%9 != 0 {
			return fmt.Errorf("%w: Q8_B32 cols=%d", ErrMisalignedQuantizedCols, t.Cols)
		}
		return nil
	case TensorFormatQ4B32:
		if t.Cols == 0 || t.Cols%5 != 0 {
			return fmt.Errorf("%w: Q4_B32 cols=%d", ErrMisalignedQuantizedCols, t.Cols)
		}
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrInvalidTensorFormat, t.Format)
	}
}

// ValidateBrainStrictV11 runs the Wire v11 strict container/admission rules
// (SPEC-006 §6.1, §6.1.1) on b without altering Wire v10 Brain.Validate or
// WeightRootV2 behavior. Test-only until Wire v11 cutover (plan item 22).
func ValidateBrainStrictV11(b *Brain) error {
	if b == nil || b.Program == nil || b.Weights == nil {
		return ErrNilBrain
	}
	if err := ValidateBrainNameV11(b.Name); err != nil {
		return err
	}
	for i, t := range b.Weights.Tensors {
		if err := ValidateTensorFormatAlignmentV11(t); err != nil {
			return fmt.Errorf("tensor %d: %w", i, err)
		}
	}
	return nil
}
