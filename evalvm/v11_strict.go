package evalvm

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const maxUint32U64 = uint64(^uint32(0))

// IsValidUTF8 enforces strict RFC 3629 UTF-8 validity without importing
// unicode/utf8 (keeping consensus packages strictly within the import allowlist).
// Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), code points
// above U+10FFFF, stray continuation bytes, and truncated sequences.
func IsValidUTF8(b []byte) bool {
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			i++
			continue
		}
		switch {
		case c >= 0xC2 && c <= 0xDF:
			if i+1 >= len(b) || b[i+1]&0xC0 != 0x80 {
				return false
			}
			i += 2
		case c == 0xE0:
			if i+2 >= len(b) || b[i+1] < 0xA0 || b[i+1] > 0xBF || b[i+2]&0xC0 != 0x80 {
				return false
			}
			i += 3
		case (c >= 0xE1 && c <= 0xEC) || (c >= 0xEE && c <= 0xEF):
			if i+2 >= len(b) || b[i+1]&0xC0 != 0x80 || b[i+2]&0xC0 != 0x80 {
				return false
			}
			i += 3
		case c == 0xED:
			// Reject UTF-16 surrogates U+D800..U+DFFF (0xED 0xA0..0xBF xx).
			if i+2 >= len(b) || b[i+1] < 0x80 || b[i+1] > 0x9F || b[i+2]&0xC0 != 0x80 {
				return false
			}
			i += 3
		case c == 0xF0:
			if i+3 >= len(b) || b[i+1] < 0x90 || b[i+1] > 0xBF || b[i+2]&0xC0 != 0x80 || b[i+3]&0xC0 != 0x80 {
				return false
			}
			i += 4
		case c >= 0xF1 && c <= 0xF3:
			if i+3 >= len(b) || b[i+1]&0xC0 != 0x80 || b[i+2]&0xC0 != 0x80 || b[i+3]&0xC0 != 0x80 {
				return false
			}
			i += 4
		case c == 0xF4:
			// Reject code points > U+10FFFF (0xF4 0x90..0xBF xx xx).
			if i+3 >= len(b) || b[i+1] < 0x80 || b[i+1] > 0x8F || b[i+2]&0xC0 != 0x80 || b[i+3]&0xC0 != 0x80 {
				return false
			}
			i += 4
		default:
			return false
		}
	}
	return true
}

const (
	// ErrLeadingUTF8BOM is returned by Wire v11 strict container validation when
	// a Brain.Name begins with the 3-byte UTF-8 BOM sequence 0xEF 0xBB 0xBF
	// (SPEC-006 §6.1.1).
	ErrLeadingUTF8BOM = ncrypto.SentinelError("evalvm: brain name must not start with UTF-8 BOM (0xEF 0xBB 0xBF)")

	// ErrMisalignedQuantizedCols is returned by Wire v11 strict validation when a
	// block-quantized tensor's storage cols is not a positive multiple of its
	// block word width (9 for Q8_B32, 5 for Q4_B32; SPEC-006 §6.1).
	ErrMisalignedQuantizedCols = ncrypto.SentinelError("evalvm: block-quantized tensor cols misaligned (Q8_B32 requires cols%9==0, Q4_B32 requires cols%5==0)")

	// Wire v11 canonical .noe v2 container bounds (SPEC-006 §6.1, §6.1.1).
	NOEv2Magic           = "NOEBRAIN"
	NOEv2FormatVersion   = uint32(2)
	MaxBrainNameBytesV11 = 1024
	MaxProgramBytesV11   = 4 * 1024 * 1024
	MaxBrainTensorsV11   = 65536
	MaxBrainFileBytesV11 = 64 * 1024 * 1024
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

func addCheckedU64(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	return sum, carry == 0
}

// CanonicalNOEv2Bytes produces the canonical Wire v11 `.noe` v2 byte
// representation of b inside pure consensus code (zero I/O, zero float,
// SPEC-006 §6.1 / §6.1.1 & SPEC-003 §4.5.8).
//
// Enforces:
//   - non-nil Brain, Program, Weights;
//   - valid UTF-8 Name with len <= 1024 and no leading UTF-8 BOM (0xEF 0xBB 0xBF);
//   - non-empty Program encoding with uint32-representable slice counts and len <= 4 MiB;
//   - 1..65536 tensors, valid TensorFormat, Q8/Q4 cols alignment, non-empty Values
//     matching Rows*Cols, and total container size <= MaxBrainFileBytesV11 (64 MiB).
//
// Test-only until Wire v11 cutover (plan item 22); Wire v10 codecs are untouched.
func CanonicalNOEv2Bytes(b *Brain) ([]byte, error) {
	if err := ValidateBrainStrictV11(b); err != nil {
		return nil, err
	}
	nameBytes := []byte(b.Name)
	if len(nameBytes) > MaxBrainNameBytesV11 {
		return nil, fmt.Errorf("%w: brain name length %d exceeds max %d", ErrInvalidProgram, len(nameBytes), MaxBrainNameBytesV11)
	}
	if !IsValidUTF8(nameBytes) {
		return nil, fmt.Errorf("%w: invalid UTF-8 brain name", ErrInvalidProgram)
	}

	p := b.Program
	if uint64(len(p.RegisterDims)) > maxUint32U64 ||
		uint64(len(p.StateRegs)) > maxUint32U64 ||
		uint64(len(p.Instructions)) > maxUint32U64 {
		return nil, fmt.Errorf("%w: program section count exceeds uint32", ErrInvalidProgram)
	}
	// Checked program size: 4 + 4 + 4*len(RegisterDims) + 4 + 2*len(StateRegs) + 2 + 4 + 18*len(Instructions)
	progLenU64 := uint64(18)
	var ok bool
	if progLenU64, ok = addCheckedU64(progLenU64, uint64(len(p.RegisterDims))*4); !ok {
		return nil, fmt.Errorf("%w: program size overflow", ErrInvalidProgram)
	}
	if progLenU64, ok = addCheckedU64(progLenU64, uint64(len(p.StateRegs))*2); !ok {
		return nil, fmt.Errorf("%w: program size overflow", ErrInvalidProgram)
	}
	hi, instBytes := bits.Mul64(uint64(len(p.Instructions)), 18)
	if hi != 0 {
		return nil, fmt.Errorf("%w: program size overflow", ErrInvalidProgram)
	}
	if progLenU64, ok = addCheckedU64(progLenU64, instBytes); !ok || progLenU64 == 0 || progLenU64 > MaxProgramBytesV11 {
		return nil, fmt.Errorf("%w: program byte length %d out of bounds (1..%d)", ErrInvalidProgram, progLenU64, MaxProgramBytesV11)
	}

	numTensors := len(b.Weights.Tensors)
	if numTensors == 0 || numTensors > MaxBrainTensorsV11 {
		return nil, fmt.Errorf("%w: tensor count %d out of bounds (1..%d)", ErrInvalidWeights, numTensors, MaxBrainTensorsV11)
	}

	// Exact checked container byte size before allocation:
	// 8 ("NOEBRAIN") + 4 (ver) + 4 + len(name) + 4 + progLen + 4 (numTensors) + sum(13 + 4*len(t.Values))
	totalU64 := uint64(len(NOEv2Magic) + 4 + 4 + len(nameBytes) + 4)
	if totalU64, ok = addCheckedU64(totalU64, progLenU64); !ok {
		return nil, fmt.Errorf("%w: container size overflow", ErrInvalidWeights)
	}
	if totalU64, ok = addCheckedU64(totalU64, 4); !ok {
		return nil, fmt.Errorf("%w: container size overflow", ErrInvalidWeights)
	}
	for i, t := range b.Weights.Tensors {
		if len(t.Values) == 0 {
			return nil, fmt.Errorf("%w: tensor %d", ErrEmptyTensor, i)
		}
		valLenU64 := uint64(len(t.Values))
		if valLenU64 > maxUint32U64 {
			return nil, fmt.Errorf("%w: tensor %d value count exceeds uint32", ErrInvalidWeights, i)
		}
		if valLenU64 != uint64(t.Rows)*uint64(t.Cols) {
			return nil, fmt.Errorf("%w: tensor %d shape %dx%d does not match len %d", ErrInvalidWeights, i, t.Rows, t.Cols, len(t.Values))
		}
		if totalU64, ok = addCheckedU64(totalU64, 13); !ok {
			return nil, fmt.Errorf("%w: container size overflow", ErrInvalidWeights)
		}
		if totalU64, ok = addCheckedU64(totalU64, valLenU64*4); !ok || totalU64 > MaxBrainFileBytesV11 {
			return nil, fmt.Errorf("%w: container size exceeds max %d", ErrInvalidWeights, MaxBrainFileBytesV11)
		}
	}

	progBytes := p.Encode()
	if uint64(len(progBytes)) != progLenU64 {
		return nil, fmt.Errorf("%w: encoded program length %d != expected %d", ErrInvalidProgram, len(progBytes), progLenU64)
	}

	buf := make([]byte, 0, int(totalU64))
	buf = append(buf, NOEv2Magic...)
	buf = binary.BigEndian.AppendUint32(buf, NOEv2FormatVersion)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(nameBytes)))
	buf = append(buf, nameBytes...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(progBytes)))
	buf = append(buf, progBytes...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(numTensors))
	for _, t := range b.Weights.Tensors {
		buf = binary.BigEndian.AppendUint32(buf, t.Rows)
		buf = binary.BigEndian.AppendUint32(buf, t.Cols)
		buf = append(buf, byte(t.Format))
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(t.Values)))
		for _, v := range t.Values {
			buf = binary.LittleEndian.AppendUint32(buf, uint32(v))
		}
	}
	return buf, nil
}
