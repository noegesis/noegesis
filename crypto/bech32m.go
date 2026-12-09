package crypto

import (
	"fmt"
	"strings"
)

const (
	// AddressHRP is the canonical BIP-350 Bech32m human-readable prefix for Noegesis addresses.
	AddressHRP = "noe"

	bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	bech32mConst  = 0x2bc830a3

	// ErrInvalidAddress is returned when an address fails Bech32m syntax, HRP,
	// checksum, or 32-byte payload validation.
	ErrInvalidAddress = SentinelError("crypto: invalid checksummed address")
)

var (
	bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
)

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32mCreateChecksum(hrp string, data []byte) [6]byte {
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(values) ^ bech32mConst
	var out [6]byte
	for i := 0; i < 6; i++ {
		out[i] = byte((mod >> uint(5*(5-i))) & 31)
	}
	return out
}

func bech32mVerifyChecksum(hrp string, data []byte) bool {
	values := append(bech32HRPExpand(hrp), data...)
	return bech32Polymod(values) == bech32mConst
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	maxv := uint32((1 << toBits) - 1)
	out := make([]byte, 0, (len(data)*int(fromBits)+int(toBits)-1)/int(toBits))
	for _, v := range data {
		if uint32(v)>>fromBits != 0 {
			return nil, ErrInvalidAddress
		}
		acc = (acc << fromBits) | uint32(v)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, ErrInvalidAddress
	}
	return out, nil
}

// EncodeBech32m encodes raw bytes with the given human-readable prefix using
// BIP-350 Bech32m (6-character BCH checksum detecting all <= 4 character errors).
func EncodeBech32m(hrp string, raw []byte) (string, error) {
	if hrp == "" {
		return "", fmt.Errorf("%w: empty hrp", ErrInvalidAddress)
	}
	hrpLower := strings.ToLower(hrp)
	data5, err := convertBits(raw, 8, 5, true)
	if err != nil {
		return "", err
	}
	csum := bech32mCreateChecksum(hrpLower, data5)
	var b strings.Builder
	b.Grow(len(hrpLower) + 1 + len(data5) + len(csum))
	b.WriteString(hrpLower)
	b.WriteByte('1')
	for _, d := range data5 {
		b.WriteByte(bech32Charset[d])
	}
	for _, d := range csum {
		b.WriteByte(bech32Charset[d])
	}
	return b.String(), nil
}

// decodeBech32mRaw decodes and checksum-verifies a BIP-350 Bech32m string into
// (hrp, 5-bit data values without checksum), rejecting out-of-range ASCII
// characters (including whitespace), mixed case, invalid characters, and
// checksum mismatches strictly per BIP-350.
func decodeBech32mRaw(s string) (string, []byte, error) {
	if len(s) < 8 || len(s) > 90 {
		return "", nil, fmt.Errorf("%w: invalid length %d", ErrInvalidAddress, len(s))
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, fmt.Errorf("%w: non-ASCII character", ErrInvalidAddress)
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, fmt.Errorf("%w: mixed case not allowed", ErrInvalidAddress)
	}
	lower := strings.ToLower(s)
	sep := strings.LastIndexByte(lower, '1')
	if sep < 1 || sep+7 > len(lower) {
		return "", nil, fmt.Errorf("%w: missing or misplaced separator", ErrInvalidAddress)
	}
	hrp := lower[:sep]
	dataPart := lower[sep+1:]
	data5 := make([]byte, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		idx := strings.IndexByte(bech32Charset, dataPart[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("%w: invalid bech32m char %q", ErrInvalidAddress, dataPart[i])
		}
		data5[i] = byte(idx)
	}
	if !bech32mVerifyChecksum(hrp, data5) {
		return "", nil, fmt.Errorf("%w: checksum mismatch", ErrInvalidAddress)
	}
	return hrp, data5[:len(data5)-6], nil
}

// DecodeBech32m decodes and checksum-verifies a BIP-350 Bech32m string into
// (hrp, raw 8-bit payload), rejecting mixed-case encodings, invalid characters,
// invalid 5-to-8 padding, and checksum mismatches.
func DecodeBech32m(s string) (string, []byte, error) {
	hrp, payload5, err := decodeBech32mRaw(s)
	if err != nil {
		return "", nil, err
	}
	raw, err := convertBits(payload5, 5, 8, false)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid 5-to-8 padding", ErrInvalidAddress)
	}
	return hrp, raw, nil
}
