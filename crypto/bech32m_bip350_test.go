package crypto

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func decodeSegWitBech32mForTest(addr string) (hrp string, ver byte, prog []byte, err error) {
	hrp, data5, err := decodeBech32mRaw(addr)
	if err != nil {
		return "", 0, nil, err
	}
	if hrp != "bc" && hrp != "tb" {
		return "", 0, nil, fmt.Errorf("invalid segwit HRP %q", hrp)
	}
	if len(data5) < 1 {
		return "", 0, nil, fmt.Errorf("empty data section")
	}
	ver = data5[0]
	if ver == 0 || ver > 16 {
		return "", 0, nil, fmt.Errorf("invalid Bech32m witness version %d (must be 1..16)", ver)
	}
	prog, err = convertBits(data5[1:], 5, 8, false)
	if err != nil {
		return "", 0, nil, err
	}
	if len(prog) < 2 || len(prog) > 40 {
		return "", 0, nil, fmt.Errorf("invalid witness program length %d", len(prog))
	}
	return hrp, ver, prog, nil
}

func encodeSegWitBech32mForTest(hrp string, ver byte, prog []byte) (string, error) {
	data5, err := convertBits(prog, 8, 5, true)
	if err != nil {
		return "", err
	}
	payload5 := append([]byte{ver}, data5...)
	csum := bech32mCreateChecksum(hrp, payload5)
	var b strings.Builder
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, d := range payload5 {
		b.WriteByte(bech32Charset[d])
	}
	for _, d := range csum {
		b.WriteByte(bech32Charset[d])
	}
	return b.String(), nil
}

// TestBIP350OfficialVectors verifies our Bech32m implementation against the
// complete official BIP-350 test vector suite (all 7 valid & 14 invalid Bech32m
// strings, all 5 valid SegWit v1..v16 Bech32m addresses including 40-byte v1
// and v16, rejection of all 3 legacy v0 Bech32 addresses, and all 15 official
// invalid SegWit addresses).
// Reference: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
func TestBIP350OfficialVectors(t *testing.T) {
	validBech32mStrings := []string{
		"A1LQFN3A",
		"a1lqfn3a",
		"an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
		"abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
		"11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
		"split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
		"?1v759aa",
	}

	for _, s := range validBech32mStrings {
		hrp, data5, err := decodeBech32mRaw(s)
		if err != nil {
			t.Fatalf("BIP-350 valid string %q rejected: %v", s, err)
		}
		csum := bech32mCreateChecksum(hrp, data5)
		var b strings.Builder
		b.WriteString(hrp)
		b.WriteByte('1')
		for _, d := range data5 {
			b.WriteByte(bech32Charset[d])
		}
		for _, d := range csum {
			b.WriteByte(bech32Charset[d])
		}
		if b.String() != strings.ToLower(s) {
			t.Fatalf("BIP-350 round-trip mismatch for %q: got %q", s, b.String())
		}
	}

	invalidBech32mStrings := []struct {
		desc string
		s    string
	}{
		{"HRP char 0x20 out of range", "\x201xj0phk"},
		{"HRP char 0x7f out of range", "\x7f1g6xzxy"},
		{"HRP char 0x80 out of range", "\x801vctc34"},
		{"overall max length > 90", "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4"},
		{"no separator character", "qyrz8wqd2c9m"},
		{"empty HRP", "1qyrz8wqd2c9m"},
		{"invalid data char b", "y1b0jsk6g"},
		{"invalid data char i", "lt1igcx5c0"},
		{"too short checksum", "in1muywd"},
		{"invalid char in checksum", "mm1crxm3i"},
		{"invalid char in checksum o", "au1s5cgom"},
		{"checksum calculated with uppercase HRP", "M1VUXWEZ"},
		{"empty HRP (minimal)", "16plkw9"},
		{"empty HRP (single char)", "1p2gdwpf"},
		{"legacy BIP-173 Bech32 constant (must fail Bech32m)", "A12UEL5L"},
		{"legacy BIP-173 v0 address 1 (must fail Bech32m)", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"},
		{"legacy BIP-173 v0 address 2 (must fail Bech32m)", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"},
		{"legacy BIP-173 v0 address 3 (must fail Bech32m)", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy"},
		{"mixed case", "Abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx"},
	}

	for _, tc := range invalidBech32mStrings {
		if _, _, err := decodeBech32mRaw(tc.s); err == nil {
			t.Fatalf("BIP-350 invalid string (%s) %q was accepted", tc.desc, tc.s)
		}
	}

	// All 5 official BIP-350 valid SegWit v1..v16 Bech32m addresses (plus uppercase check).
	validWitnessVectors := []struct {
		addr            string
		wantHRP         string
		wantVersion     byte
		wantScriptHex   string
		wantProgByteLen int
	}{
		{
			addr:            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
			wantHRP:         "bc",
			wantVersion:     1,
			wantScriptHex:   "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
			wantProgByteLen: 40,
		},
		{
			addr:            "BC1SW50QGDZ25J",
			wantHRP:         "bc",
			wantVersion:     16,
			wantScriptHex:   "6002751e",
			wantProgByteLen: 2,
		},
		{
			addr:            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
			wantHRP:         "bc",
			wantVersion:     2,
			wantScriptHex:   "5210751e76e8199196d454941c45d1b3a323",
			wantProgByteLen: 16,
		},
		{
			addr:            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
			wantHRP:         "tb",
			wantVersion:     1,
			wantScriptHex:   "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
			wantProgByteLen: 32,
		},
		{
			addr:            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
			wantHRP:         "bc",
			wantVersion:     1,
			wantScriptHex:   "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			wantProgByteLen: 32,
		},
		{
			addr:            "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0",
			wantHRP:         "bc",
			wantVersion:     1,
			wantScriptHex:   "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			wantProgByteLen: 32,
		},
	}

	for _, tc := range validWitnessVectors {
		hrp, ver, prog, err := decodeSegWitBech32mForTest(tc.addr)
		if err != nil {
			t.Fatalf("BIP-350 valid witness %q failed: %v", tc.addr, err)
		}
		if hrp != tc.wantHRP || ver != tc.wantVersion || len(prog) != tc.wantProgByteLen {
			t.Fatalf("BIP-350 witness %q hrp=%q ver=%d len=%d, want %q/%d/%d",
				tc.addr, hrp, ver, len(prog), tc.wantHRP, tc.wantVersion, tc.wantProgByteLen)
		}
		script := append([]byte{0x50 + ver, byte(len(prog))}, prog...)
		if hex.EncodeToString(script) != tc.wantScriptHex {
			t.Fatalf("BIP-350 witness %q scriptPubKey = %x, want %s", tc.addr, script, tc.wantScriptHex)
		}
		reEnc, err := encodeSegWitBech32mForTest(hrp, ver, prog)
		if err != nil {
			t.Fatalf("BIP-350 witness %q re-encode failed: %v", tc.addr, err)
		}
		if reEnc != strings.ToLower(tc.addr) {
			t.Fatalf("BIP-350 witness %q re-encode = %q, want %q", tc.addr, reEnc, strings.ToLower(tc.addr))
		}
	}

	// All 15 official BIP-350 invalid SegWit addresses.
	invalidWitnessVectors := []struct {
		desc              string
		addr              string
		failRawBech32m    bool // also fails decodeBech32mRaw directly
		failConvertBits58 bool // passes raw Bech32m checksum, fails strict 5->8 padding check
	}{
		{"Invalid human-readable part", "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", false, false},
		{"Invalid checksum (Bech32 instead of Bech32m, v1)", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", true, false},
		{"Invalid checksum (Bech32 instead of Bech32m, v2)", "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", true, false},
		{"Invalid checksum (Bech32 instead of Bech32m, v16)", "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", true, false},
		{"Invalid checksum (Bech32m instead of Bech32, v0 20B)", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", false, false},
		{"Invalid checksum (Bech32m instead of Bech32, v0 32B)", "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", false, false},
		{"Invalid character in checksum", "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", true, false},
		{"Invalid witness version (17)", "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", false, false},
		{"Invalid program length (1 byte)", "bc1pw5dgrnzv", false, false},
		{"Invalid program length (41 bytes)", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", false, false},
		{"Invalid program length for witness v0", "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", true, false},
		{"Mixed case", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", true, false},
		{"Zero padding of more than 4 bits", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", false, true},
		{"Non-zero padding in 8-to-5 conversion", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j", false, true},
		{"Empty data section", "bc1gmk9yu", false, false},
	}

	for _, tc := range invalidWitnessVectors {
		if _, _, _, err := decodeSegWitBech32mForTest(tc.addr); err == nil {
			t.Fatalf("BIP-350 invalid segwit address (%s) %q was accepted", tc.desc, tc.addr)
		}
		if tc.failRawBech32m {
			if _, _, err := decodeBech32mRaw(tc.addr); err == nil {
				t.Fatalf("BIP-350 raw Bech32m unexpectedly accepted (%s) %q", tc.desc, tc.addr)
			}
		}
		if tc.failConvertBits58 {
			_, data5, err := decodeBech32mRaw(tc.addr)
			if err != nil {
				t.Fatalf("BIP-350 padding vector (%s) %q failed before convertBits: %v", tc.desc, tc.addr, err)
			}
			if _, err := convertBits(data5[1:], 5, 8, false); err == nil {
				t.Fatalf("BIP-350 padding vector (%s) %q unexpectedly passed convertBits", tc.desc, tc.addr)
			}
		}
	}

	// Verify official Noegesis release signer address encodes cleanly to canonical Bech32m.
	rawSigner, err := hex.DecodeString("f8ee8d89bc172ccf27a519d9a61f4862401017c96b9d835cbf454d7c0030b995")
	if err != nil {
		t.Fatal(err)
	}
	var signerAddr Address
	copy(signerAddr[:], rawSigner)
	gotBech32m := signerAddr.String()
	const wantSignerBech32m = "noe1lrhgmzduzukv7fa9r8v6v86gvfqpq97fdwwcxh9lg4xhcqpshx2s66zhal"
	if gotBech32m != wantSignerBech32m {
		t.Fatalf("official signer Bech32m = %q, want %q", gotBech32m, wantSignerBech32m)
	}
	parsed, err := ParseAddress(gotBech32m)
	if err != nil || parsed != signerAddr {
		t.Fatalf("ParseAddress(%q) failed: err=%v", gotBech32m, err)
	}
}
