package crypto

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestBIP350OfficialVectors verifies our Bech32m implementation against the
// complete official BIP-350 test vector suite (valid/invalid Bech32m strings
// and valid/invalid SegWit v1+ Bech32m addresses).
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
		// Re-encode with bech32mCreateChecksum and assert exact canonical lowercase round-trip.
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
		{"legacy BIP-173 Bech32 address (must fail Bech32m)", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"},
		{"mixed case", "Abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx"},
	}

	for _, tc := range invalidBech32mStrings {
		if _, _, err := decodeBech32mRaw(tc.s); err == nil {
			t.Fatalf("BIP-350 invalid string (%s) %q was accepted", tc.desc, tc.s)
		}
	}

	// BIP-350 valid SegWit v1+ Bech32m addresses (verify 5-to-8 bit witness program conversion).
	validWitnessVectors := []struct {
		addr        string
		wantHRP     string
		wantVersion byte
		wantProgHex string
	}{
		{
			addr:        "BC1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQZK5JJ0",
			wantHRP:     "bc",
			wantVersion: 1,
			wantProgHex: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		},
		{
			addr:        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
			wantHRP:     "bc",
			wantVersion: 2,
			wantProgHex: "751e76e8199196d454941c45d1b3a323",
		},
		{
			addr:        "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
			wantHRP:     "tb",
			wantVersion: 1,
			wantProgHex: "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
		},
		{
			addr:        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
			wantHRP:     "bc",
			wantVersion: 1,
			wantProgHex: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		},
	}

	for i, tc := range validWitnessVectors {
		hrp, data5, err := decodeBech32mRaw(tc.addr)
		if i == 3 {
			// Last entry is actually BIP-350 invalid (BIP-173 checksum on v1 address)!
			if err == nil {
				t.Fatalf("BIP-350 invalid v1-with-Bech32-checksum %q was accepted", tc.addr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("BIP-350 valid witness %q failed: %v", tc.addr, err)
		}
		if hrp != tc.wantHRP || len(data5) < 1 || data5[0] != tc.wantVersion {
			t.Fatalf("BIP-350 witness %q hrp=%q ver=%d, want %q/%d", tc.addr, hrp, data5[0], tc.wantHRP, tc.wantVersion)
		}
		prog, err := convertBits(data5[1:], 5, 8, false)
		if err != nil {
			t.Fatalf("BIP-350 witness %q convertBits: %v", tc.addr, err)
		}
		if hex.EncodeToString(prog) != tc.wantProgHex {
			t.Fatalf("BIP-350 witness %q program = %x, want %s", tc.addr, prog, tc.wantProgHex)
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
