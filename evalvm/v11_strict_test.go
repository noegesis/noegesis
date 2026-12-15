package evalvm

import (
	"testing"
	"unicode/utf8"
)

func TestV11_02_IsValidUTF8MatchesStdlib(t *testing.T) {
	samples := [][]byte{
		{},
		[]byte("foo"),
		[]byte("hello 世界 🚀"),
		[]byte("\xEF\xBB\xBFfoo"), // valid UTF-8 (leading BOM rejected separately by ValidateBrainNameV11)
		[]byte{0x00, 0x7F},
		[]byte{0xC2, 0x80},             // min 2-byte U+0080
		[]byte{0xDF, 0xBF},             // max 2-byte U+07FF
		[]byte{0xE0, 0xA0, 0x80},       // min 3-byte U+0800
		[]byte{0xED, 0x9F, 0xBF},       // U+D7FF (just before surrogate)
		[]byte{0xEE, 0x80, 0x80},       // U+E000 (just after surrogate)
		[]byte{0xEF, 0xBF, 0xBF},       // U+FFFF
		[]byte{0xF0, 0x90, 0x80, 0x80}, // min 4-byte U+10000
		[]byte{0xF4, 0x8F, 0xBF, 0xBF}, // max Unicode U+10FFFF
		// Invalid sequences:
		[]byte{0x80},                   // stray continuation
		[]byte{0xC0, 0xAF},             // overlong 2-byte '/'
		[]byte{0xC1, 0xBF},             // overlong 2-byte
		[]byte{0xE0, 0x80, 0xAF},       // overlong 3-byte
		[]byte{0xE0, 0x9F, 0xBF},       // overlong 3-byte
		[]byte{0xED, 0xA0, 0x80},       // UTF-16 surrogate U+D800
		[]byte{0xED, 0xBF, 0xBF},       // UTF-16 surrogate U+DFFF
		[]byte{0xF0, 0x80, 0x80, 0x80}, // overlong 4-byte
		[]byte{0xF0, 0x8F, 0xBF, 0xBF}, // overlong 4-byte
		[]byte{0xF4, 0x90, 0x80, 0x80}, // > U+10FFFF (U+110000)
		[]byte{0xF5, 0x80, 0x80, 0x80}, // > U+10FFFF
		[]byte{0xC2},                   // truncated 2-byte
		[]byte{0xE1, 0x80},             // truncated 3-byte
		[]byte{0xF1, 0x80, 0x80},       // truncated 4-byte
		[]byte{0xFF},                   // invalid lead byte
	}

	for i, s := range samples {
		got := isValidUTF8(s)
		want := utf8.Valid(s)
		if got != want {
			t.Fatalf("sample %d (%x): isValidUTF8=%v != utf8.Valid=%v", i, s, got, want)
		}
	}
}
