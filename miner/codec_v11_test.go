package miner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

type noeCorpusFile struct {
	Schema  string          `json:"schema"`
	SpecRef string          `json:"spec_ref"`
	Cases   []noeCorpusCase `json:"cases"`
}

type noeCorpusCase struct {
	ID             string `json:"id"`
	Description    string `json:"description"`
	Hex            string `json:"hex"`
	ByteLen        int    `json:"byte_len"`
	SHA256         string `json:"sha256"`
	ExpectV10OK    bool   `json:"expect_v10_ok"`
	ExpectV11OK    bool   `json:"expect_v11_ok"`
	CheckRoundTrip bool   `json:"check_roundtrip"`
}

func loadNoeCorpus(t *testing.T) noeCorpusFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "evalvm", "testdata", "noe_v2_codec_corpus.json"))
	if err != nil {
		t.Fatalf("read shared corpus: %v", err)
	}
	var c noeCorpusFile
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("unmarshal shared corpus: %v", err)
	}
	if len(c.Cases) < 30 {
		t.Fatalf("shared corpus unexpectedly small: %d cases", len(c.Cases))
	}
	return c
}

func TestV11_01_SharedCorpusV10AndV11DecodeAndRoundTrip(t *testing.T) {
	corpus := loadNoeCorpus(t)
	for _, tc := range corpus.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			raw, err := hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatalf("decode hex: %v", err)
			}
			if len(raw) != tc.ByteLen {
				t.Fatalf("byte_len=%d != len(raw)=%d", tc.ByteLen, len(raw))
			}
			sum := sha256.Sum256(raw)
			if gotHex := hex.EncodeToString(sum[:]); gotHex != tc.SHA256 {
				t.Fatalf("sha256=%s != want %s", gotHex, tc.SHA256)
			}

			// 1. Wire v10 decoder (DecodeBrain) must remain unchanged.
			b10, err10 := DecodeBrain(raw)
			if tc.ExpectV10OK && err10 != nil {
				t.Fatalf("v10 DecodeBrain unexpectedly failed: %v", err10)
			}
			if !tc.ExpectV10OK && err10 == nil {
				t.Fatalf("v10 DecodeBrain unexpectedly accepted illegal vector (%s)", tc.Description)
			}

			// 2. Wire v11 strict decoder (DecodeBrainV11).
			b11, err11 := DecodeBrainV11(raw)
			if tc.ExpectV11OK && err11 != nil {
				t.Fatalf("v11 DecodeBrainV11 unexpectedly failed: %v", err11)
			}
			if !tc.ExpectV11OK && err11 == nil {
				t.Fatalf("v11 DecodeBrainV11 unexpectedly accepted vector (%s)", tc.Description)
			}

			// 3. Round-trip byte-for-byte identity for valid v11 vectors.
			if tc.CheckRoundTrip {
				if !tc.ExpectV11OK || b11 == nil || b10 == nil {
					t.Fatalf("check_roundtrip requires ExpectV11OK")
				}
				re10, err := EncodeBrain(b10)
				if err != nil {
					t.Fatalf("v10 EncodeBrain roundtrip failed: %v", err)
				}
				if !bytes.Equal(re10, raw) {
					t.Fatalf("v10 EncodeBrain roundtrip bytes differ (got %dB, want %dB)", len(re10), len(raw))
				}
				re11, err := EncodeBrainV11(b11)
				if err != nil {
					t.Fatalf("v11 EncodeBrainV11 roundtrip failed: %v", err)
				}
				if !bytes.Equal(re11, raw) {
					t.Fatalf("v11 EncodeBrainV11 roundtrip bytes differ (got %dB, want %dB)", len(re11), len(raw))
				}
			}
		})
	}
}

func TestV11_01_LeadingBOM99ByteVectorV10AcceptsV11RejectsAndV10VMUnchanged(t *testing.T) {
	corpus := loadNoeCorpus(t)
	var raw99 []byte
	for _, tc := range corpus.Cases {
		if tc.ID == "spec_99b_leading_bom" {
			var err error
			raw99, err = hex.DecodeString(tc.Hex)
			if err != nil {
				t.Fatalf("decode spec_99b_leading_bom: %v", err)
			}
			break
		}
	}
	if len(raw99) != 99 {
		t.Fatalf("missing or wrong-length spec_99b_leading_bom (%d bytes)", len(raw99))
	}

	// Wire v10 DecodeBrain, Brain.Validate, and WeightRootV2 MUST still accept the 99B BOM vector.
	b10, err := DecodeBrain(raw99)
	if err != nil {
		t.Fatalf("v10 DecodeBrain must accept 99B BOM vector, got: %v", err)
	}
	if b10.Name != "\xEF\xBB\xBFfoo" {
		t.Fatalf("v10 decoded name = %q, want %q", b10.Name, "\xEF\xBB\xBFfoo")
	}
	if _, err := b10.Validate(evalvm.TierEdge()); err != nil {
		t.Fatalf("v10 Brain.Validate must remain unchanged on 99B BOM vector: %v", err)
	}
	if b10.WeightRoot().IsZero() {
		t.Fatalf("v10 WeightRoot() unexpectedly returned zero hash on 99B BOM vector")
	}

	// Wire v11 DecodeBrainV11 MUST reject with ErrLeadingUTF8BOM.
	if _, err := DecodeBrainV11(raw99); !errors.Is(err, evalvm.ErrLeadingUTF8BOM) {
		t.Fatalf("v11 DecodeBrainV11(99B BOM) err = %v, want ErrLeadingUTF8BOM", err)
	}
}

func TestV11_01_EncodeDirectionStrictChecks(t *testing.T) {
	baseProg := &evalvm.Program{
		VocabSize:    4,
		RegisterDims: []uint32{4},
		OutputReg:    0,
		Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, SrcA: 0, WeightID: 0}},
	}

	makeBrain := func(name string, fmt evalvm.TensorFormat, cols uint32) *evalvm.Brain {
		return &evalvm.Brain{
			Name:    name,
			Program: baseProg,
			Weights: &evalvm.Weights{
				Tensors: []evalvm.WeightTensor{
					{Rows: 1, Cols: cols, Format: fmt, Values: make([]int32, cols)},
				},
			},
		}
	}

	cases := []struct {
		name      string
		brain     *evalvm.Brain
		wantV11   error
		wantV10OK bool
	}{
		{"leading_bom_foo", makeBrain("\xEF\xBB\xBFfoo", evalvm.TensorFormatDenseQ16, 4), evalvm.ErrLeadingUTF8BOM, true},
		{"only_bom", makeBrain("\xEF\xBB\xBF", evalvm.TensorFormatDenseQ16, 4), evalvm.ErrLeadingUTF8BOM, true},
		{"middle_bom_ok", makeBrain("a\xEF\xBB\xBFb", evalvm.TensorFormatDenseQ16, 4), nil, true},
		{"q8_aligned_9", makeBrain("q8-ok", evalvm.TensorFormatQ8B32, 9), nil, true},
		{"q8_misaligned_4", makeBrain("q8-bad", evalvm.TensorFormatQ8B32, 4), evalvm.ErrMisalignedQuantizedCols, true},
		{"q4_aligned_5", makeBrain("q4-ok", evalvm.TensorFormatQ4B32, 5), nil, true},
		{"q4_misaligned_4", makeBrain("q4-bad", evalvm.TensorFormatQ4B32, 4), evalvm.ErrMisalignedQuantizedCols, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// v10 EncodeBrain stays unchanged.
			raw10, err10 := EncodeBrain(tc.brain)
			if tc.wantV10OK && err10 != nil {
				t.Fatalf("v10 EncodeBrain unexpectedly failed: %v", err10)
			}

			// v11 EncodeBrainV11 and WriteBrainV11 enforce strict checks.
			raw11, err11 := EncodeBrainV11(tc.brain)
			var buf bytes.Buffer
			errW11 := WriteBrainV11(&buf, tc.brain)
			if tc.wantV11 != nil {
				if !errors.Is(err11, tc.wantV11) {
					t.Fatalf("EncodeBrainV11 err = %v, want %v", err11, tc.wantV11)
				}
				if !errors.Is(errW11, tc.wantV11) {
					t.Fatalf("WriteBrainV11 err = %v, want %v", errW11, tc.wantV11)
				}
				return
			}
			if err11 != nil || errW11 != nil {
				t.Fatalf("EncodeBrainV11/WriteBrainV11 unexpectedly failed: %v / %v", err11, errW11)
			}
			if !bytes.Equal(raw11, raw10) || !bytes.Equal(buf.Bytes(), raw10) {
				t.Fatalf("valid v11 encoded bytes differ from canonical v10 bytes")
			}
		})
	}
}

func TestV11_01_SiteBrainsByteExactRoundTripReadOnly(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("..", "site", "brains", "*.noe"))
	if err != nil {
		t.Fatalf("glob site/brains/*.noe: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("expected existing .noe files under site/brains/")
	}
	for _, path := range matches {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			b11, err := DecodeBrainV11(raw)
			if err != nil {
				t.Fatalf("DecodeBrainV11(%s) failed: %v", path, err)
			}
			re, err := EncodeBrainV11(b11)
			if err != nil {
				t.Fatalf("EncodeBrainV11(%s) failed: %v", path, err)
			}
			if !bytes.Equal(re, raw) {
				t.Fatalf("%s round-trip bytes differ (got %dB, want %dB)", path, len(re), len(raw))
			}
			// Parity with pure-consensus evalvm.CanonicalNOEv2Bytes (Wire v11 item 02).
			canon, err := evalvm.CanonicalNOEv2Bytes(b11)
			if err != nil {
				t.Fatalf("evalvm.CanonicalNOEv2Bytes(%s) failed: %v", path, err)
			}
			if !bytes.Equal(canon, raw) {
				t.Fatalf("evalvm.CanonicalNOEv2Bytes(%s) differs from miner.EncodeBrainV11 (%dB vs %dB)", path, len(canon), len(raw))
			}
		})
	}
}
