package protocol

import (
	"errors"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func v11_06FillHash(b byte) ncrypto.Hash {
	var h ncrypto.Hash
	for i := range h {
		h[i] = b
	}
	return h
}

func v11_06NewEngine(t *testing.T, epoch uint64) *EpochEngine {
	t.Helper()
	pol := DefaultEdgePolicy()
	pol.SignificanceBatchBytes = 4
	pol.SignificanceMinBatches = 2
	eng, err := NewEpochEngine(epoch, pol, NewLedger(), makeTestBaseline(4))
	if err != nil {
		t.Fatalf("NewEpochEngine(%d): %v", epoch, err)
	}
	return eng
}

// TestV11_06_EngineGoldenDigestsAndV10Control covers requirement (a) on the
// protocol/engine side: checks CanaryExamHash, FullExamHash, ExamRoot_v1 for
// "ep1-exam", "a" (1B lower bound), and "通"*85+"a" (exact 256 UTF-8 bytes
// upper bound) via both CanonicalExamRootV1 and EpochEngine.FinalizeFutureRealityV11,
// plus confirms v10 ComputeCanonicalExamRoot / FinalizeFutureReality remain unchanged.
func TestV11_06_EngineGoldenDigestsAndV10Control(t *testing.T) {
	const (
		wantCanaryHex = "26793b111b3453ec1db5d149cbcba1dd39f2fdc022943127157bd727678a7830"
		wantFullHex   = "430e4c83e1db4dfdf8d5ad85a8fd7805d953bc1f1b5910b90c4d38e523c92321"
		wantEp1Hex    = "b2f8e627b94b9965fb3fe2988a6e1bef369b20a1eab1355631dcfb5dd37e4608"
		wantMin1BHex  = "3b34d6d0ee94fa426584ce2eebd6a9846c4defc753e31ff2ffaf20d189301230"
		wantMax256Hex = "ac39e27b52718fcdc81549e47f0e78e55e40ce23f9c82d706b4458e94310e754"
		wantV10Hex    = "dd1b99d7f2c079b9f23642fbf2bd15364eeeadb648cdee2a250e11565d0fbcbd"
	)

	fbHash := v11_06FillHash(0x05)
	canary := &evalvm.Exam{Name: "ep1-exam-canary", Tokens: []uint32{1, 2}}
	full := &evalvm.Exam{Name: "ep1-exam", Tokens: []uint32{1, 2, 3, 4}}

	if got := canary.Hash().Hex(); got != wantCanaryHex {
		t.Fatalf("CanaryExamHash = %s, want %s", got, wantCanaryHex)
	}
	if got := full.Hash().Hex(); got != wantFullHex {
		t.Fatalf("FullExamHash = %s, want %s", got, wantFullHex)
	}

	// Verify v10 control digest unchanged (both direct helper and FinalizeFutureReality).
	if got := ComputeCanonicalExamRoot(1, fbHash, canary.Hash(), full.Hash()).Hex(); got != wantV10Hex {
		t.Fatalf("v10 ComputeCanonicalExamRoot = %s, want %s", got, wantV10Hex)
	}
	engV10 := v11_06NewEngine(t, 1)
	if err := engV10.FinalizeFutureReality(fbHash, canary, full); err != nil {
		t.Fatalf("v10 FinalizeFutureReality: %v", err)
	}
	if got := engV10.ExamRoot().Hex(); got != wantV10Hex {
		t.Fatalf("v10 eng.ExamRoot() = %s, want %s", got, wantV10Hex)
	}

	name256 := strings.Repeat("通", 85) + "a"
	if len(name256) != 256 {
		t.Fatalf("expected len(name256)=256, got %d", len(name256))
	}

	cases := []struct {
		label   string
		name    string
		wantHex string
	}{
		{"Normative_ep1-exam", "ep1-exam", wantEp1Hex},
		{"LowerBound_1B", "a", wantMin1BHex},
		{"UpperBound_256B_UTF8", name256, wantMax256Hex},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			root, err := CanonicalExamRootV1(1, fbHash, canary.Hash(), full.Hash(), tc.name)
			if err != nil {
				t.Fatalf("CanonicalExamRootV1(%s): %v", tc.label, err)
			}
			if root.Hex() != tc.wantHex {
				t.Fatalf("CanonicalExamRootV1(%s) = %s, want %s", tc.label, root.Hex(), tc.wantHex)
			}

			eng := v11_06NewEngine(t, 1)
			fExam := &evalvm.Exam{Name: tc.name, Tokens: []uint32{1, 2, 3, 4}}
			if err := eng.FinalizeFutureRealityV11(fbHash, canary, fExam); err != nil {
				t.Fatalf("FinalizeFutureRealityV11(%s): %v", tc.label, err)
			}
			if eng.ExamRoot().Hex() != tc.wantHex {
				t.Fatalf("FinalizeFutureRealityV11(%s) ExamRoot = %s, want %s", tc.label, eng.ExamRoot().Hex(), tc.wantHex)
			}
		})
	}
}

// TestV11_06_NameValidationBoundariesProtocol covers requirement (b) across
// ValidateExamNameV11, CanonicalExamRootV1, and FinalizeFutureRealityV11.
func TestV11_06_NameValidationBoundariesProtocol(t *testing.T) {
	fbHash := v11_06FillHash(0x05)
	canary := &evalvm.Exam{Name: "c-canary", Tokens: []uint32{1, 2}}
	fullTokens := []uint32{1, 2, 3, 4}
	canaryH := canary.Hash()
	fullH := (&evalvm.Exam{Tokens: fullTokens}).Hash()

	rejected := []struct {
		label string
		name  string
	}{
		{"Empty", ""},
		{"ASCII_257B", strings.Repeat("a", 257)},
		{"UTF8_257B_87Runes", strings.Repeat("通", 85) + "ab"},
		{"InvalidByte_0xFF", "\xff"},
		{"TruncatedSequence", "\xe9\x80"},
		{"OverlongEncoding", "\xc0\x80"},
		{"SurrogateCodePoint", "\xed\xa0\x80"},
		{"AboveU10FFFF", "\xf4\x90\x80\x80"},
	}

	for _, tc := range rejected {
		t.Run("Reject/"+tc.label, func(t *testing.T) {
			if err := ValidateExamNameV11(tc.name); !errors.Is(err, ErrInvalidExamName) {
				t.Fatalf("ValidateExamNameV11(%s) = %v, want ErrInvalidExamName", tc.label, err)
			}
			root, err := CanonicalExamRootV1(1, fbHash, canaryH, fullH, tc.name)
			if !errors.Is(err, ErrInvalidExamName) {
				t.Fatalf("CanonicalExamRootV1(%s) err = %v, want ErrInvalidExamName", tc.label, err)
			}
			if !root.IsZero() {
				t.Fatalf("CanonicalExamRootV1(%s) returned non-zero root %s on error", tc.label, root.Hex())
			}

			eng := v11_06NewEngine(t, 1)
			err = eng.FinalizeFutureRealityV11(fbHash, canary, &evalvm.Exam{Name: tc.name, Tokens: fullTokens})
			if !errors.Is(err, ErrInvalidExam) || !errors.Is(err, ErrInvalidExamName) {
				t.Fatalf("FinalizeFutureRealityV11(%s) err = %v, want ErrInvalidExam + ErrInvalidExamName", tc.label, err)
			}
		})
	}

	accepted := []struct {
		label string
		name  string
	}{
		{"ASCII_1B", "a"},
		{"ASCII_256B", strings.Repeat("a", 256)},
		{"UTF8_256B", strings.Repeat("通", 85) + "a"},
		{"EmbeddedNUL", "a\x00b"},
		{"LeadingBOM", "\xef\xbb\xbfx"},
	}

	for _, tc := range accepted {
		t.Run("Accept/"+tc.label, func(t *testing.T) {
			if err := ValidateExamNameV11(tc.name); err != nil {
				t.Fatalf("ValidateExamNameV11(%s): unexpected error %v", tc.label, err)
			}
			root, err := CanonicalExamRootV1(1, fbHash, canaryH, fullH, tc.name)
			if err != nil {
				t.Fatalf("CanonicalExamRootV1(%s): unexpected error %v", tc.label, err)
			}
			if root.IsZero() {
				t.Fatalf("CanonicalExamRootV1(%s) returned zero root", tc.label)
			}

			eng := v11_06NewEngine(t, 1)
			if err := eng.FinalizeFutureRealityV11(fbHash, canary, &evalvm.Exam{Name: tc.name, Tokens: fullTokens}); err != nil {
				t.Fatalf("FinalizeFutureRealityV11(%s): unexpected error %v", tc.label, err)
			}
			if eng.ExamRoot() != root {
				t.Fatalf("FinalizeFutureRealityV11(%s) root %s != CanonicalExamRootV1 %s", tc.label, eng.ExamRoot().Hex(), root.Hex())
			}
		})
	}
}

// TestV11_06_NameSensitivityAndFieldSwapProtocol covers requirement (c) on the
// protocol side: changing only name ("ep1-exam" -> "ep1-exaM", +1 byte, "a" -> "b")
// or swapping canary and full hashes always changes CanonicalExamRootV1.
func TestV11_06_NameSensitivityAndFieldSwapProtocol(t *testing.T) {
	fbHash := v11_06FillHash(0x05)
	canaryH := (&evalvm.Exam{Tokens: []uint32{1, 2}}).Hash()
	fullH := (&evalvm.Exam{Tokens: []uint32{1, 2, 3, 4}}).Hash()

	base, err := CanonicalExamRootV1(1, fbHash, canaryH, fullH, "ep1-exam")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		name  string
	}{
		{"CaseChange", "ep1-exaM"},
		{"AppendOneByte", "ep1-exam!"},
	} {
		got, err := CanonicalExamRootV1(1, fbHash, canaryH, fullH, tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if got == base {
			t.Fatalf("%s produced identical root %s", tc.label, got.Hex())
		}
	}

	rootA, err := CanonicalExamRootV1(1, fbHash, canaryH, fullH, "a")
	if err != nil {
		t.Fatal(err)
	}
	rootB, err := CanonicalExamRootV1(1, fbHash, canaryH, fullH, "b")
	if err != nil {
		t.Fatal(err)
	}
	if rootA == rootB {
		t.Fatalf(`"a" and "b" produced identical root %s`, rootA.Hex())
	}

	swapped, err := CanonicalExamRootV1(1, fbHash, fullH, canaryH, "ep1-exam")
	if err != nil {
		t.Fatal(err)
	}
	if swapped == base {
		t.Fatalf("swapping canary and full hashes produced identical root %s", swapped.Hex())
	}
}

// TestV11_06_EngineFailureLeavesStateUnchangedAndIgnoresCanaryName covers
// requirement (f):
//   - Invalid fullExam.Name rejects FinalizeFutureRealityV11 while preserving
//     StageCommit, zero ExamRoot(), zero futureBlockHash, and nil exams;
//   - Subsequent valid call on the SAME engine succeeds with the normative golden;
//   - Invalid canaryExam.Name (e.g. "\xff" or "") with valid fullExam.Name
//     succeeds (proving only fullExam.Name is validated and committed).
func TestV11_06_EngineFailureLeavesStateUnchangedAndIgnoresCanaryName(t *testing.T) {
	const wantEp1Hex = "b2f8e627b94b9965fb3fe2988a6e1bef369b20a1eab1355631dcfb5dd37e4608"

	fbHash := v11_06FillHash(0x05)
	canary := &evalvm.Exam{Name: "ep1-exam-canary", Tokens: []uint32{1, 2}}
	fullValid := &evalvm.Exam{Name: "ep1-exam", Tokens: []uint32{1, 2, 3, 4}}

	eng := v11_06NewEngine(t, 1)
	for _, badName := range []string{"", "\xff", strings.Repeat("a", 257)} {
		err := eng.FinalizeFutureRealityV11(fbHash, canary, &evalvm.Exam{Name: badName, Tokens: []uint32{1, 2, 3, 4}})
		if !errors.Is(err, ErrInvalidExam) || !errors.Is(err, ErrInvalidExamName) {
			t.Fatalf("bad name %q: got %v, want ErrInvalidExam + ErrInvalidExamName", badName, err)
		}
		if eng.stage != StageCommit {
			t.Fatalf("bad name %q mutated stage to %s, want %s", badName, eng.stage, StageCommit)
		}
		if !eng.ExamRoot().IsZero() {
			t.Fatalf("bad name %q set non-zero ExamRoot %s", badName, eng.ExamRoot().Hex())
		}
		if !eng.futureBlockHash.IsZero() {
			t.Fatalf("bad name %q mutated futureBlockHash to %s", badName, eng.futureBlockHash.Hex())
		}
		if eng.canaryExam != nil || eng.fullExam != nil {
			t.Fatalf("bad name %q populated engine exam pointers", badName)
		}
	}

	// Retry on the exact same engine with valid inputs -> MUST succeed and match golden.
	if err := eng.FinalizeFutureRealityV11(fbHash, canary, fullValid); err != nil {
		t.Fatalf("retry FinalizeFutureRealityV11 with valid inputs failed: %v", err)
	}
	if eng.stage != StageReveal {
		t.Fatalf("after valid retry, stage = %s, want %s", eng.stage, StageReveal)
	}
	if got := eng.ExamRoot().Hex(); got != wantEp1Hex {
		t.Fatalf("after valid retry, ExamRoot = %s, want %s", got, wantEp1Hex)
	}

	// canaryExam.Name invalid ("\xff" and "") while fullExam.Name is valid -> MUST succeed!
	for _, badCanaryName := range []string{"\xff", "", strings.Repeat("x", 300)} {
		eng2 := v11_06NewEngine(t, 1)
		badCanary := &evalvm.Exam{Name: badCanaryName, Tokens: []uint32{1, 2}}
		if err := eng2.FinalizeFutureRealityV11(fbHash, badCanary, fullValid); err != nil {
			t.Fatalf("canaryExam.Name=%q with valid fullExam.Name should succeed, got %v", badCanaryName, err)
		}
		if got := eng2.ExamRoot().Hex(); got != wantEp1Hex {
			t.Fatalf("canaryExam.Name=%q produced root %s, want %s", badCanaryName, got, wantEp1Hex)
		}
	}
}
