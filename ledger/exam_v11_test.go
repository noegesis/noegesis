package ledger

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func v11_06NewLedgerEngine(t *testing.T, epoch uint64) *protocol.EpochEngine {
	t.Helper()
	pol := protocol.DefaultEdgePolicy()
	pol.SignificanceBatchBytes = 4
	pol.SignificanceMinBatches = 2
	eng, err := protocol.NewEpochEngine(epoch, pol, protocol.NewLedger(), testfixtures.NewBigramBrain())
	if err != nil {
		t.Fatalf("NewEpochEngine(%d): %v", epoch, err)
	}
	return eng
}

// TestV11_06_LedgerGoldenDigestsAndV10Control covers requirement (a) on the
// ledger side (BlockExamPayload.CanonicalExamRootV11) and verifies parity with
// protocol.EpochEngine.FinalizeFutureRealityV11 as well as unchanged v10 control.
func TestV11_06_LedgerGoldenDigestsAndV10Control(t *testing.T) {
	const (
		wantCanaryHex = "26793b111b3453ec1db5d149cbcba1dd39f2fdc022943127157bd727678a7830"
		wantFullHex   = "430e4c83e1db4dfdf8d5ad85a8fd7805d953bc1f1b5910b90c4d38e523c92321"
		wantEp1Hex    = "b2f8e627b94b9965fb3fe2988a6e1bef369b20a1eab1355631dcfb5dd37e4608"
		wantMin1BHex  = "3b34d6d0ee94fa426584ce2eebd6a9846c4defc753e31ff2ffaf20d189301230"
		wantMax256Hex = "ac39e27b52718fcdc81549e47f0e78e55e40ce23f9c82d706b4458e94310e754"
		wantV10Hex    = "dd1b99d7f2c079b9f23642fbf2bd15364eeeadb648cdee2a250e11565d0fbcbd"
	)

	fbHash := v11LCFillHash(0x05)
	base := &BlockExamPayload{
		Name:         "ep1-exam",
		CanaryTokens: []uint32{1, 2},
		FullTokens:   []uint32{1, 2, 3, 4},
	}
	if got := base.CanaryExam().Hash().Hex(); got != wantCanaryHex {
		t.Fatalf("CanaryExamHash = %s, want %s", got, wantCanaryHex)
	}
	if got := base.FullExam().Hash().Hex(); got != wantFullHex {
		t.Fatalf("FullExamHash = %s, want %s", got, wantFullHex)
	}
	if got := base.CanonicalExamRoot(1, fbHash).Hex(); got != wantV10Hex {
		t.Fatalf("v10 BlockExamPayload.CanonicalExamRoot = %s, want %s", got, wantV10Hex)
	}

	cases := []struct {
		label   string
		name    string
		wantHex string
	}{
		{"Normative_ep1-exam", "ep1-exam", wantEp1Hex},
		{"LowerBound_1B", "a", wantMin1BHex},
		{"UpperBound_256B_UTF8", strings.Repeat("通", 85) + "a", wantMax256Hex},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			p := &BlockExamPayload{
				Name:         tc.name,
				CanaryTokens: []uint32{1, 2},
				FullTokens:   []uint32{1, 2, 3, 4},
			}
			ledgerRoot, err := p.CanonicalExamRootV11(1, fbHash)
			if err != nil {
				t.Fatalf("CanonicalExamRootV11(%s): %v", tc.label, err)
			}
			if ledgerRoot.Hex() != tc.wantHex {
				t.Fatalf("CanonicalExamRootV11(%s) = %s, want %s", tc.label, ledgerRoot.Hex(), tc.wantHex)
			}

			eng := v11_06NewLedgerEngine(t, 1)
			if err := eng.FinalizeFutureRealityV11(fbHash, p.CanaryExam(), p.FullExam()); err != nil {
				t.Fatalf("FinalizeFutureRealityV11(%s): %v", tc.label, err)
			}
			if eng.ExamRoot() != ledgerRoot {
				t.Fatalf("engine root %s != ledger root %s", eng.ExamRoot().Hex(), ledgerRoot.Hex())
			}
		})
	}
}

// TestV11_06_NameValidationAndStructuralBoundsLedger covers requirement (b) on
// the ledger side (BlockExamPayload.ValidateV11 & CanonicalExamRootV11), plus
// verifies ValidateV11 still runs all v10 Validate() structural/size checks.
func TestV11_06_NameValidationAndStructuralBoundsLedger(t *testing.T) {
	fbHash := v11LCFillHash(0x05)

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
		t.Run("RejectName/"+tc.label, func(t *testing.T) {
			p := &BlockExamPayload{
				Name:         tc.name,
				CanaryTokens: []uint32{1, 2},
				FullTokens:   []uint32{1, 2, 3, 4},
			}
			err := p.ValidateV11()
			if !errors.Is(err, ErrExamPayloadInvalid) || !errors.Is(err, protocol.ErrInvalidExamName) {
				t.Fatalf("ValidateV11(%s) = %v, want ErrExamPayloadInvalid + ErrInvalidExamName", tc.label, err)
			}
			root, err := p.CanonicalExamRootV11(1, fbHash)
			if !errors.Is(err, ErrExamPayloadInvalid) || !errors.Is(err, protocol.ErrInvalidExamName) {
				t.Fatalf("CanonicalExamRootV11(%s) = %v, want ErrExamPayloadInvalid + ErrInvalidExamName", tc.label, err)
			}
			if !root.IsZero() {
				t.Fatalf("CanonicalExamRootV11(%s) returned non-zero root %s on error", tc.label, root.Hex())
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
		t.Run("AcceptName/"+tc.label, func(t *testing.T) {
			p := &BlockExamPayload{
				Name:         tc.name,
				CanaryTokens: []uint32{1, 2},
				FullTokens:   []uint32{1, 2, 3, 4},
			}
			if err := p.ValidateV11(); err != nil {
				t.Fatalf("ValidateV11(%s): unexpected error %v", tc.label, err)
			}
			root, err := p.CanonicalExamRootV11(1, fbHash)
			if err != nil {
				t.Fatalf("CanonicalExamRootV11(%s): unexpected error %v", tc.label, err)
			}
			if root.IsZero() {
				t.Fatalf("CanonicalExamRootV11(%s) returned zero root", tc.label)
			}
		})
	}

	// Verify v10 Validate() structural/size checks remain enforced by ValidateV11 (guards RV #15).
	t.Run("V10StructuralAndSizeChecksEnforced", func(t *testing.T) {
		var nilPayload *BlockExamPayload
		if err := nilPayload.ValidateV11(); !errors.Is(err, ErrExamPayloadInvalid) {
			t.Fatalf("nil.ValidateV11() = %v, want ErrExamPayloadInvalid", err)
		}
		shortCanary := &BlockExamPayload{Name: "valid", CanaryTokens: []uint32{1}, FullTokens: []uint32{1, 2}}
		if err := shortCanary.ValidateV11(); !errors.Is(err, ErrExamPayloadInvalid) {
			t.Fatalf("short canary ValidateV11() = %v, want ErrExamPayloadInvalid", err)
		}
		shortFull := &BlockExamPayload{Name: "valid", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1}}
		if err := shortFull.ValidateV11(); !errors.Is(err, ErrExamPayloadInvalid) {
			t.Fatalf("short full ValidateV11() = %v, want ErrExamPayloadInvalid", err)
		}
		oversized := &BlockExamPayload{
			Name:         "valid",
			CanaryTokens: make([]uint32, MaxBlockExamBytes/4),
			FullTokens:   []uint32{1, 2},
		}
		if err := oversized.ValidateV11(); !errors.Is(err, ErrExamPayloadInvalid) {
			t.Fatalf("oversized ValidateV11() = %v, want ErrExamPayloadInvalid", err)
		}
	})
}

// TestV11_06_NameSensitivityAndNoEmptyRewrite covers requirements (c) and (d):
//   - Changing name ("ep1-exam" -> "ep1-exaM", +1 byte, "a" -> "b") or swapping
//     CanaryTokens and FullTokens changes CanonicalExamRootV11;
//   - Empty Name "" is rejected by both v11 paths and NEVER rewrites to "block-exam";
//   - Wire v10 BlockExamPayload.Validate / FullExam / CanonicalExamRoot keep their
//     legacy empty-name behavior unchanged.
func TestV11_06_NameSensitivityAndNoEmptyRewrite(t *testing.T) {
	const wantV10Hex = "dd1b99d7f2c079b9f23642fbf2bd15364eeeadb648cdee2a250e11565d0fbcbd"
	fbHash := v11LCFillHash(0x05)

	pBase := &BlockExamPayload{Name: "ep1-exam", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
	baseRoot, err := pBase.CanonicalExamRootV11(1, fbHash)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"ep1-exaM", "ep1-exam!"} {
		p := &BlockExamPayload{Name: name, CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
		r, err := p.CanonicalExamRootV11(1, fbHash)
		if err != nil {
			t.Fatal(err)
		}
		if r == baseRoot {
			t.Fatalf("name=%q produced identical root %s", name, r.Hex())
		}
	}

	pA := &BlockExamPayload{Name: "a", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
	pB := &BlockExamPayload{Name: "b", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
	rA, err := pA.CanonicalExamRootV11(1, fbHash)
	if err != nil {
		t.Fatal(err)
	}
	rB, err := pB.CanonicalExamRootV11(1, fbHash)
	if err != nil {
		t.Fatal(err)
	}
	if rA == rB {
		t.Fatalf(`"a" and "b" produced identical ledger root %s`, rA.Hex())
	}

	pSwapped := &BlockExamPayload{Name: "ep1-exam", CanaryTokens: []uint32{1, 2, 3, 4}, FullTokens: []uint32{1, 2}}
	rSwapped, err := pSwapped.CanonicalExamRootV11(1, fbHash)
	if err != nil {
		t.Fatal(err)
	}
	if rSwapped == baseRoot {
		t.Fatalf("swapping CanaryTokens and FullTokens produced identical root %s", rSwapped.Hex())
	}

	// Empty name "" MUST be rejected by v11 (never rewritten to "block-exam"), while v10 stays unchanged.
	pEmpty := &BlockExamPayload{Name: "", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
	if err := pEmpty.ValidateV11(); !errors.Is(err, ErrExamPayloadInvalid) || !errors.Is(err, protocol.ErrInvalidExamName) {
		t.Fatalf("pEmpty.ValidateV11() = %v, want ErrExamPayloadInvalid + ErrInvalidExamName", err)
	}
	if _, err := pEmpty.CanonicalExamRootV11(1, fbHash); !errors.Is(err, ErrExamPayloadInvalid) || !errors.Is(err, protocol.ErrInvalidExamName) {
		t.Fatalf("pEmpty.CanonicalExamRootV11() = %v, want ErrExamPayloadInvalid + ErrInvalidExamName", err)
	}
	pBlockExam := &BlockExamPayload{Name: "block-exam", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
	if _, err := pBlockExam.CanonicalExamRootV11(1, fbHash); err != nil {
		t.Fatalf("explicit name 'block-exam' should still be valid: %v", err)
	}

	// Lock Wire v10 empty-name behavior unchanged.
	if err := pEmpty.Validate(); err != nil {
		t.Fatalf("v10 pEmpty.Validate() must still succeed, got %v", err)
	}
	if pEmpty.FullExam().Name != "block-exam" {
		t.Fatalf("v10 pEmpty.FullExam().Name = %q, want %q", pEmpty.FullExam().Name, "block-exam")
	}
	if got := pEmpty.CanonicalExamRoot(1, fbHash).Hex(); got != wantV10Hex {
		t.Fatalf("v10 pEmpty.CanonicalExamRoot = %s, want %s", got, wantV10Hex)
	}
}

// TestV11_06_EngineAndLedgerSameRoot60RandomCases covers requirement (e) and R5:
// across the normative golden plus 60 deterministic pseudo-random valid inputs
// (varying epoch, futureBlockHash, token lengths 2..64, valid UTF-8 names
// 1..256 bytes including multi-byte UTF-8, NUL, and BOM),
// engine.FinalizeFutureRealityV11(fbHash, p.CanaryExam(), p.FullExam()) produces
// the EXACT same ExamRoot as p.CanonicalExamRootV11(epoch, fbHash).
func TestV11_06_EngineAndLedgerSameRoot60RandomCases(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261218, 6))
	fragments := []string{"a", "Z", "0", "-", "_", " ", "\x00", "通", "测", "试", "é", "🚀", "\xef\xbb\xbf"}

	for i := 0; i < 60; i++ {
		epoch := uint64(rng.IntN(100_000)) + 1
		var fbHash ncrypto.Hash
		seed := sha256.Sum256([]byte(fmt.Sprintf("v11-06-fb-%d", i)))
		copy(fbHash[:], seed[:])

		canaryLen := 2 + rng.IntN(63) // 2..64
		fullLen := 2 + rng.IntN(63)   // 2..64
		canaryToks := make([]uint32, canaryLen)
		for j := range canaryToks {
			canaryToks[j] = uint32(rng.IntN(4))
		}
		fullToks := make([]uint32, fullLen)
		for j := range fullToks {
			fullToks[j] = uint32(rng.IntN(4))
		}

		// Build a deterministic valid UTF-8 name of 1..256 bytes.
		targetBytes := 1 + rng.IntN(protocol.MaxExamNameBytesV11)
		var sb strings.Builder
		for sb.Len() < targetBytes {
			frag := fragments[rng.IntN(len(fragments))]
			if sb.Len()+len(frag) > targetBytes {
				sb.WriteByte('a')
			} else {
				sb.WriteString(frag)
			}
		}
		name := sb.String()

		p := &BlockExamPayload{
			Name:         name,
			CanaryTokens: canaryToks,
			FullTokens:   fullToks,
		}
		ledgerRoot, err := p.CanonicalExamRootV11(epoch, fbHash)
		if err != nil {
			t.Fatalf("case %d (len=%d): CanonicalExamRootV11: %v", i, len(name), err)
		}

		eng := v11_06NewLedgerEngine(t, epoch)
		if err := eng.FinalizeFutureRealityV11(fbHash, p.CanaryExam(), p.FullExam()); err != nil {
			t.Fatalf("case %d (len=%d): FinalizeFutureRealityV11: %v", i, len(name), err)
		}
		if eng.ExamRoot() != ledgerRoot {
			t.Fatalf("case %d: engine.ExamRoot()=%s != ledger.CanonicalExamRootV11=%s",
				i, eng.ExamRoot().Hex(), ledgerRoot.Hex())
		}
	}
}

// TestV11_06_ProductionCodeDoesNotReferenceV11ExamRootSymbols covers
// requirement (h): scans BOTH protocol/exam_root_v11.go and ledger/exam_v11.go
// via go/ast (including exported methods ValidateV11, CanonicalExamRootV11, and
// FinalizeFutureRealityV11) and verifies ZERO non-test Go files outside those
// two files reference any of them before Wire v11 cutover (item 22).
// (evalvm.IsValidUTF8 is intentionally outside this guard because item 02 uses it.)
func TestV11_06_ProductionCodeDoesNotReferenceV11ExamRootSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	protoRel := filepath.Join("protocol", "exam_root_v11.go")
	ledgerRel := filepath.Join("ledger", "exam_v11.go")
	allowedFiles := map[string]bool{
		filepath.Join("ledger", "execution_v11.go"): true, // Item 22: isolated block execution.
		protoRel:  true,
		ledgerRel: true,
	}
	allowedFiles[filepath.Join("ledger", "header_v11.go")] = true // Item 15a, test-only until item 22.

	fset := token.NewFileSet()
	declaredSymbols := make(map[string]string)
	for _, rel := range []string{protoRel, ledgerRel} {
		f, perr := parser.ParseFile(fset, filepath.Join(repoRoot, rel), nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", rel, perr)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name != nil && d.Name.IsExported() {
					declaredSymbols[d.Name.Name] = rel
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name != nil && s.Name.IsExported() {
							declaredSymbols[s.Name.Name] = rel
						}
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if name != nil && name.IsExported() {
								declaredSymbols[name.Name] = rel
							}
						}
					}
				}
			}
		}
	}
	for _, required := range []string{
		"DomainExamRootV1",
		"MaxExamNameBytesV11",
		"ErrInvalidExamName",
		"ValidateExamNameV11",
		"CanonicalExamRootV1",
		"FinalizeFutureRealityV11",
		"ValidateV11",
		"CanonicalExamRootV11",
	} {
		if _, ok := declaredSymbols[required]; !ok {
			t.Fatalf("expected exported symbol %q in declaredSymbols, got %v", required, declaredSymbols)
		}
	}

	var violations []string
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, path)
		if rerr != nil {
			return rerr
		}
		if allowedFiles[rel] {
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		pf, perr := parser.ParseFile(fset, path, src, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", rel, perr)
		}
		ast.Inspect(pf, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if declFile, hit := declaredSymbols[id.Name]; hit {
				pos := fset.Position(id.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d references %s (declared in %s)", rel, pos.Line, id.Name, declFile))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) > 0 {
		t.Fatalf("production code references Wire v11 item 06 symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}
