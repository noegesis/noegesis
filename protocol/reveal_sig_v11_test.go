package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

func TestV11_02b_RevealSignBytesGolden(t *testing.T) {
	const (
		emptyHash = "e8a54ed8edeed20852fe63004c8bb461494f4aacf032009dadc2969e994ad21b"
		emptySHA  = "8da0e9992434d2b7542116856c6c75968f8f5ae242561f6ed6741939a55bf413"
		twoHash   = "7a101a47f54418510c27d917df64721a4677139505cff9354f764fde30052538"
	)
	a, b, c := v11_06FillHash(0x91), v11_06FillHash(0x92), v11_06FillHash(0x93)
	flipped := a
	flipped[0] = 0x6e
	arch, root := v11_06FillHash(0x55), v11_06FillHash(0x66)
	for _, tc := range []struct {
		name              string
		steps             []ncrypto.Hash
		canary, full      int64
		wantHash, wantSHA string
	}{
		{"nil", nil, 12345, 67890, emptyHash, emptySHA},
		{"empty", []ncrypto.Hash{}, 12345, 67890, emptyHash, emptySHA},
		{"one", []ncrypto.Hash{a}, 12345, 67890, "", "ec88032a4ec85da3b3111d78a36667a402d8cb16c1adaa896bd6eb552b301d78"},
		{"two", []ncrypto.Hash{a, b}, 12345, 67890, twoHash, "103b43fb4b289674bd14eb49db3ae2d3c8a23f35a8e475e1f6ef628d09db592e"},
		{"three", []ncrypto.Hash{a, b, c}, 12345, 67890, "", "45e6aa571be1ab4d6d97d1436804481d89da901a62000dda4592be18a427ca89"},
		{"flipped", []ncrypto.Hash{flipped, b}, 12345, 67890, "cb5c24d2bb152b7cd3ce530fe96f0bfeccd8b8a2adc6fa49a814c1346f475f6b", "de59635e245658d4e91a2afda1ea1a7047f0c02ef3a4159866f84353fd29a133"},
		{"negative", []ncrypto.Hash{a, b}, -1, -2, twoHash, "35b4acd377fc25abd2bb35613e10a8c10ab1255622295a4a5def094dade9c3c9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &RevealSubmission{
				MinerAddr: ncrypto.Address(v11_06FillHash(0x11)), Epoch: 1, Nonce: v11_06FillHash(0x77),
				ClaimedCanaryLoss: tc.canary, ClaimedFullLoss: tc.full,
				ClaimedTraceRoot: v11_06FillHash(0x88), ClaimedSteps: tc.steps,
			}
			digest, err := ClaimedStepsHashV1(tc.steps)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantHash != "" && digest.Hex() != tc.wantHash {
				t.Fatalf("steps hash = %s, want %s", digest.Hex(), tc.wantHash)
			}
			buf, err := revealSignBytesV1Fields(r, arch, root)
			if err != nil {
				t.Fatal(err)
			}
			if len(buf) != 246 || RevealSignBytesV1Len != 246 {
				t.Fatalf("preimage length = %d, declared = %d, want 246", len(buf), RevealSignBytesV1Len)
			}
			be := binary.BigEndian
			if string(buf[:21]) != "noegesis/v1/reveal-tx" || buf[21] != 0 ||
				!bytes.Equal(buf[22:54], r.MinerAddr[:]) || be.Uint32(buf[54:58]) != r.Tier ||
				be.Uint64(buf[58:66]) != r.Epoch || !bytes.Equal(buf[66:98], arch[:]) ||
				!bytes.Equal(buf[98:130], root[:]) || !bytes.Equal(buf[130:162], r.Nonce[:]) ||
				int64(be.Uint64(buf[162:170])) != tc.canary || int64(be.Uint64(buf[170:178])) != tc.full ||
				!bytes.Equal(buf[178:210], r.ClaimedTraceRoot[:]) ||
				be.Uint32(buf[210:214]) != uint32(len(tc.steps)) || !bytes.Equal(buf[214:246], digest[:]) {
				t.Fatalf("unexpected §4.5.9 field layout: %x", buf)
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(buf)); got != tc.wantSHA {
				t.Fatalf("preimage SHA256 = %s, want %s", got, tc.wantSHA)
			}
		})
	}
}

func TestV11_02b_SignatureDomains(t *testing.T) {
	kp, brain := testKey(t, 1), makeTestGoodBrain()
	nonce, trace := [ncrypto.NonceSize]byte{1}, ncrypto.Hash{2}
	steps := []ncrypto.Hash{{3}}
	v10, err := SignRevealV10(kp, 7, 9, brain, nonce, 1, 2, trace, steps)
	if err != nil {
		t.Fatal(err)
	}
	v11, err := SignRevealV11(kp, 7, 9, brain, nonce, 1, 2, trace, steps)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRevealSignatureV11(v10); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("v10 signature under v11: %v", err)
	}
	if err := VerifyRevealSignatureV10(v11); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("v11 signature under v10: %v", err)
	}
	raw, err := RevealSignBytesV1(v11)
	if err != nil {
		t.Fatal(err)
	}
	// Pin the exact context independently of both versioned wrappers.
	want, err := kp.SignDeterministic("noegesis/v1/sig/reveal", raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, v11.Signature) {
		t.Fatal("signature does not match deterministic v1 context")
	}
	if err := ncrypto.Verify(v11.MinerPubKey, ncrypto.ContextReveal, raw, v11.Signature); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("v1 bytes verified under v0 context: %v", err)
	}
}

func TestV11_02b_RevealBoundaries(t *testing.T) {
	if err := checkClaimedStepsCountV1(math.MaxUint32); err != nil {
		t.Fatal(err)
	}
	if err := checkClaimedStepsCountV1(math.MaxUint32 + 1); !errors.Is(err, ErrTooManyClaimedSteps) {
		t.Fatalf("step count overflow: %v", err)
	}
	kp, brain := testKey(t, 2), makeTestGoodBrain()
	r, err := SignRevealV11(kp, 0, 1, brain, [ncrypto.NonceSize]byte{}, 0, 0, ncrypto.Hash{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	nilBytes, err := RevealSignBytesV1(r)
	if err != nil {
		t.Fatal(err)
	}
	r.ClaimedSteps = []ncrypto.Hash{}
	emptyBytes, err := RevealSignBytesV1(r)
	if err != nil || !bytes.Equal(nilBytes, emptyBytes) {
		t.Fatalf("nil and empty steps must encode identically: %v", err)
	}
	eng := v11_06NewEngine(t, 1)
	exam := &evalvm.Exam{Tokens: []uint32{0, 1}}
	if err := eng.FinalizeFutureReality(ncrypto.Hash{1}, exam, exam); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		r    *RevealSubmission
	}{
		{"nilSubmission", nil},
		{"nilBrain", &RevealSubmission{}},
		{"nilProgram", &RevealSubmission{Brain: &evalvm.Brain{Weights: brain.Weights}}},
		{"nilWeights", &RevealSubmission{Brain: &evalvm.Brain{Program: brain.Program}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RevealSignBytesV1(tc.r); !errors.Is(err, evalvm.ErrNilBrain) {
				t.Errorf("preimage: %v", err)
			}
			if err := VerifyRevealSignatureV11(tc.r); !errors.Is(err, evalvm.ErrNilBrain) {
				t.Errorf("verify: %v", err)
			}
			if err := eng.SubmitRevealV11(tc.r); !errors.Is(err, evalvm.ErrNilBrain) {
				t.Errorf("submit: %v", err)
			}
			if tc.r != nil {
				if _, err := SignRevealV11(kp, 0, 1, tc.r.Brain, r.Nonce, 0, 0, ncrypto.Hash{}, nil); !errors.Is(err, evalvm.ErrNilBrain) {
					t.Errorf("sign: %v", err)
				}
			}
		})
	}
	bad := r.Clone()
	bad.MinerAddr[0] ^= 1
	if err := VerifyRevealSignatureV11(bad); !errors.Is(err, ncrypto.ErrAddressMismatch) {
		t.Fatalf("wrong address: %v", err)
	}
	bad = r.Clone()
	bad.MinerPubKey = bad.MinerPubKey[1:]
	bad.MinerAddr = ncrypto.AddressFromPublicKey(bad.MinerPubKey)
	if err := VerifyRevealSignatureV11(bad); !errors.Is(err, ncrypto.ErrInvalidPublicKey) {
		t.Fatalf("short key with matching address: %v", err)
	}
	bad = r.Clone()
	bad.Signature = bad.Signature[1:]
	if err := VerifyRevealSignatureV11(bad); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("short signature: %v", err)
	}
}

// Collect every export, including receiver methods, as in the item 12 guard.
func TestV11_02b_ProductionCodeDoesNotReferenceV11RevealSymbols(t *testing.T) {
	target := filepath.Join("protocol", "reveal_sig_v11.go")
	allowedFiles := map[string]bool{
		target: true,
		filepath.Join("ledger", "verify_tx_v11.go"): true,
		filepath.Join("protocol", "epoch.go"):       true, // Item 22: v11 epoch selection.
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", target), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	exports := make(map[string]bool)
	add := func(id *ast.Ident) {
		if id.IsExported() {
			exports[id.Name] = true
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			add(d.Name)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					for _, id := range s.Names {
						add(id)
					}
				case *ast.TypeSpec:
					add(s.Name)
				}
			}
		}
	}
	if len(exports) < 10 || !exports["SubmitRevealV11"] {
		t.Fatalf("missing Wire v11 reveal exports: %v", exports)
	}
	err = filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel("..", path)
		if err != nil || allowedFiles[rel] {
			return err
		}
		src, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(src, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok && exports[id.Name] {
				// SPEC-003 §3.9.2 reuses only the v11 step digest in the isolated D5 codec.
				if rel == filepath.Join("ledger", "reveal_v12.go") && id.Name == "ClaimedStepsHashV1" {
					return true
				}
				t.Errorf("%s:%d references %s before item 22", rel, fset.Position(id.Pos()).Line, id.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
