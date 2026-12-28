package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func d5Signed(t *testing.T, m *BrainManifestV1) (*ManifestRevealTxV12, *ncrypto.KeyPair, ncrypto.Hash) {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed([ncrypto.SeedSize]byte{6, 4, 12})
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.RevealSubmission{
		Tier: m.TierID, Epoch: 7, Nonce: [32]byte{1, 2}, ClaimedCanaryLoss: -3, ClaimedFullLoss: 500,
		ClaimedTraceRoot: ncrypto.Hash{9, 10}, ClaimedSteps: []ncrypto.Hash{{1}, {2}},
	}
	tx, err := SignManifestRevealV12(kp, m, c, 11, 5)
	if err != nil {
		t.Fatal(err)
	}
	c.ClaimedSteps[0][0]++
	if err := tx.Verify(); err != nil {
		t.Fatal(err)
	}
	return tx, kp, ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: kp.Address, Tier: c.Tier, Epoch: c.Epoch, Nonce: c.Nonce,
		ArchHash: ncrypto.DomainHash(evalvm.DomainArch, m.Program), WeightRoot: m.WeightRoot,
	})
}

func TestD5SignatureAndCanonicalBytes(t *testing.T) {
	m := d5Manifest(t)
	tx, kp, _ := d5Signed(t, m)
	raw, err := tx.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	size, err := tx.EstimateBytes()
	if err != nil || size != uint64(len(raw)) {
		t.Fatalf("size=%d actual=%d err=%v", size, len(raw), err)
	}
	r := tx.Envelope.Reveal
	var want bytes.Buffer
	put := func(v any) {
		t.Helper()
		if err := binary.Write(&want, binary.BigEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	blob := func(v []byte) { put(uint32(len(v))); put(v) }
	put(byte(TxReveal))
	put(kp.Address)
	blob(kp.PublicKeyBytes())
	put(uint64(5))
	put(uint64(11))
	blob(tx.Envelope.Signature)
	put([32 + 8 + 1 + 1]byte{})
	put(byte(1))
	put(kp.Address)
	blob(kp.PublicKeyBytes())
	put(uint32(0))
	put(uint64(7))
	put(r.Nonce)
	put(int64(-3))
	put(int64(500))
	put(r.ClaimedTraceRoot)
	put(uint32(2))
	put(r.ClaimedSteps)
	blob(r.Signature)
	put(byte(1))
	blob(tx.Manifest)
	put([8 + 4 + 1]byte{})
	if !bytes.Equal(raw, want.Bytes()) || bytes.Contains(raw, []byte(evalvm.NOEv2Magic)) {
		t.Fatal("wrong canonical manifest envelope")
	}
	witness, err := tx.WTxIDV12()
	if err != nil || witness != ncrypto.DomainHash("noegesis/v1/wtxid", raw) {
		t.Fatal("wrong witness")
	}
	// Independently build the two signed messages in normative field order.
	arch := ncrypto.DomainHash("noegesis/v0/arch", m.Program)
	mh := ncrypto.DomainHash("noegesis/v1/brain-manifest", tx.Manifest)
	want.Reset()
	put(uint32(2))
	put(r.ClaimedSteps)
	steps := ncrypto.DomainHash("noegesis/v1/reveal-steps", want.Bytes())
	want.Reset()
	want.WriteString("noegesis/v1/reveal-tx-manifest\x00")
	put(kp.Address)
	put(uint32(0))
	put(uint64(7))
	put(arch)
	put(m.WeightRoot)
	put(mh)
	put(r.Nonce)
	put(int64(-3))
	put(int64(500))
	put(r.ClaimedTraceRoot)
	put(uint32(2))
	put(steps)
	if err := ncrypto.Verify(kp.PublicKeyBytes(), "noegesis/v1/sig/reveal-manifest", want.Bytes(), r.Signature); err != nil {
		t.Fatal(err)
	}
	want.Reset()
	put(arch)
	put(m.WeightRoot)
	put(mh)
	put(r.ClaimedTraceRoot)
	put(uint32(0))
	put(uint64(7))
	put(int64(-3))
	put(int64(500))
	ph := ncrypto.DomainHash("noegesis/v1/tx-reveal-manifest", want.Bytes())
	want.Reset()
	want.WriteString("noegesis/v0/tx\x00")
	put(byte(TxReveal))
	put(kp.Address)
	put(uint64(5))
	put(uint64(11))
	put(ph)
	if err := ncrypto.Verify(kp.PublicKeyBytes(), ContextTx, want.Bytes(), tx.Envelope.Signature); err != nil {
		t.Fatal(err)
	}
	if VerifyTx(&tx.Envelope) == nil {
		t.Fatal("v11 accepted a manifest reveal")
	}
	if tx.Envelope.Reveal.Brain != nil {
		t.Fatal("transaction embeds weights")
	}
	v11, err := protocol.SignRevealV11(kp, 0, 7, testfixtures.NewBigramBrain(), r.Nonce, -3, 500, r.ClaimedTraceRoot, r.ClaimedSteps)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewRevealTx(kp, v11, 11, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTx(legacy); err != nil {
		t.Fatal(err)
	}
	for _, manifest := range [][]byte{nil, tx.Manifest} {
		old := ManifestRevealTxV12{Envelope: *legacy, Manifest: manifest}
		if old.Verify() == nil {
			t.Fatal("v12 accepted inline brain")
		}
		if _, err := old.CanonicalBytes(); err == nil {
			t.Fatal("v12 encoded inline brain")
		}
	}
}

func TestD5RelayerAndMinerTampering(t *testing.T) {
	tx, kp, _ := d5Signed(t, d5Manifest(t))
	for name, mutate := range map[string]func(*ManifestRevealTxV12){
		"name":        func(x *ManifestRevealTxV12) { x.Manifest[20] ^= 1 },
		"program":     func(x *ManifestRevealTxV12) { x.Manifest[33+3] ^= 1 },
		"total":       func(x *ManifestRevealTxV12) { x.Manifest[len(x.Manifest)-41] ^= 4 },
		"weight-root": func(x *ManifestRevealTxV12) { x.Manifest[len(x.Manifest)-1] ^= 1 },
		"steps":       func(x *ManifestRevealTxV12) { x.Envelope.Reveal.ClaimedSteps[0][0]++ },
		"nonce":       func(x *ManifestRevealTxV12) { x.Envelope.Reveal.Nonce[0]++ },
		"trace":       func(x *ManifestRevealTxV12) { x.Envelope.Reveal.ClaimedTraceRoot[0]++ },
		"inner":       func(x *ManifestRevealTxV12) { x.Envelope.Reveal.Signature[0]++ },
		"fee":         func(x *ManifestRevealTxV12) { x.Envelope.Fee++ },
		"outer":       func(x *ManifestRevealTxV12) { x.Envelope.Signature[0]++ },
		"unused":      func(x *ManifestRevealTxV12) { x.Envelope.Amount = 1 },
		"legacy":      func(x *ManifestRevealTxV12) { x.Envelope.Reveal.Brain = testfixtures.NewBigramBrain() },
		"type":        func(x *ManifestRevealTxV12) { x.Envelope.Type = TxCommit },
		"sender":      func(x *ManifestRevealTxV12) { x.Envelope.Sender[0]++ },
		"tier":        func(x *ManifestRevealTxV12) { x.Envelope.Reveal.Tier++ },
		"oversize": func(x *ManifestRevealTxV12) {
			x.Envelope.Reveal.ClaimedSteps = make([]ncrypto.Hash, MaxBlockTxBytes/32)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := &ManifestRevealTxV12{Envelope: *tx.Envelope.Clone(), Manifest: bytes.Clone(tx.Manifest)}
			mutate(bad)
			if err := bad.Verify(); err == nil {
				t.Fatal("modified transaction verified")
			}
			switch name {
			case "name", "program", "total", "weight-root":
				d, err := bad.digests()
				if err != nil {
					t.Fatal(err)
				}
				// An attacker replacing either signature still needs the other.
				bad.Envelope.Signature, err = kp.SignDeterministic(ContextTx, d.outer(&bad.Envelope))
				if err != nil || bad.Verify() == nil {
					t.Fatalf("manifest missing from inner signature: %v", err)
				}
				inner, err := d.inner(bad.Envelope.Reveal)
				if err != nil {
					t.Fatal(err)
				}
				bad.Envelope.Reveal.Signature, err = kp.SignDeterministic(contextManifestRevealV12, inner)
				if err != nil {
					t.Fatal(err)
				}
				bad.Envelope.Signature = tx.Envelope.Signature
				if bad.Verify() == nil {
					t.Fatal("manifest missing from outer signature")
				}
			}
		})
	}
}

func TestD5Admission(t *testing.T) {
	p := ManifestPolicyV12{MaxWeightBytes: 2 << 30, MaxRegisterBytes: 16, MaxProgramOps: 1, MaxCandidatesPerEpoch: 16,
		MaxEpochWeightBytes: 8 << 30, AvailabilityFeeNoetsPerMiB: 17}
	for _, size := range []uint64{18496, 1 << 20, 1<<20 + 4, 2 << 30} {
		m := d5Manifest(t)
		m.TotalPayloadBytes = size
		m.TotalChunks = (size+4095)/4096 + 1
		tx, _, commit := d5Signed(t, m)
		used := ManifestBudgetV12{15, p.MaxEpochWeightBytes - size}
		burn := (size + (1 << 20) - 1) >> 20
		burn *= 17
		got, err := tx.Admit(p, 7, commit, used, burn+11)
		if err != nil || got.Next != (ManifestBudgetV12{16, 8 << 30}) || got.AvailabilityBurn != burn || got.PayloadBytes != size ||
			got.ManifestHash != ncrypto.DomainHash(domainManifestV1, tx.Manifest) || got.CandidateKey != CandidateKeyV12(7, tx.Envelope.Sender, got.ManifestHash) {
			t.Fatalf("size %d: got %+v err %v", size, got, err)
		}
		assertRejected := func(policy ManifestPolicyV12, ep uint64, anchor ncrypto.Hash, u ManifestBudgetV12, balance uint64, want error) {
			t.Helper()
			result, err := tx.Admit(policy, ep, anchor, u, balance)
			if !errors.Is(err, want) || result != (ManifestAdmissionV12{}) {
				t.Fatalf("result=%+v err=%v want %v", result, err, want)
			}
		}
		assertRejected(p, 7, commit, used, burn+10, ErrInsufficientFunds)
		assertRejected(p, 8, commit, used, burn+11, ErrInvalidManifest)
		assertRejected(p, 7, ncrypto.Hash{}, used, burn+11, ncrypto.ErrCommitmentMismatch)
		assertRejected(p, 7, commit, ManifestBudgetV12{16, 0}, burn+11, ErrAvailabilityBudget)
		assertRejected(p, 7, commit, ManifestBudgetV12{0, used.WeightBytes + 1}, burn+11, ErrAvailabilityBudget)
		assertRejected(p, 7, commit, ManifestBudgetV12{0, ^uint64(0)}, burn+11, ErrAvailabilityBudget)
		for _, modify := range []func(*ManifestPolicyV12){
			func(q *ManifestPolicyV12) { q.TierID++ },
			func(q *ManifestPolicyV12) { q.MaxWeightBytes = size - 1 },
			func(q *ManifestPolicyV12) { q.MaxProgramOps-- },
			func(q *ManifestPolicyV12) { q.MaxRegisterBytes-- },
		} {
			bad := p
			modify(&bad)
			assertRejected(bad, 7, commit, used, burn+11, ErrInvalidManifest)
		}
		overflow := p
		overflow.AvailabilityFeeNoetsPerMiB = ^uint64(0)
		assertRejected(overflow, 7, commit, used, ^uint64(0), ErrInsufficientFunds)
		m.WeightRoot[0]++
		forged, _, _ := d5Signed(t, m)
		if _, err := forged.Admit(p, 7, commit, used, burn+11); !errors.Is(err, ncrypto.ErrCommitmentMismatch) {
			t.Fatal("re-signed root bypassed commitment")
		}
	}
}

// Activation is a separate decision under SPEC-006 §6.4.11. Track references
// to D5 and its D6 consumers as one isolated set until activation.
func TestD5IsolatedUntilCutover(t *testing.T) {
	fset := token.NewFileSet()
	declarations := map[string]bool{}
	files := map[string]bool{}
	for _, name := range []string{
		"ledger/recovery_v12.go", "internal/brainfetch/cache_v12.go", "internal/brainfetch/recovery_v12.go",
		"ledger/manifest_v12.go", "ledger/reveal_v12.go", "ledger/availability_v12.go",
		"ledger/attest_v12.go", "ledger/evaluation_v12.go", "protocol/distribution_v12.go", "node/distribution_v12.go",
	} {
		path := filepath.Join("..", name)
		files[path] = true
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && strings.HasSuffix(fn.Name.Name, "V12") {
				declarations[fn.Name.Name] = true
			}
		}
		for name := range f.Scope.Objects {
			if ast.IsExported(name) {
				declarations[name] = true
			}
		}
	}
	if !declarations["StartDistributionEvaluationV12"] || !declarations["ScreenEligibleV12"] || !declarations["SignManifestRevealV12"] || !declarations["BrainManifestV1"] || !declarations["AvailabilityStateV12"] || !declarations["TxAvailabilityAttest"] {
		t.Fatal("missing guarded D5 API")
	}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if files[path] || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && declarations[id.Name] {
				t.Errorf("%s references D5 symbol %s", fset.Position(id.Pos()), id.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
