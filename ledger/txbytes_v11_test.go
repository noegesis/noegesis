package ledger

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"math/rand"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

func v11CheckTxSize(t *testing.T, tx *Tx) uint64 {
	t.Helper()
	raw, err := CanonicalTxBytes(tx)
	if err != nil {
		t.Fatalf("canonical encoding of %s: %v", tx.Type, err)
	}
	got, err := EstimateTxBytesV11(tx)
	if err != nil || got != uint64(len(raw)) {
		t.Fatalf("%s: size = %d, %v, canonical length = %d", tx.Type, got, err, len(raw))
	}
	return got
}

func TestV11_03_NormativeGoldensAndV10Lock(t *testing.T) {
	for _, tc := range []struct {
		name                string
		tx                  *Tx
		c, g, r, total, v10 uint64
	}{
		{"transfer", makeSpec003TransferTx(0), 1, 1, 1, 120, 136},
		{"smuggled epoch", makeSpec003TransferTx(99), 1, 1, 1, 120, 136},
		{"bootstrap commit", makeSpec003BootstrapCommitTx(), 101, 85, 1, 304, 368},
		{"reveal", makeSpec003RevealTx(nil), 1, 1, 310, 429, 407},
		{"reveal with state", makeSpec003RevealTx([]uint16{0}), 1, 1, 312, 431, 407},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c, g, r txSizeV11
			c.commitment(tc.tx.Commitment)
			g.ticket(tc.tx.GenesisTicket)
			r.reveal(tc.tx.Reveal)
			if c.err != nil || g.err != nil || r.err != nil || c.n != tc.c || g.n != tc.g || r.n != tc.r {
				t.Fatalf("C,G,R = %+v,%+v,%+v, want %d,%d,%d", c, g, r, tc.c, tc.g, tc.r)
			}
			if got := v11CheckTxSize(t, tc.tx); got != tc.total {
				t.Fatalf("T = %d, want %d", got, tc.total)
			}
			if got := EstimateTxBytesV10(tc.tx); got != tc.v10 {
				t.Fatalf("v10 = %d, want %d", got, tc.v10)
			}
		})
	}
}

func TestV11_03_MLDSA65Sizes(t *testing.T) {
	txs := v11_04BuildValidTxs(t)
	txs[TxReveal].Reveal.Brain = nil
	txs[TxReveal].Reveal.ClaimedSteps = nil
	for _, tc := range []struct {
		kind TxType
		size uint64
	}{
		{TxTransfer, 5373}, {TxValidatorStake, 5373}, {TxValidatorUnstake, 5373},
		{TxChallenge, 5373}, {TxCommit, 10726}, {TxBootstrapCommit, 10810}, {TxReveal, 10771},
	} {
		tx := txs[tc.kind]
		if len(tx.SenderPubKey) != 1952 || len(tx.Signature) != 3309 {
			t.Fatalf("%s: unexpected ML-DSA-65 key/signature sizes", tc.kind)
		}
		if got := v11CheckTxSize(t, tx); got != tc.size {
			t.Errorf("%s = %d, want %d", tc.kind, got, tc.size)
		}
	}
}

func TestV11_03_CanonicalParity(t *testing.T) {
	rng := rand.New(rand.NewSource(3003))
	witness := func() []byte { return make([]byte, rng.Intn(4097)) }
	// All cases must encode, including unused fields and repeated state indices.
	for i := 0; i < 2100; i++ {
		tx := &Tx{Type: v11_04AllTxTypes[i%7], SenderPubKey: witness(), Signature: witness()}
		if rng.Intn(2) != 0 {
			tx.Commitment = &ncrypto.SignedCommitment{MinerPubKey: witness(), Signature: witness()}
		}
		if rng.Intn(2) != 0 {
			tx.GenesisTicket = &protocol.GenesisTicket{}
		}
		if rng.Intn(2) != 0 {
			tx.Reveal = &protocol.RevealSubmission{
				MinerPubKey: witness(), Signature: witness(),
				ClaimedSteps: make([]ncrypto.Hash, rng.Intn(65)),
			}
			if rng.Intn(2) != 0 {
				b := makeSpec003MinimalBrain(strings.Repeat("x", rng.Intn(65)), nil)
				p := b.Program
				p.RegisterDims = make([]uint32, 1+rng.Intn(32))
				p.StateRegs = make([]uint16, rng.Intn(32))
				for j := range p.StateRegs {
					p.StateRegs[j] = uint16(rng.Intn(len(p.RegisterDims)))
				}
				p.Instructions = make([]evalvm.Instruction, rng.Intn(33))
				b.Weights.Tensors = make([]evalvm.WeightTensor, 1+rng.Intn(8))
				for j := range b.Weights.Tensors {
					words := 1 + rng.Intn(64)
					tensor := evalvm.WeightTensor{Rows: 1, Format: evalvm.TensorFormatDenseQ16}
					switch rng.Intn(3) {
					case 1:
						tensor.Format = evalvm.TensorFormatQ4B32
						words *= 5
					case 2:
						tensor.Format = evalvm.TensorFormatQ8B32
						words *= 9
					}
					tensor.Cols = uint32(words)
					tensor.Values = make([]int32, words)
					b.Weights.Tensors[j] = tensor
				}
				tx.Reveal.Brain = b
			}
		}
		v11CheckTxSize(t, tx)
	}
}

func TestV11_03_FieldDeltas(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delta  uint64
		change func(*Tx, *evalvm.Brain)
	}{
		{"step", 32, func(tx *Tx, b *evalvm.Brain) {
			tx.Reveal.ClaimedSteps = append(tx.Reveal.ClaimedSteps, ncrypto.Hash{})
		}},
		{"state index", 2, func(tx *Tx, b *evalvm.Brain) { b.Program.StateRegs = []uint16{0} }},
		{"repeated index", 2, func(tx *Tx, b *evalvm.Brain) { b.Program.StateRegs = append(b.Program.StateRegs, 0) }},
		{"instruction", 18, func(tx *Tx, b *evalvm.Brain) {
			b.Program.Instructions = append(b.Program.Instructions, evalvm.Instruction{})
		}},
		{"dimension", 4, func(tx *Tx, b *evalvm.Brain) { b.Program.RegisterDims = append(b.Program.RegisterDims, 2) }},
		{"name byte", 1, func(tx *Tx, b *evalvm.Brain) { b.Name += "x" }},
		{"word", 4, func(tx *Tx, b *evalvm.Brain) {
			tensor := &b.Weights.Tensors[0]
			tensor.Cols++
			tensor.Values = append(tensor.Values, 1)
		}},
		{"tensor", 17, func(tx *Tx, b *evalvm.Brain) {
			b.Weights.Tensors = append(b.Weights.Tensors, evalvm.WeightTensor{
				Rows: 1, Cols: 1, Format: evalvm.TensorFormatDenseQ16, Values: []int32{1},
			})
		}},
		{"sender key", 1, func(tx *Tx, b *evalvm.Brain) { tx.SenderPubKey = append(tx.SenderPubKey, 0) }},
		{"signature", 1, func(tx *Tx, b *evalvm.Brain) { tx.Signature = append(tx.Signature, 0) }},
		{"commitment", 101 - 1, func(tx *Tx, b *evalvm.Brain) { tx.Commitment = makeSpec003BootstrapCommitTx().Commitment }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := makeSpec003RevealTx(nil)
			if tc.name == "repeated index" {
				tx.Reveal.Brain.Program.StateRegs = []uint16{0}
			}
			before := v11CheckTxSize(t, tx)
			tc.change(tx, tx.Reveal.Brain)
			if got := v11CheckTxSize(t, tx); got != before+tc.delta {
				t.Fatalf("size changed from %d to %d, want +%d", before, got, tc.delta)
			}
		})
	}
}

func TestV11_03_SizeErrorsAndContentSeparation(t *testing.T) {
	if _, err := EstimateTxBytesV11(nil); !errors.Is(err, ErrNilTx) {
		t.Fatalf("nil tx: %v", err)
	}
	for _, missing := range []string{"program", "weights"} {
		tx := makeSpec003RevealTx(nil)
		if missing == "program" {
			tx.Reveal.Brain.Program = nil
		} else {
			tx.Reveal.Brain.Weights = nil
		}
		if _, err := EstimateTxBytesV11(tx); !errors.Is(err, ErrInvalidTxPayload) {
			t.Fatalf("missing %s: %v", missing, err)
		}
		if _, err := CheckBlockTxBytesV11([]*Tx{tx, nil}); !errors.Is(err, ErrInvalidTxPayload) {
			t.Fatalf("first sizing error (%s): %v", missing, err)
		}
	}
	for _, tc := range []struct {
		name string
		size uint64
		edit func(*evalvm.Brain)
	}{
		{"empty tensors", 429 - 29, func(b *evalvm.Brain) { b.Weights.Tensors = []evalvm.WeightTensor{} }},
		{"BOM", 429 + 3, func(b *evalvm.Brain) { b.Name = "\ufeff" + b.Name }},
		{"invalid UTF-8", 429 + 1, func(b *evalvm.Brain) { b.Name += "\xff" }},
		{"long name", 429 - 3 + 1025, func(b *evalvm.Brain) { b.Name = strings.Repeat("a", 1025) }},
	} {
		tx := makeSpec003RevealTx(nil)
		tc.edit(tx.Reveal.Brain)
		if got, err := EstimateTxBytesV11(tx); err != nil || got != tc.size {
			t.Errorf("%s: count = %d, %v, want %d", tc.name, got, err, tc.size)
		}
		if _, err := CanonicalTxBytes(tx); !errors.Is(err, ErrInvalidTxPayload) {
			t.Errorf("%s: encoder should reject, got %v", tc.name, err)
		}
	}
}

func TestV11_03_CheckedArithmetic(t *testing.T) {
	var s txSizeV11
	s.array(math.MaxUint32, 1)
	if s.n != 4+math.MaxUint32 || s.err != nil {
		t.Fatalf("maximum prefix: %+v", s)
	}
	s.prefix(math.MaxUint32 + 1)
	if !errors.Is(s.err, ErrInvalidTxPayload) {
		t.Fatalf("prefix overflow: %v", s.err)
	}
	s = txSizeV11{}
	s.array(2, math.MaxUint64)
	if !errors.Is(s.err, ErrInvalidTxPayload) {
		t.Fatalf("product overflow: %v", s.err)
	}
	s = txSizeV11{n: math.MaxUint64 - 1}
	s.add(1)
	if s.err != nil || s.n != math.MaxUint64 {
		t.Fatalf("maximum sum: %+v", s)
	}
	s.add(1)
	if !errors.Is(s.err, ErrInvalidTxPayload) {
		t.Fatalf("section overflow: %v", s.err)
	}
	if _, err := addTxBytesV11(math.MaxUint64, 1, math.MaxUint64); !errors.Is(err, ErrInvalidTxPayload) {
		t.Fatalf("block overflow: %v", err)
	}
}

func TestV11_03_BlockBudget(t *testing.T) {
	if MaxBlockTxBytes != 8_388_608 {
		t.Fatalf("MaxBlockTxBytes = %d", MaxBlockTxBytes)
	}
	for _, budget := range []uint64{240, MaxBlockTxBytes} {
		check := func(txs ...*Tx) (uint64, error) {
			if budget == MaxBlockTxBytes {
				return CheckBlockTxBytesV11(txs)
			}
			return checkBlockTxBytesV11(txs, budget)
		}
		first := makeSpec003TransferTx(0)
		last := &Tx{Signature: make([]byte, budget-120-112)}
		if total, err := check(first, last); err != nil || total != budget {
			t.Fatalf("exactly %d: %d, %v", budget, total, err)
		}
		last.Signature = append(last.Signature, 0)
		if _, err := check(first, last); !errors.Is(err, ErrBlockTooLarge) {
			t.Fatalf("%d+1: %v", budget, err)
		}
		if _, err := check(first, nil, last); !errors.Is(err, ErrNilTx) {
			t.Fatalf("nil in middle (budget %d): %v", budget, err)
		}
		last.SenderPubKey = make([]byte, 120)
		if _, err := check(last, nil); !errors.Is(err, ErrBlockTooLarge) {
			t.Fatalf("oversized first tx must short-circuit (budget %d): %v", budget, err)
		}
	}
	tx := v11_04BuildValidTxs(t)[TxTransfer]
	txs := slices.Repeat([]*Tx{tx}, 1562)
	if total, err := CheckBlockTxBytesV11(txs[:1561]); err != nil || total != 8_387_253 {
		t.Fatalf("1561 transfers: %d, %v", total, err)
	}
	if _, err := CheckBlockTxBytesV11(txs); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("1562 transfers (8,392,626 bytes): %v", err)
	}
}

func v11TxBudgetFixture(t *testing.T) (*BondingStateV11, *CommitteeStateV11, ncrypto.Address, []*Tx) {
	t.Helper()
	keys := v11LCGetSortedKeys(t, 6)
	bond, com := v11SWNewChain(t, keys[:2], []uint64{200 * protocol.NoetsPerNOE, 200 * protocol.NoetsPerNOE}, 10, 5000)
	proposer := keys[0].Address
	var txs []*Tx
	for _, key := range keys[2:] {
		bond.Ledger.Mint(key.Address, 500*protocol.NoetsPerNOE)
		tx, err := NewTransferTx(key, proposer, 10*protocol.NoetsPerNOE, 1000, 0)
		if err != nil {
			t.Fatal(err)
		}
		txs = append(txs, tx)
	}
	return bond, com, proposer, txs
}

func TestV11_03_ExecuteRejectsOversizeBeforeVerification(t *testing.T) {
	bond, com, proposer, txs := v11TxBudgetFixture(t)
	// Build a second pristine state so nil and empty collections stay distinct.
	beforeBond, beforeCom, _, _ := v11TxBudgetFixture(t)
	if !reflect.DeepEqual(beforeBond, bond) || !reflect.DeepEqual(beforeCom, com) {
		t.Fatal("initial states differ")
	}
	// A proposer submits an oversized block with an invalid first signature.
	bad := txs[0].Clone()
	bad.Signature[0] ^= 1
	if err := VerifyTxV11(bad); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("bad signature control: %v", err)
	}
	oversized := slices.Repeat([]*Tx{txs[1]}, 1562)
	oversized[0] = bad
	if _, err := ExecuteBlockV11(bond, com, 1, proposer, nil, nil, oversized); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("oversized with invalid signature: %v", err)
	}
	// A malformed H=1 LastCommit would fail Step 1 if the budget gate moved later.
	if _, err := ExecuteBlockV11(bond, com, 1, proposer, &QuorumCertificate{Height: 1}, nil, oversized); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("oversized with invalid LastCommit: %v", err)
	}
	const budget = 3 * 5373
	if _, err := executeBlockV11(bond, com, 1, proposer, nil, nil, txs, budget); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("four valid transfers: %v", err)
	}
	if !reflect.DeepEqual(beforeBond, bond) || !reflect.DeepEqual(beforeCom, com) {
		t.Fatal("oversized block mutated bonding or committee state")
	}
	if _, err := executeBlockV11(bond, com, 1, proposer, nil, nil, txs[:3], budget); err != nil {
		t.Fatalf("three valid transfers at exact budget: %v", err)
	}
}

func TestV11_03_AssemblySkipsAndReplays(t *testing.T) {
	bond, com, proposer, small := v11TxBudgetFixture(t)
	large := v11_04BuildValidTxs(t)[TxBootstrapCommit]
	const budget = 3 * 5373
	// A witnessed bootstrap commit fits alone, but exceeds the remaining
	// 10,746 bytes after one transfer. Prove the byte gate fires before the
	// current bonding-only executor can reject this transaction type.
	if err := VerifyTxV11(large); err != nil {
		t.Fatalf("large candidate: %v", err)
	}
	candidates := []*Tx{small[0], large, small[1], small[2]}
	if _, err := executeBlockV11(bond.Clone(), com.Clone(), 1, proposer, nil, nil, candidates[:2], budget); !errors.Is(err, ErrBlockTooLarge) {
		t.Fatalf("expected a byte-budget rejection, got %v", err)
	}
	check := func(trial int, candidates, want []*Tx, budget uint64) {
		t.Helper()
		_, got, _ := assembleBlockV11(bond, com, 1, proposer, nil, nil, candidates, budget, nil)
		if !slices.Equal(got, want) {
			t.Fatalf("trial %d budget %d: picked %v, want %v", trial, budget, got, want)
		}
		if _, err := executeBlockV11(bond.Clone(), com.Clone(), 1, proposer, nil, nil, got, budget); err != nil {
			t.Fatalf("trial %d budget %d: replay failed: %v", trial, budget, err)
		}
	}
	check(-1, candidates, small[:3], budget)

	rng := rand.New(rand.NewSource(3007))
	for i := 0; i < 200; i++ {
		// The four independent senders allow any subset in any order.
		order := rng.Perm(len(small))
		var candidates, want []*Tx
		budget := uint64(rng.Intn(5*5373 + 1))
		remaining := budget
		for _, idx := range order[:1+rng.Intn(len(order))] {
			if remaining < 10810 && rng.Intn(2) == 0 {
				candidates = append(candidates, large)
			}
			candidates = append(candidates, small[idx])
			if remaining >= 5373 {
				want = append(want, small[idx])
				remaining -= 5373
			}
		}
		check(i, candidates, want, budget)
	}
}

// Keep the item 03 API isolated from production until the item 22 cutover.
func TestV11_03_ProductionCodeDoesNotReferenceV11TxBytesSymbols(t *testing.T) {
	root := ".."
	target := filepath.Join("ledger", "txbytes_v11.go")
	allowedFiles := map[string]bool{
		filepath.Join("ledger", "attest_v12.go"):    true, // D6: count the unchanged envelope.
		filepath.Join("ledger", "mempool_v11.go"):   true, // Item 22: authenticated transaction admission.
		filepath.Join("ledger", "execution_v11.go"): true, // Item 22: isolated block execution.
		filepath.Join("p2p", "packing_v11.go"):      true,
		target:                                      true,
		filepath.Join("ledger", "committee_v11.go"): true,
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, target), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	symbols := make(map[string]bool)
	record := func(id *ast.Ident) {
		if id.IsExported() {
			symbols[id.Name] = true
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			record(d.Name)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					record(s.Name)
				case *ast.ValueSpec:
					for _, id := range s.Names {
						record(id)
					}
				}
			}
		}
	}
	if !symbols["EstimateTxBytesV11"] || !symbols["CheckBlockTxBytesV11"] {
		t.Fatalf("missing exported item 03 symbols: %v", symbols)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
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
		rel, err := filepath.Rel(root, path)
		if err != nil || allowedFiles[rel] {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && symbols[id.Name] {
				t.Errorf("%s: production reference to %s before item 22", fset.Position(id.Pos()), id.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
