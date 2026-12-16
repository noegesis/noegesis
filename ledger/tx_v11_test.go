package ledger

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

func fillAddr(b byte) ncrypto.Address {
	var a ncrypto.Address
	for i := range a {
		a[i] = b
	}
	return a
}

func fillHash(b byte) ncrypto.Hash {
	var h ncrypto.Hash
	for i := range h {
		h[i] = b
	}
	return h
}

func fillNonce32(b byte) [ncrypto.NonceSize]byte {
	var n [ncrypto.NonceSize]byte
	for i := range n {
		n[i] = b
	}
	return n
}

func makeSpec003MinimalBrain(name string, stateRegs []uint16) *evalvm.Brain {
	return &evalvm.Brain{
		Name: name,
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			StateRegs:    stateRegs,
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpAddBias, Dst: 0, SrcA: 0, SrcB: 0, WeightID: 0, MinQ16: 0, MaxQ16: 0, Shift: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{0, 0, 0, 0}},
			},
		},
	}
}

func makeSpec003TransferTx(challengeEpoch uint64) *Tx {
	return &Tx{
		Type:           TxTransfer,
		Sender:         fillAddr(0x11),
		SenderPubKey:   []byte{0x22, 0x22, 0x22, 0x22},
		Nonce:          7,
		Fee:            1000,
		Signature:      []byte{0x33, 0x33, 0x33, 0x33},
		To:             fillAddr(0x44),
		Amount:         500000,
		ChallengeEpoch: challengeEpoch,
		ChallengeTier:  0,
	}
}

func makeSpec003BootstrapCommitTx() *Tx {
	return &Tx{
		Type:         TxBootstrapCommit,
		Sender:       fillAddr(0x11),
		SenderPubKey: []byte{0x22, 0x22, 0x22, 0x22},
		Nonce:        8,
		Fee:          0,
		Signature:    []byte{0x33, 0x33, 0x33, 0x33},
		Commitment: &ncrypto.SignedCommitment{
			MinerAddr:   fillAddr(0x11),
			MinerPubKey: []byte{0x22, 0x22, 0x22, 0x22},
			Tier:        0,
			Epoch:       1,
			Bond:        0,
			Commitment:  fillHash(0x55),
			Signature:   []byte{0x66, 0x66, 0x66, 0x66},
		},
		GenesisTicket: &protocol.GenesisTicket{
			MinerAddr:  fillAddr(0x11),
			Epoch:      1,
			Tier:       0,
			CommitHash: fillHash(0x55),
			PowNonce:   42,
		},
	}
}

func makeSpec003RevealTx(stateRegs []uint16) *Tx {
	return &Tx{
		Type:         TxReveal,
		Sender:       fillAddr(0x11),
		SenderPubKey: []byte{0x22, 0x22, 0x22, 0x22},
		Nonce:        9,
		Fee:          1000,
		Signature:    []byte{0x33, 0x33, 0x33, 0x33},
		Reveal: &protocol.RevealSubmission{
			MinerAddr:         fillAddr(0x11),
			MinerPubKey:       []byte{0x22, 0x22, 0x22, 0x22},
			Tier:              0,
			Epoch:             1,
			Nonce:             fillNonce32(0x77),
			ClaimedCanaryLoss: 12345,
			ClaimedFullLoss:   67890,
			ClaimedTraceRoot:  fillHash(0x88),
			ClaimedSteps:      []ncrypto.Hash{fillHash(0x91), fillHash(0x92)},
			Signature:         []byte{0x99, 0x99, 0x99, 0x99},
			Brain:             makeSpec003MinimalBrain("foo", stateRegs),
		},
	}
}

// TestV11_02_WTxIDNormativeGoldens reproduces all 5 SPEC-003 §4.5.8 item 1
// WTxID golden vectors (clean transfer, smuggled transfer, witnessed bootstrap
// commit, witnessed reveal, and witnessed reveal with StateRegs=[0]) and their
// exact canonical byte counts (120, 120, 304, 429, 431).
func TestV11_02_WTxIDNormativeGoldens(t *testing.T) {
	cases := []struct {
		name     string
		tx       *Tx
		wantLen  int
		wantHash string
	}{
		{
			name:     "TransferClean",
			tx:       makeSpec003TransferTx(0),
			wantLen:  120,
			wantHash: "fe6c8730a6002d18b57ccfdb2ece6b96694405326333ceea230ba8cae716c04a",
		},
		{
			name:     "TransferSmuggledChallengeEpoch99",
			tx:       makeSpec003TransferTx(99),
			wantLen:  120,
			wantHash: "12b54e8b403e2d27ed8b1f82f8983b9cad7ee2f27d1b1d912462b2352df2f87a",
		},
		{
			name:     "BootstrapCommitWitnessed",
			tx:       makeSpec003BootstrapCommitTx(),
			wantLen:  304,
			wantHash: "4e79acb97b7a5431873b48c2d748b80fe6f967e401f34ffe6e63e0fb1ef48bb8",
		},
		{
			name:     "RevealWitnessed",
			tx:       makeSpec003RevealTx(nil),
			wantLen:  429,
			wantHash: "6b3b3fce22cb5662e1f7b3b71dc11f82a7805265fb08514d081faa9abf512726",
		},
		{
			name:     "RevealWitnessedStateRegs0",
			tx:       makeSpec003RevealTx([]uint16{0}),
			wantLen:  431,
			wantHash: "bcc574878cfe11db88e08116c050ed9d0f311c39106753bd72f7fce88f738500",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := CanonicalTxBytes(tc.tx)
			if err != nil {
				t.Fatalf("CanonicalTxBytes(%s): %v", tc.name, err)
			}
			if len(raw) != tc.wantLen {
				t.Fatalf("len(CanonicalTxBytes(%s)) = %d, want %d", tc.name, len(raw), tc.wantLen)
			}
			got, err := tc.tx.WTxID()
			if err != nil {
				t.Fatalf("WTxID(%s): %v", tc.name, err)
			}
			if got.Hex() != tc.wantHash {
				t.Fatalf("WTxID(%s) = %s, want %s", tc.name, got.Hex(), tc.wantHash)
			}
		})
	}
}

// TestV11_02_NilPointerVsNonNilZeroDistinguishable verifies that every optional
// pointer field carries an explicit 0x00 vs 0x01 presence tag so a nil pointer
// and a non-nil zero-valued struct never collide in CanonicalTxBytes or WTxID.
func TestV11_02_NilPointerVsNonNilZeroDistinguishable(t *testing.T) {
	base := makeSpec003TransferTx(0)
	baseBytes, err := CanonicalTxBytes(base)
	if err != nil {
		t.Fatal(err)
	}
	baseID, err := base.WTxID()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		mutate   func(*Tx)
		deltaLen int
	}{
		{
			name:     "CommitmentNilVsZeroStruct",
			mutate:   func(tx *Tx) { tx.Commitment = &ncrypto.SignedCommitment{} },
			deltaLen: 92, // C(zero) = 1+32+4+4+8+8+32+4 = 93 vs C(nil) = 1
		},
		{
			name:     "GenesisTicketNilVsZeroStruct",
			mutate:   func(tx *Tx) { tx.GenesisTicket = &protocol.GenesisTicket{} },
			deltaLen: 84, // G(zero) = 1+32+8+4+32+8 = 85 vs G(nil) = 1
		},
		{
			name:     "RevealNilVsZeroStruct",
			mutate:   func(tx *Tx) { tx.Reveal = &protocol.RevealSubmission{} },
			deltaLen: 137, // R(zero, Brain=nil) = 1(tag)+32(MinerAddr)+4(MinerPubKey)+4(Tier)+8(Epoch)+32(Nonce)+8(ClaimedCanaryLoss)+8(ClaimedFullLoss)+32(ClaimedTraceRoot)+4(ClaimedSteps)+4(Signature)+1(Brain=nil) = 138; 138 - 1(Reveal=nil) = 137
		},
	}

	seen := map[ncrypto.Hash]string{baseID: "base"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := base.Clone()
			tc.mutate(tx)
			raw, err := CanonicalTxBytes(tx)
			if err != nil {
				t.Fatalf("CanonicalTxBytes(%s): %v", tc.name, err)
			}
			if len(raw)-len(baseBytes) != tc.deltaLen {
				t.Fatalf("%s length delta = %d, want %d (got %d vs base %d)",
					tc.name, len(raw)-len(baseBytes), tc.deltaLen, len(raw), len(baseBytes))
			}
			id, err := tx.WTxID()
			if err != nil {
				t.Fatalf("WTxID(%s): %v", tc.name, err)
			}
			if prev, dup := seen[id]; dup {
				t.Fatalf("%s collided with %s on WTxID %s", tc.name, prev, id.Hex())
			}
			seen[id] = tc.name
		})
	}

	// Reveal.Brain nil vs non-nil, ClaimedSteps empty vs 1 zero hash, StateRegs empty vs [0].
	revBase := &Tx{Type: TxReveal, Reveal: &protocol.RevealSubmission{}}
	revBaseRaw, err := CanonicalTxBytes(revBase)
	if err != nil {
		t.Fatal(err)
	}
	revBaseID, err := revBase.WTxID()
	if err != nil {
		t.Fatal(err)
	}

	revWithBrain := revBase.Clone()
	revWithBrain.Reveal.Brain = makeSpec003MinimalBrain("foo", nil)
	revWithBrainRaw, err := CanonicalTxBytes(revWithBrain)
	if err != nil {
		t.Fatal(err)
	}
	revWithBrainID, err := revWithBrain.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	if len(revWithBrainRaw)-len(revBaseRaw) != 100 || revWithBrainID == revBaseID {
		t.Fatalf("Reveal.Brain nil vs non-nil failed: delta=%d sameID=%v", len(revWithBrainRaw)-len(revBaseRaw), revWithBrainID == revBaseID)
	}

	revWithZeroStep := revBase.Clone()
	revWithZeroStep.Reveal.ClaimedSteps = []ncrypto.Hash{{}}
	revWithZeroStepRaw, err := CanonicalTxBytes(revWithZeroStep)
	if err != nil {
		t.Fatal(err)
	}
	revWithZeroStepID, err := revWithZeroStep.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	if len(revWithZeroStepRaw)-len(revBaseRaw) != 32 || revWithZeroStepID == revBaseID {
		t.Fatalf("ClaimedSteps nil vs [zero] failed: delta=%d sameID=%v", len(revWithZeroStepRaw)-len(revBaseRaw), revWithZeroStepID == revBaseID)
	}

	revSR0 := revWithBrain.Clone()
	revSR0.Reveal.Brain.Program.StateRegs = []uint16{0}
	revSR0Raw, err := CanonicalTxBytes(revSR0)
	if err != nil {
		t.Fatal(err)
	}
	revSR0ID, err := revSR0.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	if len(revSR0Raw)-len(revWithBrainRaw) != 2 || revSR0ID == revWithBrainID {
		t.Fatalf("StateRegs nil vs [0] failed: delta=%d sameID=%v", len(revSR0Raw)-len(revWithBrainRaw), revSR0ID == revWithBrainID)
	}
}

// TestV11_02_EveryFieldAndWitnessMutationChangesWTxIDAndPreservesV10TxID is an
// adversarial malleability test: mutating ANY single field (including every
// witness, signature, pubkey, unused field, 32nd nonce byte, ClaimedSteps, or
// Brain.Name) MUST change WTxID(), while Wire v10 Tx.ID() remains unchanged for
// all non-v10 witness/unused fields.
func TestV11_02_EveryFieldAndWitnessMutationChangesWTxIDAndPreservesV10TxID(t *testing.T) {
	// Construct a transaction populating ALL optional structs so every field can be mutated independently.
	full := makeSpec003RevealTx([]uint16{0})
	// Use a 1x45 tensor (45 = 9*5) so changing Format alone across DENSE_Q16,
	// Q8_B32 (cols%9==0), and Q4_B32 (cols%5==0) stays alignment-valid.
	alignedVals := make([]int32, 45)
	for i := range alignedVals {
		alignedVals[i] = int32(i + 1)
	}
	full.Reveal.Brain.Weights.Tensors[0] = evalvm.WeightTensor{
		Rows:   1,
		Cols:   45,
		Format: evalvm.TensorFormatDenseQ16,
		Values: alignedVals,
	}
	full.Commitment = makeSpec003BootstrapCommitTx().Commitment
	full.GenesisTicket = makeSpec003BootstrapCommitTx().GenesisTicket
	full.To = fillAddr(0x44)
	full.Amount = 123456
	full.ChallengeEpoch = 7
	full.ChallengeTier = 2

	baseWTxID, err := full.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	baseV10ID := full.ID()

	type mutation struct {
		name           string
		v10IDUnchanged bool
		fn             func(*Tx)
	}
	mutations := []mutation{
		{"Type", false, func(tx *Tx) { tx.Type = TxTransfer }},
		{"Sender", false, func(tx *Tx) { tx.Sender[31] ^= 0x01 }},
		{"SenderPubKey", true, func(tx *Tx) { tx.SenderPubKey[0] ^= 0x01 }},
		{"Nonce", false, func(tx *Tx) { tx.Nonce++ }},
		{"Fee", false, func(tx *Tx) { tx.Fee++ }},
		{"Signature", false, func(tx *Tx) { tx.Signature[3] ^= 0x01 }},
		{"To_UnusedOnReveal", true, func(tx *Tx) { tx.To[0] ^= 0x01 }},
		{"Amount_UnusedOnReveal", true, func(tx *Tx) { tx.Amount++ }},
		{"ChallengeEpoch_UnusedOnReveal", true, func(tx *Tx) { tx.ChallengeEpoch++ }},
		{"ChallengeTier_UnusedOnReveal", true, func(tx *Tx) { tx.ChallengeTier++ }},
		{"Commitment.MinerAddr", true, func(tx *Tx) { tx.Commitment.MinerAddr[0] ^= 0x01 }},
		{"Commitment.MinerPubKey", true, func(tx *Tx) { tx.Commitment.MinerPubKey[0] ^= 0x01 }},
		{"Commitment.Tier", true, func(tx *Tx) { tx.Commitment.Tier++ }},
		{"Commitment.Epoch", true, func(tx *Tx) { tx.Commitment.Epoch++ }},
		{"Commitment.Bond", true, func(tx *Tx) { tx.Commitment.Bond++ }},
		{"Commitment.Commitment", true, func(tx *Tx) { tx.Commitment.Commitment[0] ^= 0x01 }},
		{"Commitment.Signature", true, func(tx *Tx) { tx.Commitment.Signature[0] ^= 0x01 }},
		{"GenesisTicket.MinerAddr", true, func(tx *Tx) { tx.GenesisTicket.MinerAddr[0] ^= 0x01 }},
		{"GenesisTicket.Epoch", true, func(tx *Tx) { tx.GenesisTicket.Epoch++ }},
		{"GenesisTicket.Tier", true, func(tx *Tx) { tx.GenesisTicket.Tier++ }},
		{"GenesisTicket.CommitHash", true, func(tx *Tx) { tx.GenesisTicket.CommitHash[0] ^= 0x01 }},
		{"GenesisTicket.PowNonce", true, func(tx *Tx) { tx.GenesisTicket.PowNonce++ }},
		{"Reveal.MinerAddr", true, func(tx *Tx) { tx.Reveal.MinerAddr[0] ^= 0x01 }},
		{"Reveal.MinerPubKey", true, func(tx *Tx) { tx.Reveal.MinerPubKey[0] ^= 0x01 }},
		{"Reveal.Tier", false, func(tx *Tx) { tx.Reveal.Tier++ }},
		{"Reveal.Epoch", false, func(tx *Tx) { tx.Reveal.Epoch++ }},
		{"Reveal.Nonce_Byte0", true, func(tx *Tx) { tx.Reveal.Nonce[0] ^= 0x01 }},
		{"Reveal.Nonce_Byte31_Full32B", true, func(tx *Tx) { tx.Reveal.Nonce[31] ^= 0x01 }},
		{"Reveal.ClaimedCanaryLoss", false, func(tx *Tx) { tx.Reveal.ClaimedCanaryLoss++ }},
		{"Reveal.ClaimedFullLoss", false, func(tx *Tx) { tx.Reveal.ClaimedFullLoss++ }},
		{"Reveal.ClaimedTraceRoot", false, func(tx *Tx) { tx.Reveal.ClaimedTraceRoot[0] ^= 0x01 }},
		{"Reveal.ClaimedSteps_0", true, func(tx *Tx) { tx.Reveal.ClaimedSteps[0][0] ^= 0x01 }},
		{"Reveal.ClaimedSteps_1", true, func(tx *Tx) { tx.Reveal.ClaimedSteps[1][31] ^= 0x01 }},
		{"Reveal.ClaimedSteps_Append", true, func(tx *Tx) { tx.Reveal.ClaimedSteps = append(tx.Reveal.ClaimedSteps, fillHash(0x93)) }},
		{"Reveal.Signature", true, func(tx *Tx) { tx.Reveal.Signature[0] ^= 0x01 }},
		{"Reveal.Brain.Name", true, func(tx *Tx) { tx.Reveal.Brain.Name = "bar" }},
		{"Reveal.Brain.Program.StateRegs", false, func(tx *Tx) { tx.Reveal.Brain.Program.StateRegs = []uint16{0, 0} }},
		{"Reveal.Brain.Weights.TensorValue", false, func(tx *Tx) { tx.Reveal.Brain.Weights.Tensors[0].Values[0] = 42 }},
		{"Reveal.Brain.Weights.TensorFormat_Q8B32", false, func(tx *Tx) { tx.Reveal.Brain.Weights.Tensors[0].Format = evalvm.TensorFormatQ8B32 }},
		{"Reveal.Brain.Weights.TensorFormat_Q4B32", false, func(tx *Tx) { tx.Reveal.Brain.Weights.Tensors[0].Format = evalvm.TensorFormatQ4B32 }},
	}

	seen := map[ncrypto.Hash]string{baseWTxID: "base"}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			tx := full.Clone()
			m.fn(tx)
			gotWTxID, err := tx.WTxID()
			if err != nil {
				t.Fatalf("WTxID after mutating %s: %v", m.name, err)
			}
			if gotWTxID == baseWTxID {
				t.Fatalf("mutating %s did NOT change WTxID (%s)", m.name, gotWTxID.Hex())
			}
			if prev, dup := seen[gotWTxID]; dup {
				t.Fatalf("mutation %s collided with %s on WTxID %s", m.name, prev, gotWTxID.Hex())
			}
			seen[gotWTxID] = m.name

			// Verify v10 Tx.ID() behavior is preserved unchanged.
			if m.v10IDUnchanged && tx.ID() != baseV10ID {
				t.Fatalf("v10 Tx.ID() unexpectedly changed when mutating witness/unused field %s", m.name)
			}
		})
	}

	// Also verify TxTransfer clean vs smuggled preserves v10 Tx.ID() while changing WTxID().
	clean := makeSpec003TransferTx(0)
	smuggled := makeSpec003TransferTx(99)
	if clean.ID() != smuggled.ID() {
		t.Fatalf("v10 Tx.ID() must stay unchanged for Transfer ChallengeEpoch smuggling")
	}
	w1, _ := clean.WTxID()
	w2, _ := smuggled.WTxID()
	if w1 == w2 {
		t.Fatalf("WTxID must distinguish clean vs smuggled Transfer")
	}
}

// TestV11_02_CanonicalTxBytesRejectsUnencodableAdversarialInputs verifies that
// nil txs and unencodable Reveal.Brain payloads return ErrNilTx / ErrInvalidTxPayload.
func TestV11_02_CanonicalTxBytesRejectsUnencodableAdversarialInputs(t *testing.T) {
	if _, err := CanonicalTxBytes(nil); !errors.Is(err, ErrNilTx) {
		t.Fatalf("CanonicalTxBytes(nil) err=%v, want ErrNilTx", err)
	}
	var nilTx *Tx
	if _, err := nilTx.WTxID(); !errors.Is(err, ErrNilTx) {
		t.Fatalf("(*Tx)(nil).WTxID() err=%v, want ErrNilTx", err)
	}

	badBrainCases := []struct {
		name   string
		mutate func(*evalvm.Brain)
	}{
		{"LeadingUTF8BOM", func(b *evalvm.Brain) { b.Name = "\xEF\xBB\xBFfoo" }},
		{"InvalidUTF8Name", func(b *evalvm.Brain) { b.Name = string([]byte{0xff, 0xfe}) }},
		{"OversizeName1025", func(b *evalvm.Brain) { b.Name = strings.Repeat("a", 1025) }},
		{"NilProgram", func(b *evalvm.Brain) { b.Program = nil }},
		{"NilWeights", func(b *evalvm.Brain) { b.Weights = nil }},
		{"ZeroTensors", func(b *evalvm.Brain) { b.Weights.Tensors = nil }},
		{"EmptyTensorValues", func(b *evalvm.Brain) { b.Weights.Tensors[0].Values = nil }},
		{"ShapeMismatch", func(b *evalvm.Brain) { b.Weights.Tensors[0].Rows = 2 }},
		{"InvalidTensorFormat", func(b *evalvm.Brain) { b.Weights.Tensors[0].Format = evalvm.TensorFormat(0x99) }},
		{"Q8MisalignedCols", func(b *evalvm.Brain) {
			b.Weights.Tensors[0] = evalvm.WeightTensor{Rows: 1, Cols: 8, Format: evalvm.TensorFormatQ8B32, Values: make([]int32, 8)}
		}},
		{"Q4MisalignedCols", func(b *evalvm.Brain) {
			b.Weights.Tensors[0] = evalvm.WeightTensor{Rows: 1, Cols: 4, Format: evalvm.TensorFormatQ4B32, Values: make([]int32, 4)}
		}},
	}

	for _, tc := range badBrainCases {
		t.Run(tc.name, func(t *testing.T) {
			tx := makeSpec003RevealTx(nil)
			tc.mutate(tx.Reveal.Brain)
			if _, err := CanonicalTxBytes(tx); !errors.Is(err, ErrInvalidTxPayload) {
				t.Fatalf("CanonicalTxBytes(%s) err=%v, want ErrInvalidTxPayload", tc.name, err)
			}
			if _, err := tx.WTxID(); !errors.Is(err, ErrInvalidTxPayload) {
				t.Fatalf("WTxID(%s) err=%v, want ErrInvalidTxPayload", tc.name, err)
			}
		})
	}
}

// TestV11_02_InjectivityAcrossLenPrefixedBoundaries verifies that length prefixes
// prevent concatenation ambiguity between variable-length byte slices.
func TestV11_02_InjectivityAcrossLenPrefixedBoundaries(t *testing.T) {
	txA := makeSpec003TransferTx(0)
	txA.SenderPubKey = []byte{0xAA, 0xBB}
	txA.Signature = []byte{0xCC}

	txB := makeSpec003TransferTx(0)
	txB.SenderPubKey = []byte{0xAA}
	txB.Signature = []byte{0xBB, 0xCC}

	rawA, err := CanonicalTxBytes(txA)
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := CanonicalTxBytes(txB)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(rawA, rawB) {
		t.Fatal("length-prefixed encoding collided across SenderPubKey/Signature split")
	}
	idA, _ := txA.WTxID()
	idB, _ := txB.WTxID()
	if idA == idB {
		t.Fatal("WTxID collided across SenderPubKey/Signature split")
	}
}

// TestV11_02_StructFieldCountsGuardCanonicalTxEncoding guards against silently
// omitting a newly added struct field from CanonicalTxBytes / CanonicalNOEv2Bytes.
func TestV11_02_StructFieldCountsGuardCanonicalTxEncoding(t *testing.T) {
	checks := []struct {
		name string
		typ  reflect.Type
		want int
	}{
		{"Tx", reflect.TypeOf(Tx{}), 13},
		{"SignedCommitment", reflect.TypeOf(ncrypto.SignedCommitment{}), 7},
		{"GenesisTicket", reflect.TypeOf(protocol.GenesisTicket{}), 5},
		{"RevealSubmission", reflect.TypeOf(protocol.RevealSubmission{}), 11},
		{"Brain", reflect.TypeOf(evalvm.Brain{}), 3},
		{"Program", reflect.TypeOf(evalvm.Program{}), 5},
		{"Instruction", reflect.TypeOf(evalvm.Instruction{}), 8},
		{"Weights", reflect.TypeOf(evalvm.Weights{}), 1},
		{"WeightTensor", reflect.TypeOf(evalvm.WeightTensor{}), 4},
	}

	for _, c := range checks {
		if got := c.typ.NumField(); got != c.want {
			t.Errorf("struct %s field count = %d, want %d: 新增字段必须同时更新 CanonicalTxBytes、规范和本测试", c.name, got, c.want)
		}
	}
}
