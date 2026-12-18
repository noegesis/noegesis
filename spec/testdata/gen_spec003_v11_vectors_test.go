package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func TestCanonicalGenesisGolden(t *testing.T) {
	want, err := os.ReadFile("spec003_v11_genesis_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildCanonicalGenesisGolden()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.raw, want) {
		t.Fatal("canonical Wire v11 genesis bytes changed")
	}
	if err := verifyGenesisGolden(want, testnetSunsetDefaults); err != nil {
		t.Fatal(err)
	}
}

func TestGenesisCommitteeLimit(t *testing.T) {
	// Default testnet power covers only 10 validators. Raise the fixture's
	// handover limit so even 257 valid gentxs fit the independent power budget.
	sunset := testnetSunsetDefaults
	sunset.SunsetHandoverStakeNoets = maxBootstrapPower
	powers := make([]uint64, 257)
	for i := range powers {
		powers[i] = minValidatorStake
	}
	if uint64(len(powers))*minValidatorStake > sunset.SunsetHandoverStakeNoets {
		t.Fatal("fixture would hit the handover limit before the committee limit")
	}
	for _, n := range []int{256, 257} {
		fixture, err := buildGenesisFixture(sunset, powers[:n])
		if err != nil {
			t.Fatal(err)
		}
		err = verifyGenesisGolden(fixture.raw, sunset)
		if n == 256 && err != nil {
			t.Fatalf("256 valid validators: %v", err)
		}
		if n == 257 && !errors.Is(err, errCommitteeTooLarge) {
			t.Fatalf("257 valid validators: got %v, want ErrCommitteeTooLarge", err)
		}
	}
}

// TestV11_02_WTxIDVectorsIndependentParity verifies that the independent manual
// SPEC-003 §4.5.8 serializer in gen_spec003_v11_vectors.go and ledger.CanonicalTxBytes /
// ledger.Tx.WTxID() produce bit-identical bytes, exact normative byte counts,
// and matching golden digests across all 5 vectors (including StateRegs=[0]).
func TestV11_02_WTxIDVectorsIndependentParity(t *testing.T) {
	vecs := computeWTxIDVectors()

	fillA := func(b byte) ncrypto.Address {
		var a ncrypto.Address
		for i := range a {
			a[i] = b
		}
		return a
	}
	fillH := func(b byte) ncrypto.Hash {
		var h ncrypto.Hash
		for i := range h {
			h[i] = b
		}
		return h
	}
	fillN := func(b byte) [ncrypto.NonceSize]byte {
		var n [ncrypto.NonceSize]byte
		for i := range n {
			n[i] = b
		}
		return n
	}
	mkBrain := func(stateRegs []uint16) *evalvm.Brain {
		return &evalvm.Brain{
			Name: "foo",
			Program: &evalvm.Program{
				VocabSize:    4,
				RegisterDims: []uint32{4},
				StateRegs:    stateRegs,
				OutputReg:    0,
				Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias}},
			},
			Weights: &evalvm.Weights{
				Tensors: []evalvm.WeightTensor{
					{Rows: 1, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{0, 0, 0, 0}},
				},
			},
		}
	}
	mkTransfer := func(chEpoch uint64) *ledger.Tx {
		return &ledger.Tx{
			Type:           ledger.TxTransfer,
			Sender:         fillA(0x11),
			SenderPubKey:   []byte{0x22, 0x22, 0x22, 0x22},
			Nonce:          7,
			Fee:            1000,
			Signature:      []byte{0x33, 0x33, 0x33, 0x33},
			To:             fillA(0x44),
			Amount:         500000,
			ChallengeEpoch: chEpoch,
		}
	}
	mkBootstrap := func() *ledger.Tx {
		return &ledger.Tx{
			Type:         ledger.TxBootstrapCommit,
			Sender:       fillA(0x11),
			SenderPubKey: []byte{0x22, 0x22, 0x22, 0x22},
			Nonce:        8,
			Fee:          0,
			Signature:    []byte{0x33, 0x33, 0x33, 0x33},
			Commitment: &ncrypto.SignedCommitment{
				MinerAddr:   fillA(0x11),
				MinerPubKey: []byte{0x22, 0x22, 0x22, 0x22},
				Tier:        0,
				Epoch:       1,
				Bond:        0,
				Commitment:  fillH(0x55),
				Signature:   []byte{0x66, 0x66, 0x66, 0x66},
			},
			GenesisTicket: &protocol.GenesisTicket{
				MinerAddr:  fillA(0x11),
				Epoch:      1,
				Tier:       0,
				CommitHash: fillH(0x55),
				PowNonce:   42,
			},
		}
	}
	mkReveal := func(stateRegs []uint16) *ledger.Tx {
		return &ledger.Tx{
			Type:         ledger.TxReveal,
			Sender:       fillA(0x11),
			SenderPubKey: []byte{0x22, 0x22, 0x22, 0x22},
			Nonce:        9,
			Fee:          1000,
			Signature:    []byte{0x33, 0x33, 0x33, 0x33},
			Reveal: &protocol.RevealSubmission{
				MinerAddr:         fillA(0x11),
				MinerPubKey:       []byte{0x22, 0x22, 0x22, 0x22},
				Tier:              0,
				Epoch:             1,
				Nonce:             fillN(0x77),
				ClaimedCanaryLoss: 12345,
				ClaimedFullLoss:   67890,
				ClaimedTraceRoot:  fillH(0x88),
				ClaimedSteps:      []ncrypto.Hash{fillH(0x91), fillH(0x92)},
				Signature:         []byte{0x99, 0x99, 0x99, 0x99},
				Brain:             mkBrain(stateRegs),
			},
		}
	}

	checks := []struct {
		name     string
		tx       *ledger.Tx
		genBytes []byte
		genHash  []byte
		wantLen  int
		wantHex  string
	}{
		{"clean", mkTransfer(0), vecs.cleanBytes, vecs.cleanHash, 120, "fe6c8730a6002d18b57ccfdb2ece6b96694405326333ceea230ba8cae716c04a"},
		{"smuggled", mkTransfer(99), vecs.smuggledBytes, vecs.smuggledHash, 120, "12b54e8b403e2d27ed8b1f82f8983b9cad7ee2f27d1b1d912462b2352df2f87a"},
		{"bootstrap_commit", mkBootstrap(), vecs.bootstrapCommitBytes, vecs.bootstrapCommitHash, 304, "4e79acb97b7a5431873b48c2d748b80fe6f967e401f34ffe6e63e0fb1ef48bb8"},
		{"reveal_witnessed", mkReveal(nil), vecs.revealBytes, vecs.revealHash, 429, "6b3b3fce22cb5662e1f7b3b71dc11f82a7805265fb08514d081faa9abf512726"},
		{"reveal_stateregs_0", mkReveal([]uint16{0}), vecs.revealStateRegsBytes, vecs.revealStateRegsHash, 431, "bcc574878cfe11db88e08116c050ed9d0f311c39106753bd72f7fce88f738500"},
	}

	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if len(c.genBytes) != c.wantLen {
				t.Fatalf("generator %s len=%d, want %d", c.name, len(c.genBytes), c.wantLen)
			}
			if gotGen := hex.EncodeToString(c.genHash); gotGen != c.wantHex {
				t.Fatalf("generator %s hash=%s, want %s", c.name, gotGen, c.wantHex)
			}
			ledBytes, err := ledger.CanonicalTxBytes(c.tx)
			if err != nil {
				t.Fatalf("ledger.CanonicalTxBytes(%s): %v", c.name, err)
			}
			if !bytes.Equal(ledBytes, c.genBytes) {
				t.Fatalf("ledger.CanonicalTxBytes(%s) bytes differ from independent generator", c.name)
			}
			ledHash, err := c.tx.WTxID()
			if err != nil {
				t.Fatalf("ledger.WTxID(%s): %v", c.name, err)
			}
			if ledHash.Hex() != c.wantHex {
				t.Fatalf("ledger.WTxID(%s)=%s, want %s", c.name, ledHash.Hex(), c.wantHex)
			}
		})
	}
}

// TestV11_05_EvidenceVectorsIndependentParity verifies that the independent
// SPEC-003 §3.6 / §4.5.8 serializer and RFC 6962 Merkle root in
// gen_spec003_v11_vectors.go match ledger.EquivocationEvidence.HashV11() and
// ledger.ComputeEvidenceRootV11(...) across the normative single-entry goldens
// as well as 0, 2, and 3 evidence entries (including order swaps).
func TestV11_05_EvidenceVectorsIndependentParity(t *testing.T) {
	const (
		wantSingleLeafHex = "3423723361f636b4135296cfc4d4ae15461287d30763b332328c9b88cf9fd43e"
		wantSingleRootHex = "98f0cf0b81d10faf831d3ef0b647697f83ca1b9b1d3ee2256e75ecfd8aca91de"
	)

	vecs := computeEvidenceV11Vectors()
	if got := hex.EncodeToString(vecs.ev0Hash); got != wantSingleLeafHex {
		t.Fatalf("generator ev.Hash()_v1=%s, want %s", got, wantSingleLeafHex)
	}
	if got := hex.EncodeToString(vecs.root1); got != wantSingleRootHex {
		t.Fatalf("generator Header.EvidenceHash_v1=%s, want %s", got, wantSingleRootHex)
	}

	fillA := func(b byte) ncrypto.Address {
		var a ncrypto.Address
		for i := range a {
			a[i] = b
		}
		return a
	}
	fillH := func(b byte) ncrypto.Hash {
		var h ncrypto.Hash
		for i := range h {
			h[i] = b
		}
		return h
	}

	ev0 := &ledger.EquivocationEvidence{
		GenesisHash:    fillH(0x01),
		Height:         10,
		Round:          2,
		RoundB:         2,
		VoteType:       ledger.VoteTypeCommit,
		BlockHashA:     fillH(0xaa),
		BlockHashB:     fillH(0xbb),
		OffenderPubKey: []byte{0xcc, 0xcc, 0xcc, 0xcc},
		VoteA:          ledger.CommitVote{ValidatorAddr: fillA(0xdd), Signature: []byte{0xee, 0xee, 0xee, 0xee}},
		VoteB:          ledger.CommitVote{ValidatorAddr: fillA(0xdd), Signature: []byte{0xff, 0xff, 0xff, 0xff}},
	}
	ev1 := &ledger.EquivocationEvidence{
		GenesisHash:    fillH(0x01),
		Height:         11,
		Round:          1,
		RoundB:         1,
		VoteType:       ledger.VoteTypePrevote,
		BlockHashA:     fillH(0x1a),
		BlockHashB:     fillH(0x1b),
		OffenderPubKey: []byte{0x1c, 0x1c, 0x1c, 0x1c},
		VoteA:          ledger.CommitVote{ValidatorAddr: fillA(0x1d), Signature: []byte{0x1e, 0x1e, 0x1e, 0x1e}},
		VoteB:          ledger.CommitVote{ValidatorAddr: fillA(0x1d), Signature: []byte{0x1f, 0x1f, 0x1f, 0x1f}},
	}
	ev2 := &ledger.EquivocationEvidence{
		GenesisHash:    fillH(0x01),
		Height:         12,
		Round:          3,
		RoundB:         3,
		VoteType:       ledger.VoteTypeCommit,
		BlockHashA:     fillH(0x2a),
		BlockHashB:     fillH(0x2b),
		OffenderPubKey: []byte{0x2c, 0x2c, 0x2c, 0x2c},
		VoteA:          ledger.CommitVote{ValidatorAddr: fillA(0x2d), Signature: []byte{0x2e, 0x2e, 0x2e, 0x2e}},
		VoteB:          ledger.CommitVote{ValidatorAddr: fillA(0x2d), Signature: []byte{0x2f, 0x2f, 0x2f, 0x2f}},
	}

	if got := ev0.HashV11(); got.Hex() != wantSingleLeafHex {
		t.Fatalf("ev0.HashV11()=%s, want %s", got.Hex(), wantSingleLeafHex)
	}
	if got := ev1.HashV11(); !bytes.Equal(got[:], vecs.ev1Hash) {
		t.Fatalf("ev1.HashV11()=%s, want %x", got.Hex(), vecs.ev1Hash)
	}
	if got := ev2.HashV11(); !bytes.Equal(got[:], vecs.ev2Hash) {
		t.Fatalf("ev2.HashV11()=%s, want %x", got.Hex(), vecs.ev2Hash)
	}

	rootChecks := []struct {
		name string
		evs  []*ledger.EquivocationEvidence
		want []byte
	}{
		{"empty_0", nil, vecs.root0},
		{"single_1", []*ledger.EquivocationEvidence{ev0}, vecs.root1},
		{"pair_AB", []*ledger.EquivocationEvidence{ev0, ev1}, vecs.root2AB},
		{"pair_BA", []*ledger.EquivocationEvidence{ev1, ev0}, vecs.root2BA},
		{"triple_ABC", []*ledger.EquivocationEvidence{ev0, ev1, ev2}, vecs.root3ABC},
		{"triple_ACB", []*ledger.EquivocationEvidence{ev0, ev2, ev1}, vecs.root3ACB},
	}
	for _, rc := range rootChecks {
		got := ledger.ComputeEvidenceRootV11(rc.evs)
		if !bytes.Equal(got[:], rc.want) {
			t.Fatalf("ComputeEvidenceRootV11(%s)=%s, want %x", rc.name, got.Hex(), rc.want)
		}
	}
	if ledger.ComputeEvidenceRootV11([]*ledger.EquivocationEvidence{ev0, ev1}) ==
		ledger.ComputeEvidenceRootV11([]*ledger.EquivocationEvidence{ev1, ev0}) {
		t.Fatal("swapping 2 evidence entries must change ComputeEvidenceRootV11")
	}
	if ledger.ComputeEvidenceRootV11([]*ledger.EquivocationEvidence{ev0, ev1, ev2}) ==
		ledger.ComputeEvidenceRootV11([]*ledger.EquivocationEvidence{ev0, ev2, ev1}) {
		t.Fatal("swapping 3 evidence entries must change ComputeEvidenceRootV11")
	}
}

// TestV11_11_LastCommitVectorsIndependentParity verifies that the independent
// SPEC-003 §4.5.8 #2 LastCommitHash v1 digests in gen_spec003_v11_vectors.go
// match ledger.EmptyLastCommitHashV11 and ledger.ComputeLastCommitHashV11
// directly without duplicating encoding logic in the test.
func TestV11_11_LastCommitVectorsIndependentParity(t *testing.T) {
	const (
		wantEmptyHex  = "e338a9190598890fe842d8ebe6c7030476605a87c4fe37d9b3694234a76e49e7"
		wantSampleHex = "b76ee7b1e86b78a846c910589ad04e2715776076285964cb00e3be8100900002"
	)

	// Independent generator reference computation from gen_spec003_v11_vectors.go.
	vecs := computeLastCommitV11Vectors()
	if got := hex.EncodeToString(vecs.emptyHash); got != wantEmptyHex {
		t.Fatalf("generator EmptyLastCommitHash_v1=%s, want %s", got, wantEmptyHex)
	}
	if got := hex.EncodeToString(vecs.sampleHash); got != wantSampleHex {
		t.Fatalf("generator LastCommitHash_v1_sample=%s, want %s", got, wantSampleHex)
	}

	fillA := func(b byte) ncrypto.Address {
		var a ncrypto.Address
		for i := range a {
			a[i] = b
		}
		return a
	}
	fillH := func(b byte) ncrypto.Hash {
		var h ncrypto.Hash
		for i := range h {
			h[i] = b
		}
		return h
	}

	if got := ledger.ComputeLastCommitHashV11(nil); got.Hex() != wantEmptyHex || !bytes.Equal(got[:], vecs.emptyHash) {
		t.Fatalf("ledger.ComputeLastCommitHashV11(nil)=%s, want %s", got.Hex(), wantEmptyHex)
	}
	if got := ledger.EmptyLastCommitHashV11(); got.Hex() != wantEmptyHex {
		t.Fatalf("ledger.EmptyLastCommitHashV11()=%s, want %s", got.Hex(), wantEmptyHex)
	}

	sample := &ledger.QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: fillH(0xab),
		Votes: []ledger.CommitVote{
			{ValidatorAddr: fillA(0x11), Signature: []byte{0x21, 0x21, 0x21, 0x21}},
			{ValidatorAddr: fillA(0x22), Signature: []byte{0x22, 0x22, 0x22, 0x22}},
		},
	}
	if got := ledger.ComputeLastCommitHashV11(sample); got.Hex() != wantSampleHex || !bytes.Equal(got[:], vecs.sampleHash) {
		t.Fatalf("ledger.ComputeLastCommitHashV11(sample)=%s, want %s", got.Hex(), wantSampleHex)
	}
}
