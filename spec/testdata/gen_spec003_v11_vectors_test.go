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
