package ledger

import (
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// TestTxRootMalleabilityDefeated reproduces the CVE-2012-2459 trailing-tx
// duplication PoC on ComputeTxRoot and verifies duplicating the last tx in a
// 3-tx block strictly changes both TxRoot and BlockHeader.Hash().
func TestTxRootMalleabilityDefeated(t *testing.T) {
	alice, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("txroot-poc", []byte("alice")))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("txroot-poc", []byte("bob")))
	if err != nil {
		t.Fatal(err)
	}

	tx0, err := NewTransferTx(alice, bob.Address, 1_000, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx1, err := NewTransferTx(alice, bob.Address, 2_000, 1_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := NewTransferTx(alice, bob.Address, 3_000, 1_000, 2)
	if err != nil {
		t.Fatal(err)
	}

	root3 := ComputeTxRoot([]*Tx{tx0, tx1, tx2})
	root4Dup := ComputeTxRoot([]*Tx{tx0, tx1, tx2, tx2})
	if root3 == root4Dup {
		t.Fatalf("TxRoot malleability regression: [tx0,tx1,tx2] and [tx0,tx1,tx2,tx2] produced identical TxRoot %s", root3.Hex())
	}

	h3 := BlockHeader{Height: 1, TxRoot: root3}
	h4 := BlockHeader{Height: 1, TxRoot: root4Dup}
	if h3.Hash() == h4.Hash() {
		t.Fatalf("BlockHeader hash collision after duplicating trailing tx: %s", h3.Hash().Hex())
	}
}
