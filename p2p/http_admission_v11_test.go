package p2p

import (
	"errors"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func TestHTTPInvalidWitnessOutsideChainLockV11(t *testing.T) {
	state, key, _ := proposalStateV11(t)
	p := validatorPeerV11(t, state, key, t.TempDir())
	tx, err := ledger.NewTransferTx(key, p2pSecKey(t, "recipient").Address, 1, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx.Signature[0] ^= 1
	result := make(chan error, 1)
	p.chainMu.Lock()
	defer p.chainMu.Unlock()
	go func() { _, err := p.SubmitTxV11(tx); result <- err }()
	select {
	case err := <-result:
		if !errors.Is(err, ncrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want signature rejection", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("verification waited for chain lock")
	}
}

func TestHTTPReceiptExpiryV11(t *testing.T) {
	state, key, _ := proposalStateV11(t)
	p := validatorPeerV11(t, state, key, t.TempDir())
	index := NewCertifiedIndexV11(state.TipHeader())
	p.syncRuntimeV11().index = index
	// Seed the first receipt slot directly. The HTTP round trip tests live
	// insertion and replay. Here even empty blocks must evict expired entries.
	id := ncrypto.Hash{1}
	index.Append(ledger.BlockHeaderV11{Height: 1}, nil)
	index.recent[1] = append(index.recent[1], id)
	index.receipts[id] = 1
	for h := uint64(2); h <= 128; h++ {
		index.Append(ledger.BlockHeaderV11{Height: h}, nil)
	}
	if h, ok := p.RecentTransactionV11(id); !ok || h != 1 {
		t.Fatalf("premature eviction: %d %t", h, ok)
	}
	index.Append(ledger.BlockHeaderV11{Height: 129}, nil)
	if _, ok := p.RecentTransactionV11(id); ok || len(index.receipts) != 0 {
		t.Fatal("expired receipt retained")
	}
}
