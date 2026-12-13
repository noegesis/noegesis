package node

import (
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// TestR18_NodeWiresWirePackingPolicy guards node/node.go's real
// chain.InstallPackingPolicy(p2p.WirePackingPolicy{}) wiring without replacing
// n.Chain or manually calling InstallPackingPolicy. Removing that wiring line
// in NewDevnetNodeWithConfig allows this StateRegs-bloated reveal past v10's
// EstimateTxBytes into the mempool and turns this test red.
func TestR18_NodeWiresWirePackingPolicy(t *testing.T) {
	n, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	brain := testfixtures.NewBigramBrain()
	brain.Program.StateRegs = make([]uint16, p2p.MaxFrameBytes/2)

	nonce := ncrypto.DomainHash("r18-node-wiring", []byte("nonce"))
	pol := n.Chain.Policy()
	signer, err := DevnetDemoKeyPair("Alice")
	if err != nil {
		t.Fatal(err)
	}
	com := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  signer.Address,
		Tier:       pol.Tier.TierID,
		Epoch:      1,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(signer, pol.Tier.TierID, 1, pol.MinBondNoets, com)
	if err != nil {
		t.Fatal(err)
	}
	commitTx, err := ledger.NewCommitTx(signer, sc, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Chain.SubmitTx(commitTx); err != nil {
		t.Fatalf("submit commit: %v", err)
	}
	if _, err := n.ProduceBlocks(5); err != nil {
		t.Fatalf("advance to reveal window: %v", err)
	}
	rev, err := protocol.SignReveal(signer, pol.Tier.TierID, 1, brain, nonce, 0, 0, ncrypto.Hash{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewRevealTx(signer, rev, ledger.DefaultMinMempoolFeeNoets, 1)
	if err != nil {
		t.Fatal(err)
	}
	err = n.Chain.SubmitTx(tx)
	if err == nil || !strings.Contains(err.Error(), "empty proposal budget") {
		t.Fatalf("NewDevnetNode must wire WirePackingPolicy to reject oversized reveal at admission; got err=%v pending=%d", err, n.Chain.PendingMempoolCount())
	}
	if n.Chain.PendingMempoolCount() != 0 {
		t.Fatalf("expected pending mempool count 0, got %d", n.Chain.PendingMempoolCount())
	}
}
