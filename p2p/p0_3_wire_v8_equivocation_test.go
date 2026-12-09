package p2p

import (
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// TestP0_3_DefaultMinPeerVersionRejectsV7Handshake verifies the hard pre-genesis
// Wire v8 cutover: DefaultMinPeerVersion == 8 unconditionally rejects v7 peers
// during the MsgHello handshake with no coexistence window.
func TestP0_3_DefaultMinPeerVersionRejectsV7Handshake(t *testing.T) {
	if DefaultMinPeerVersion != 8 {
		t.Fatalf("DefaultMinPeerVersion = %d, want 8", DefaultMinPeerVersion)
	}
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)

	v8Node := NewPeerNode("v8-node", chainA)
	if err := v8Node.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start v8Node: %v", err)
	}
	defer v8Node.Close()

	v7Node := NewPeerNode("legacy-v7", chainB)
	v7Node.SetProtocolIdentity(DefaultNetworkID, 7, 1, "noegesis-node/0.7.0")
	if err := v7Node.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start v7Node: %v", err)
	}
	defer v7Node.Close()

	if err := v7Node.Connect(v8Node.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v8Node.RejectedPeers() >= 1 && v8Node.PeerCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected v8 node to reject v7 handshake: rejected=%d peers=%d",
		v8Node.RejectedPeers(), v8Node.PeerCount())
}

// TestP0_3_AutoEquivocationEvidenceOnConflictingVotes verifies that observing
// two conflicting votes for the same (height, round, voteType) from one validator
// automatically constructs a valid TxEquivocationEvidence, admits it to the
// local mempool, and gossips it to connected peers.
func TestP0_3_AutoEquivocationEvidenceOnConflictingVotes(t *testing.T) {
	c := newA5Cluster(t, "p0-3-equiv", ledger.DefaultTestnetSchedule(), 1_700_000_000, true, true)

	genesisHash := c.nodes[0].Chain.GenesisHash()
	offender := c.kps[0]
	hashA := ncrypto.DomainHash("equiv-test", []byte("block-A"))
	hashB := ncrypto.DomainHash("equiv-test", []byte("block-B"))

	voteA, err := ledger.SignPrevote(offender, genesisHash, 1, 0, hashA)
	if err != nil {
		t.Fatalf("SignPrevote A: %v", err)
	}
	voteB, err := ledger.SignPrevote(offender, genesisHash, 1, 0, hashB)
	if err != nil {
		t.Fatalf("SignPrevote B: %v", err)
	}

	// Deliver conflicting prevotes directly to honest validator c.nodes[1].
	c.nodes[1].processBFTVote(nil, MsgPrevote, BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashA, Vote: voteA,
	})
	c.nodes[1].processBFTVote(nil, MsgPrevote, BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashB, Vote: voteB,
	})

	if got := c.nodes[1].DetectedEquivocations(); got != 1 {
		t.Fatalf("nodes[1] DetectedEquivocations = %d, want 1", got)
	}

	// Verify valid TxEquivocationEvidence landed in nodes[1]'s mempool AND was gossiped to peer nodes[2].
	hasValidEvidence := func(n *PeerNode) bool {
		n.chainMu.RLock()
		defer n.chainMu.RUnlock()
		for _, tx := range n.Chain.MempoolSnapshot() {
			if tx.Type == ledger.TxEquivocationEvidence && tx.Evidence != nil &&
				tx.Evidence.Height == 1 && tx.Evidence.Round == 0 &&
				tx.Evidence.VoteType == ledger.VoteTypePrevote &&
				tx.Evidence.VoteA.ValidatorAddr == offender.Address &&
				ledger.VerifyTx(tx) == nil {
				return true
			}
		}
		return false
	}

	if !hasValidEvidence(c.nodes[1]) {
		t.Fatalf("expected nodes[1] mempool to contain valid TxEquivocationEvidence")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hasValidEvidence(c.nodes[2]) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected TxEquivocationEvidence to gossip to peer nodes[2]")
}
