package p2p

import (
	"testing"
	"time"

	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestP2PPolicyHashMismatchRejectedAtHandshake verifies that two nodes sharing
// identical genesis proposer, balances, schedule, baseline, and NetworkID, but
// differing in a single NichePolicy parameter (e.g. RUnitQ16 or batch count):
//  1. Produce distinct GenesisHash values (PolicyHash committed into StateRoot).
//  2. Immediately disconnect during MsgHello with explicit PolicyMismatchCount
//     accounting rather than silently connecting and diverging later.
func TestP2PPolicyHashMismatchRejectedAtHandshake(t *testing.T) {
	proposer := p2pKey(t, "pol-proposer")
	sched := ledger.DefaultTestnetSchedule()

	polA := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	polB := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	polB.RUnitQ16 += 1 // single-field policy drift

	chainA, err := ledger.NewChain(sched, polA, proposer, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := ledger.NewChain(sched, polB, proposer, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}

	if chainA.BlocksSnapshot()[0].Hash() == chainB.BlocksSnapshot()[0].Hash() {
		t.Fatalf("chains with differing NichePolicy must produce distinct GenesisHash")
	}

	nodeA := NewPeerNode("pol-node-A", chainA)
	nodeB := NewPeerNode("pol-node-B", chainB)
	if err := nodeA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeB.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatalf("dial failed: %v", err)
	}

	waitExamCond(t, 2*time.Second, func() bool {
		return nodeA.PolicyMismatchCount() >= 1 && nodeB.PolicyMismatchCount() >= 1 &&
			nodeA.PeerCount() == 0 && nodeB.PeerCount() == 0
	}, "both peers detect NichePolicy.PolicyHash mismatch at MsgHello and disconnect")
}

// TestP1_7_BootstrapDifficultyDriftRejectedAtHandshake verifies Round-7 P1 #7:
// because BootstrapDifficultyBits (along with GenesisBootstrapThresholdNoets and
// PostGenesisFreeDifficultyStep) now lives inside NichePolicy & PolicyHash, two
// nodes differing ONLY in BootstrapDifficultyBits produce distinct GenesisHash
// values and disconnect immediately at MsgHello.
func TestP1_7_BootstrapDifficultyDriftRejectedAtHandshake(t *testing.T) {
	proposer := p2pKey(t, "p17-boot-proposer")
	sched := ledger.DefaultTestnetSchedule()

	polA := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	polB := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	polB.BootstrapDifficultyBits = polA.BootstrapDifficultyBits + 1

	chainA, err := ledger.NewChain(sched, polA, proposer, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	chainB, err := ledger.NewChain(sched, polB, proposer, nil, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	if chainA.GenesisHash() == chainB.GenesisHash() {
		t.Fatalf("differing BootstrapDifficultyBits must produce distinct GenesisHash")
	}

	nodeA := NewPeerNode("p17-boot-A", chainA)
	nodeB := NewPeerNode("p17-boot-B", chainB)
	if err := nodeA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeB.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatalf("dial failed: %v", err)
	}

	waitExamCond(t, 2*time.Second, func() bool {
		return nodeA.PolicyMismatchCount() >= 1 && nodeB.PolicyMismatchCount() >= 1 &&
			nodeA.PeerCount() == 0 && nodeB.PeerCount() == 0
	}, "peers differing in BootstrapDifficultyBits disconnect at MsgHello")
}
