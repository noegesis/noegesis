package p2p

import (
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func makeSeedChainWithProposer(t *testing.T, salt string) (*ledger.Chain, *ncrypto.KeyPair) {
	t.Helper()
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("reconnect-test", []byte(salt)))
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.DefaultEdgePolicy()
	schedule := ledger.DefaultTestnetSchedule()
	baseline := &evalvm.Brain{
		Name: "uniform-v4",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0}},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: 4, Values: make([]int32, 4)}},
		},
	}
	examProv := func(epoch uint64, futureBH ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		e := &evalvm.Exam{Name: "ex", Tokens: []uint32{0, 1, 2, 3, 1, 2}}
		return e, e, nil
	}
	ch, err := ledger.NewChain(schedule, policy, proposer, nil, baseline, examProv)
	if err != nil {
		t.Fatal(err)
	}
	return ch, proposer
}

// TestSynapseSelfHealingOutOfOrderBootAndSeedRestart verifies:
//  1. Out-of-order boot: Neuron B starts pointing at Neuron A BEFORE A binds its TCP port;
//     once A boots later, B automatically connects and syncs blocks without restart.
//  2. Mid-flight seed crash & restart: A closes its listener, reboots on the same port,
//     produces a new block, and B automatically reconnects and catches up bit-identically.
//  3. Incompatible genesis isolation: a wrong-genesis peer is blacklisted from reconnect spam.
func TestSynapseSelfHealingOutOfOrderBootAndSeedRestart(t *testing.T) {
	seedAddr := reserveFreeLoopbackAddr(t)

	chainA, propA := makeSeedChainWithProposer(t, "same-genesis")
	chainB, _ := makeSeedChainWithProposer(t, "same-genesis")

	// 1. Boot Neuron B FIRST while seedAddr is NOT listening yet!
	nodeB := NewPeerNode("neuron-B", chainB)
	if err := nodeB.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()
	nodeB.AddPersistentPeers([]string{seedAddr})
	nodeB.StartReconnectLoop(100*time.Millisecond, 400*time.Millisecond)

	// Confirm B is alive with 0 peers while A is still offline
	time.Sleep(150 * time.Millisecond)
	if nodeB.PeerCount() != 0 {
		t.Fatalf("expected 0 peers before seed A starts, got %d", nodeB.PeerCount())
	}

	// Now start Seed Neuron A on seedAddr and mine 2 blocks
	nodeA := NewPeerNode("neuron-A", chainA)
	if err := nodeA.Start(seedAddr); err != nil {
		t.Fatalf("start nodeA on %s: %v", seedAddr, err)
	}
	if _, err := nodeA.ProduceAndBroadcast(propA, 1770000001); err != nil {
		t.Fatalf("produce blk 1: %v", err)
	}
	if _, err := nodeA.ProduceAndBroadcast(propA, 1770000002); err != nil {
		t.Fatalf("produce blk 2: %v", err)
	}

	// Neuron B MUST automatically self-heal, connect to A, and sync to height #2!
	waitExamCond(t, 4*time.Second, func() bool {
		return nodeB.PeerCount() >= 1 && nodeB.Height() == 2
	}, "nodeB self-healed on out-of-order boot and synced to height #2")

	// 2. Crash/close Seed Neuron A completely -> verify B notices disconnect
	_ = nodeA.Close()
	waitExamCond(t, 3*time.Second, func() bool {
		return nodeB.PeerCount() == 0
	}, "nodeB detected seed A disconnect")

	// Reboot Seed Neuron A on the exact same address and produce Block #3
	nodeA2 := NewPeerNode("neuron-A-restarted", chainA)
	if err := nodeA2.Start(seedAddr); err != nil {
		t.Fatalf("restart nodeA2 on %s: %v", seedAddr, err)
	}
	defer nodeA2.Close()
	blk3, err := nodeA2.ProduceAndBroadcast(propA, 1770000003)
	if err != nil {
		t.Fatalf("produce blk 3: %v", err)
	}

	// Neuron B MUST automatically reconnect after A's restart and catch up to Block #3!
	waitExamCond(t, 4*time.Second, func() bool {
		return nodeB.PeerCount() >= 1 && nodeB.Height() == 3
	}, "nodeB auto-reconnected after seed restart and synced height #3")

	nodeB.chainMu.RLock()
	tipB := nodeB.Chain.Tip().Hash()
	nodeB.chainMu.RUnlock()
	if tipB != blk3.Hash() {
		t.Fatalf("tip mismatch after self-healing catch-up: got %s want %s", tipB.Short(), blk3.Hash().Short())
	}

	// 3. Incompatible genesis peer must be rejected and blacklisted from reconnect loop
	wrongChain, _ := makeSeedChainWithProposer(t, "different-genesis")
	wrongNode := NewPeerNode("wrong-net", wrongChain)
	if err := wrongNode.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer wrongNode.Close()

	nodeB.AddPersistentPeers([]string{wrongNode.Addr()})
	waitExamCond(t, 3*time.Second, func() bool {
		nodeB.peersMu.RLock()
		_, blacklisted := nodeB.incompatiblePeers[wrongNode.Addr()]
		nodeB.peersMu.RUnlock()
		return blacklisted && nodeB.RejectedPeers() >= 1
	}, "wrong-genesis peer rejected and blacklisted from reconnect spam")

	t.Logf("SYNAPSE SELF-HEALING VERIFIED: Out-of-order boot OK | Seed restart reconnect OK (h=#3, tip=%s) | Incompatible peer blacklisted OK",
		tipB.Short())
}
