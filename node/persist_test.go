package node

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiskPersistenceCrashRestartRecovery(t *testing.T) {
	dir := t.TempDir()

	// 1. Boot Node 1 with DataDir and a fixed deterministic BaseTime so the
	// post-cutoff exam slice is 100% reproducible across every CI run and OS.
	n1, err := NewDevnetNodeWithConfig(Config{NodeID: "persist-1", DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	n1.BaseTime = 1770000000
	if _, err := n1.TrainAndRunEpoch("Alice", "unigram", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := n1.TrainAndRunEpoch("Carol", "bigram", ""); err != nil {
		t.Fatal(err)
	}

	wantHeight := n1.Chain.Height()
	wantTip := n1.Chain.Tip().Hash()
	wantState := n1.Chain.Tip().Header.StateRoot
	wantGen := len(n1.Lineage) - 1
	wantArch := n1.Chain.ActiveEpoch.Baseline.ArchHash()
	wantWRoot := n1.Chain.ActiveEpoch.Baseline.WeightRoot()
	wantMinted := n1.Chain.Ledger.TotalMinted
	_ = n1.Close()

	// Verify blocks.log and exported open-source .noe files exist on disk
	if _, err := os.Stat(filepath.Join(dir, blocksLogFile)); err != nil {
		t.Fatalf("expected persisted blocks.log on disk: %v", err)
	}
	brains, err := os.ReadDir(filepath.Join(dir, brainsSubDir))
	if err != nil || len(brains) < 3 {
		t.Fatalf("expected >= 3 exported .noe brain files on disk, got %d (err=%v)", len(brains), err)
	}

	// 2. Cold restart Node 2 on the SAME DataDir -> replays blocks.log from Genesis!
	n2, err := NewDevnetNodeWithConfig(Config{NodeID: "persist-2", DataDir: dir})
	if err != nil {
		t.Fatalf("cold restart replay failed: %v", err)
	}
	defer n2.Close()

	if n2.Chain.Height() != wantHeight || n2.Chain.Tip().Hash() != wantTip {
		t.Fatalf("restarted chain tip mismatch: h=%d/%d tip=%s/%s",
			n2.Chain.Height(), wantHeight, n2.Chain.Tip().Hash().Short(), wantTip.Short())
	}
	if n2.Chain.Tip().Header.StateRoot != wantState {
		t.Fatalf("restarted StateRoot mismatch")
	}
	if len(n2.Lineage)-1 != wantGen {
		t.Fatalf("restarted Generation mismatch: got %d, want %d", len(n2.Lineage)-1, wantGen)
	}
	if n2.Chain.ActiveEpoch.Baseline.ArchHash() != wantArch || n2.Chain.ActiveEpoch.Baseline.WeightRoot() != wantWRoot {
		t.Fatalf("restarted baseline brain hashes mismatch")
	}
	if n2.Chain.Ledger.TotalMinted != wantMinted {
		t.Fatalf("restarted TotalMinted mismatch: got %d, want %d", n2.Chain.Ledger.TotalMinted, wantMinted)
	}
	if err := n2.Chain.VerifyChain(); err != nil {
		t.Fatalf("restarted VerifyChain failed: %v", err)
	}

	t.Logf("DISK PERSISTENCE RECOVERY VERIFIED: Replayed Height=#%d Gen=#%d StateRoot=%s ExportedNOE=%d files",
		wantHeight, wantGen, wantState.Short(), len(brains))
}

func TestTwoNodePersistentP2PCluster(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	// Boot Seed Node A with disk persistence + TCP P2P listener
	nodeA, err := NewDevnetNodeWithConfig(Config{
		NodeID:  "seed-A",
		DataDir: dirA,
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()

	// Boot Peer Node B connecting directly to Node A over localhost TCP
	nodeB, err := NewDevnetNodeWithConfig(Config{
		NodeID:  "peer-B",
		DataDir: dirB,
		P2PAddr: "127.0.0.1:0",
		Peers:   []string{nodeA.P2PAddr()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	// Evolve a full 10-block epoch on Node A -> must gossip & persist on Node B!
	if _, err := nodeA.TrainAndRunEpoch("Alice", "unigram", ""); err != nil {
		t.Fatal(err)
	}

	targetH := nodeA.Chain.Height()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		nodeB.mu.RLock()
		hB := nodeB.Chain.Height()
		genB := len(nodeB.Lineage) - 1
		nodeB.mu.RUnlock()
		if hB >= targetH && genB >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	nodeA.mu.RLock()
	tipA := nodeA.Chain.Tip()
	genA := len(nodeA.Lineage) - 1
	nodeA.mu.RUnlock()

	nodeB.mu.RLock()
	tipB := nodeB.Chain.Tip()
	genB := len(nodeB.Lineage) - 1
	verErr := nodeB.Chain.VerifyChain()
	nodeB.mu.RUnlock()

	if tipB.Hash() != tipA.Hash() || tipB.Header.StateRoot != tipA.Header.StateRoot {
		t.Fatalf("Node B did not sync bit-identical tip from Node A: A(h=%d,%s) vs B(h=%d,%s)",
			tipA.Header.Height, tipA.Hash().Short(), tipB.Header.Height, tipB.Hash().Short())
	}
	if genB != genA || genB < 1 {
		t.Fatalf("expected Node B to ratchet to Gen %d, got %d", genA, genB)
	}
	if verErr != nil {
		t.Fatalf("Node B VerifyChain failed: %v", verErr)
	}

	// Verify Node B also persisted all 10 gossiped blocks to dirB/blocks.log
	loadedB, err := nodeB.Disk.LoadBlocks()
	if err != nil || uint64(len(loadedB)) != targetH {
		t.Fatalf("expected %d persisted blocks on Node B disk, got %d (err=%v)", targetH, len(loadedB), err)
	}

	t.Logf("2-NODE PERSISTENT P2P VERIFIED: Height=#%d Gen=#%d StateRoot=%s Peers=%d DiskBlocksB=%d",
		targetH, genB, tipB.Header.StateRoot.Short(), nodeB.PeerCount(), len(loadedB))
}
