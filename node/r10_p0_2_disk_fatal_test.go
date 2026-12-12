package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestR10_P0_2_DiskAppendBlockFailureTriggersFatalConsensusStop verifies
// Round-10 P0 #2: when node.Disk.AppendBlock(blk) fails inside peer.OnBlockApplied,
// the error is NOT swallowed — it triggers TriggerFatalConsensusStop, sets
// FatalError(), closes FatalCh(), and halts the BFT consensus engine.
func TestR10_P0_2_DiskAppendBlockFailureTriggersFatalConsensusStop(t *testing.T) {
	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                dir,
		ValidatorSeed:          "r10-disk-fatal-v1",
		BFTCommitteeSeeds:      []string{"r10-disk-fatal-v1"},
		InitValidatorSignState: true,
		P2PAddr:                "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dn.Close() })

	// Replace <dir>/blocks.log with a directory so os.OpenFile(O_APPEND|O_WRONLY)
	// deterministically fails with EISDIR on every platform (including root CI).
	blocksLog := filepath.Join(dir, blocksLogFile)
	if err := os.RemoveAll(blocksLog); err != nil {
		t.Fatalf("remove blocks.log: %v", err)
	}
	if err := os.Mkdir(blocksLog, 0o700); err != nil {
		t.Fatalf("mkdir blocks.log trap: %v", err)
	}

	fatalCh := dn.FatalCh()
	// Produce height 1 over the live BFT PeerNode path so commitWithQC ->
	// peer.OnBlockApplied -> node.Disk.AppendBlock(blk) runs end-to-end.
	dn.Peer.NowFunc = func() time.Time { return time.Unix(dn.BaseTime+10, 0) }
	_, _ = dn.Peer.ProposeBFTBlockOverP2PForRound(0, dn.BaseTime+10, 3*time.Second)

	select {
	case <-fatalCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for FatalCh to close after Disk.AppendBlock failure")
	}

	ferr := dn.FatalError()
	if ferr == nil {
		t.Fatal("expected non-nil FatalError after Disk.AppendBlock failure")
	}
	if !strings.Contains(ferr.Error(), "AppendBlock") {
		t.Fatalf("expected FatalError to reference AppendBlock, got: %v", ferr)
	}
	if !dn.Peer.IsBFTHalted() {
		t.Fatal("expected PeerNode BFT engine to be halted after Disk.AppendBlock failure")
	}
}

// TestR10_P0_2_ProduceBlocksDiskFailureTriggersFatalAndSkipsBroadcast verifies
// Round-11 P0 #2: when Disk.AppendBlock fails inside DevnetNode.ProduceBlocks,
// it records FatalError before releasing node.mu, closes FatalCh, halts BFT,
// and does NOT broadcast the unpersisted block to connected peers.
func TestR10_P0_2_ProduceBlocksDiskFailureTriggersFatalAndSkipsBroadcast(t *testing.T) {
	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dn.Close() })

	// Connect a follower peer to verify the failed block is NOT broadcast.
	follower, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig follower: %v", err)
	}
	t.Cleanup(func() { _ = follower.Close() })
	if err := follower.Peer.Connect(dn.Peer.Addr()); err != nil {
		t.Fatalf("connect follower: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (dn.PeerCount() == 0 || follower.PeerCount() == 0) {
		time.Sleep(20 * time.Millisecond)
	}
	if dn.PeerCount() == 0 || follower.PeerCount() == 0 {
		t.Fatalf("peers did not connect: dn=%d follower=%d", dn.PeerCount(), follower.PeerCount())
	}

	// Replace blocks.log with a directory so AppendBlock fails deterministically.
	blocksLog := filepath.Join(dir, blocksLogFile)
	if err := os.RemoveAll(blocksLog); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocksLog, 0o700); err != nil {
		t.Fatal(err)
	}

	fatalCh := dn.FatalCh()
	_, prodErr := dn.ProduceBlocks(1)
	if prodErr == nil {
		t.Fatal("expected ProduceBlocks to return disk persistence error")
	}
	select {
	case <-fatalCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected FatalCh to close on ProduceBlocks disk AppendBlock failure")
	}
	if dn.FatalError() == nil || !strings.Contains(dn.FatalError().Error(), "AppendBlock") {
		t.Fatalf("expected FatalError referencing AppendBlock, got %v", dn.FatalError())
	}
	if !dn.Peer.IsBFTHalted() {
		t.Fatal("expected PeerNode BFT engine halted after ProduceBlocks disk failure")
	}
	time.Sleep(250 * time.Millisecond)
	if h := follower.Chain.Height(); h != 0 {
		t.Fatalf("follower received broadcast of unpersisted block: height=%d, want 0", h)
	}
}
