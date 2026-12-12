package node

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
)

// TestR13_P0_1_DiskStoreAppendBlockEnforcesTipPlusOne verifies Round-13 P0 #1:
// DiskStore.AppendBlock rejects any out-of-order block (height != persistedTip+1)
// so concurrent or misordered writes can never corrupt blocks.log.
func TestR13_P0_1_DiskStoreAppendBlockEnforcesTipPlusOne(t *testing.T) {
	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dn.Close() })

	blks, err := dn.ProduceBlocks(2)
	if err != nil || len(blks) != 2 {
		t.Fatalf("ProduceBlocks(2): err=%v len=%d", err, len(blks))
	}
	// Duplicate height 2 must be rejected (expected 3).
	if err := dn.Disk.AppendBlock(blks[1]); err == nil || !strings.Contains(err.Error(), "out-of-order") {
		t.Fatalf("AppendBlock(duplicate height 2) = %v, want out-of-order error", err)
	}
	// Skipping height 3 (height 4) must be rejected (expected 3).
	gap := blks[1].Clone()
	gap.Header.Height = 4
	if err := dn.Disk.AppendBlock(gap); err == nil || !strings.Contains(err.Error(), "out-of-order") {
		t.Fatalf("AppendBlock(height 4 skipping 3) = %v, want out-of-order error", err)
	}
	// Fresh DiskStore pointed at the same dir must lazily recover lastHeight=2 and still reject height 1.
	ds2, err := OpenDiskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ds2.AppendBlock(blks[0]); err == nil || !strings.Contains(err.Error(), "out-of-order") {
		t.Fatalf("fresh DiskStore AppendBlock(height 1 when tip=2) = %v, want out-of-order error", err)
	}
}

// TestR13_P0_1_SaveBeforeAdvanceAndUnifiedSentinel verifies Round-13 P0 #1:
// When Disk.AppendBlock fails during commitWithQC or ProduceBlocks:
//   - in-memory Chain height does NOT advance (CometBFT save-before-advance);
//   - PeerNode.IsBFTHalted() is latched BEFORE node.mu is released;
//   - FatalError matches errors.Is(..., p2p.ErrFatalConsensusStop).
func TestR13_P0_1_SaveBeforeAdvanceAndUnifiedSentinel(t *testing.T) {
	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                dir,
		ValidatorSeed:          "r13-sba-v1",
		BFTCommitteeSeeds:      []string{"r13-sba-v1"},
		InitValidatorSignState: true,
		P2PAddr:                "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dn.Close() })

	blocksLog := filepath.Join(dir, blocksLogFile)
	if err := os.RemoveAll(blocksLog); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocksLog, 0o700); err != nil {
		t.Fatal(err)
	}

	fatalCh := dn.FatalCh()
	dn.Peer.NowFunc = func() time.Time { return time.Unix(dn.BaseTime+10, 0) }
	_, _ = dn.Peer.ProposeBFTBlockOverP2PForRound(0, dn.BaseTime+10, 3*time.Second)

	select {
	case <-fatalCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for FatalCh")
	}

	if h := dn.Chain.Height(); h != 0 {
		t.Fatalf("in-memory chain height advanced to %d despite AppendBlock failure (violates save-before-advance)", h)
	}
	if !errors.Is(dn.FatalError(), p2p.ErrFatalConsensusStop) {
		t.Fatalf("dn.FatalError() = %v, want errors.Is(..., p2p.ErrFatalConsensusStop)", dn.FatalError())
	}
	if !errors.Is(dn.Peer.FatalError(), p2p.ErrFatalConsensusStop) {
		t.Fatalf("dn.Peer.FatalError() = %v, want errors.Is(..., p2p.ErrFatalConsensusStop)", dn.Peer.FatalError())
	}
	if !dn.Peer.IsBFTHalted() {
		t.Fatal("expected PeerNode halted after persist failure")
	}
}

// TestR13_P0_1_ReceivedExamBundleDiskFailureTriggersFatal verifies Round-13 P0 #1:
// When persisting a received ExamBundle fails in peer.OnExamBundle, the error is
// NOT swallowed to stderr — it triggers unified p2p.ErrFatalConsensusStop and
// halts the node.
func TestR13_P0_1_ReceivedExamBundleDiskFailureTriggersFatal(t *testing.T) {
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

	// Replace <dir>/exams/epoch-0001.json with a directory so SaveExamBundle fails deterministically.
	examPath := filepath.Join(dir, examsSubDir, "epoch-0001.json")
	if err := os.MkdirAll(examPath, 0o700); err != nil {
		t.Fatalf("mkdir exam trap: %v", err)
	}

	bundle := &miner.RealityBundle{
		Epoch:      1,
		ExamRoot:   ncrypto.DomainHash("test/exam", []byte("ep1")),
		CanaryRoot: ncrypto.DomainHash("test/canary", []byte("ep1")),
		CanaryExam: &evalvm.Exam{Name: "c", Tokens: []uint32{1, 2, 3, 4}},
		FullExam:   &evalvm.Exam{Name: "f", Tokens: []uint32{1, 2, 3, 4, 5, 6, 7, 8}},
	}
	fatalCh := dn.FatalCh()
	dn.Peer.OnExamBundle(bundle)

	select {
	case <-fatalCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for FatalCh after received ExamBundle disk failure")
	}
	if !errors.Is(dn.FatalError(), p2p.ErrFatalConsensusStop) {
		t.Fatalf("dn.FatalError() = %v, want p2p.ErrFatalConsensusStop", dn.FatalError())
	}
	if !dn.Peer.IsBFTHalted() {
		t.Fatal("expected PeerNode halted after SaveExamBundle failure")
	}
}
