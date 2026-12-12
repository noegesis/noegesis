package node

import (
	"github.com/noegesis/noegesis/ledger"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real path: BFT commit AppendBlock failure -> fatal stop -> node.Close().
// Close() must disconnect peers and flush peers.dat.
func TestAuditR16E_RealDiskFatalThenCloseDisconnectsPeers(t *testing.T) {
	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet, DataDir: dir, ValidatorSeed: "r16e-v1",
		BFTCommitteeSeeds: []string{"r16e-v1"}, InitValidatorSignState: true, P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	obs, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet, DataDir: t.TempDir(),
		BFTCommitteeSeeds: []string{"r16e-v1"}, P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = obs.Close() })
	if err := obs.Peer.Connect(dn.Peer.Addr()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300 && dn.PeerCount() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if dn.PeerCount() == 0 {
		t.Fatal("not connected")
	}
	log := filepath.Join(dir, blocksLogFile)
	_ = os.RemoveAll(log)
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	fatalCh := dn.FatalCh()
	dn.Peer.NowFunc = func() time.Time { return time.Unix(dn.BaseTime+10, 0) }
	_, _ = dn.Peer.ProposeBFTBlockOverP2PForRound(0, dn.BaseTime+10, 3*time.Second)
	select {
	case <-fatalCh:
	case <-time.After(5 * time.Second):
		t.Fatal("no fatal")
	}
	t.Logf("peers at fatal time: %d", dn.PeerCount())
	done := make(chan struct{})
	go func() { _ = dn.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung")
	}
	if n := dn.PeerCount(); n != 0 {
		t.Errorf("after fatal + dn.Close(): %d peer connection(s) still open", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "peers.dat")); err != nil {
		t.Errorf("peers.dat not flushed: %v", err)
	}
}

// Real path: node is shut down (SIGTERM-style dn.Close) while its peer read loop
// is applying a synced block whose AppendBlock fails (disk full / unlinked dir).
func TestAuditR16E_ShutdownWhileSyncedBlockPersistFailsDeadlocks(t *testing.T) {
	src, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, DataDir: t.TempDir(), P2PAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.ProduceBlocks(2); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, DataDir: dir, P2PAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, blocksLogFile)
	_ = os.RemoveAll(log)
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 8)
	real := dn.Peer.OnPersistBlockLocked
	dn.Peer.OnPersistBlockLocked = func(b *ledger.Block) error {
		entered <- struct{}{}
		time.Sleep(300 * time.Millisecond) // slow failing disk
		return real(b)
	}
	if err := dn.Peer.Connect(src.Peer.Addr()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no block synced")
	}
	done := make(chan struct{})
	go func() { _ = dn.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("DEADLOCK: dn.Close() never returned")
	}
}
