package p2p

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func auditR16EPair(t *testing.T) (*PeerNode, *PeerNode, string) {
	t.Helper()
	a := NewPeerNode("r16e-a", newUpgradeTestChain(t))
	b := NewPeerNode("r16e-b", newUpgradeTestChain(t))
	path := filepath.Join(t.TempDir(), "peers.dat")
	if err := a.SetPeersFilePath(path); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*PeerNode{a, b} {
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { go b.Close() })
	if err := a.Connect(b.ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	dl := time.Now().Add(3 * time.Second)
	for a.PeerCount() == 0 || b.PeerCount() == 0 {
		if time.Now().After(dl) {
			t.Fatal("no peers")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return a, b, path
}

func auditR16EDone(f func()) bool {
	ch := make(chan struct{})
	go func() { f(); close(ch) }()
	select {
	case <-ch:
		return true
	case <-time.After(4 * time.Second):
		return false
	}
}

// After a fatal consensus stop, Close() must still tear down peer connections,
// join wg goroutines and flush peers.dat.
func TestAuditR16E_CloseAfterFatalStopStillShutsDown(t *testing.T) {
	a, b, path := auditR16EPair(t)
	a.peersMu.Lock()
	a.addrBook.Add("93.184.216.34:19090", "ipv4:93.184.0.0/16")
	a.peersMu.Unlock()
	a.TriggerFatalConsensusStop(errors.New("boom"))
	if !auditR16EDone(func() { _ = a.Close() }) {
		t.Fatal("Close deadlocked after fatal stop")
	}
	if n := a.PeerCount(); n != 0 {
		t.Errorf("Close() returned after fatal stop but %d peer conns still registered (wg not joined)", n)
	}
	chk := newPEXAddrBook("chk")
	if err := chk.Load(path); err != nil || !chk.Has("93.184.216.34:19090") {
		t.Errorf("peers.dat not flushed by Close() after fatal stop: err=%v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if n := b.PeerCount(); n != 0 {
		t.Errorf("remote still sees %d live connection(s) 500ms after fatal stop + Close()", n)
	}
}

// A wg-tracked goroutine (peer read loop / gossip loop) that hits a fatal error
// while Close() is already in wg.Wait() must not deadlock shutdown.
func TestAuditR16E_FatalStopFromTrackedGoroutineDuringClose(t *testing.T) {
	a, _, _ := auditR16EPair(t)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		<-a.closed
		time.Sleep(50 * time.Millisecond) // e.g. in-flight CommitBFTBlock whose AppendBlock fails
		a.TriggerFatalConsensusStop(errors.New("disk failure during shutdown"))
	}()
	if !auditR16EDone(func() { _ = a.Close() }) {
		t.Fatal("DEADLOCK: Close() waits on wg inside closeOnce while tracked goroutine blocks on closeOnce in triggerFatalConsensusStop")
	}
}

// BFT timer goroutine (not wg-tracked) fatal-stops and its callback calls Close synchronously.
func TestAuditR16E_FatalCallbackCallsCloseFromTimer(t *testing.T) {
	a, b, _ := auditR16EPair(t)
	a.OnFatalConsensusError = func(error) { _ = a.Close() }
	if !auditR16EDone(func() { a.TriggerFatalConsensusStop(errors.New("boom")) }) {
		t.Fatal("deadlock")
	}
	time.Sleep(300 * time.Millisecond)
	if b.PeerCount() != 0 {
		t.Errorf("Close() from fatal callback was a no-op: remote still connected")
	}
}

// OnPeersSaveError callback re-entering Close() once.
func TestAuditR16E_SaveErrorCallbackReentrantClose(t *testing.T) {
	a, _, _ := auditR16EPair(t)
	blk := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blk, nil, 0o600)
	a.peersMu.Lock()
	a.peersFilePath = filepath.Join(blk, "x", "peers.dat")
	var once atomic.Bool
	a.OnPeersSaveError = func(error) {
		if once.CompareAndSwap(false, true) {
			_ = a.Close()
		}
	}
	a.peersMu.Unlock()
	if !auditR16EDone(func() { _ = a.Close() }) {
		t.Fatal("DEADLOCK: re-entrant Close() from OnPeersSaveError")
	}
}

// Concurrent Close: no temp file may appear after any Close returned; no race.
func TestAuditR16E_ConcurrentCloseNoLateWrites(t *testing.T) {
	late := 0
	for i := 0; i < 60; i++ {
		dir := t.TempDir()
		n := NewPeerNode("r16e-cc", newUpgradeTestChain(t))
		if err := n.SetPeersFilePath(filepath.Join(dir, "peers.dat")); err != nil {
			t.Fatal(err)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var bad atomic.Int32
		var removeOnce sync.Once
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = n.Close()
				// First caller to return from Close() now owns the directory,
				// matching t.TempDir cleanup (guarded by removeOnce so the 4
				// test goroutines do not race os.RemoveAll against each other
				// with ERROR_SHARING_VIOLATION on Windows).
				removeOnce.Do(func() {
					if err := os.RemoveAll(dir); err != nil {
						bad.Add(1)
					}
				})
			}()
		}
		wg.Wait()
		if _, err := os.Stat(dir); err == nil || bad.Load() > 0 {
			late++
		}
	}
	if late > 0 {
		t.Errorf("%d/60 iterations: peers.dat write happened after a Close() had returned", late)
	}
}

var _ net.Conn
