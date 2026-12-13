package p2p

import (
	"net"
	"sync"
	"testing"
)

// TestR18_AttachConnAfterCloseRejected verifies that attachConnStatus refuses
// to register a connection or mutate addrBook once PeerNode.Close() has closed
// p.closed (Round-18 Section 5.2). Removing the p.closed check inside peersMu
// allows post-close registration and turns this test red.
func TestR18_AttachConnAfterCloseRejected(t *testing.T) {
	p := NewPeerNode("r18-closed", newUpgradeTestChain(t))
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	attached, dup := p.attachConnStatus(a, "93.184.216.34:19090", false)
	if attached || dup {
		t.Fatalf("attachConnStatus after Close() returned attached=%v dup=%v, want false/false", attached, dup)
	}
	p.peersMu.RLock()
	nPeers := len(p.peers)
	hasAddr := p.addrBook.Has("93.184.216.34:19090")
	p.peersMu.RUnlock()
	if nPeers != 0 || hasAddr {
		t.Fatalf("post-close attach mutated state: peers=%d addrBookHas=%v", nPeers, hasAddr)
	}
}

// TestR18_AttachConnRacingCloseNeverLeaksOrPanics races concurrent inbound and
// outbound attachConnStatus calls against PeerNode.Close() under -race to verify
// zero WaitGroup reuse panics and zero leaked peer registrations after Close().
func TestR18_AttachConnRacingCloseNeverLeaksOrPanics(t *testing.T) {
	baseChain := newUpgradeTestChain(t)
	for iter := 0; iter < 80; iter++ {
		p := NewPeerNode("r18-race-close", baseChain)
		start := make(chan struct{})
		var wg sync.WaitGroup
		const workers = 6
		remotes := make([]net.Conn, 0, workers)
		var remMu sync.Mutex
		for i := 0; i < workers; i++ {
			inbound := i%2 == 0
			wg.Add(1)
			go func() {
				defer wg.Done()
				a, b := net.Pipe()
				remMu.Lock()
				remotes = append(remotes, b)
				remMu.Unlock()
				<-start
				if attached, _ := p.attachConnStatus(a, "", inbound); !attached {
					_ = a.Close()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = p.Close()
		}()
		close(start)
		wg.Wait()
		for _, r := range remotes {
			_ = r.Close()
		}
		p.peersMu.RLock()
		leaked := len(p.peers)
		p.peersMu.RUnlock()
		if leaked != 0 {
			t.Fatalf("iter %d: %d peer(s) still registered after Close()", iter, leaked)
		}
	}
}
