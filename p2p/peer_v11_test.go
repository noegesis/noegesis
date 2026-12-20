package p2p

import (
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func enable19(t *testing.T, p *PeerNode) *ncrypto.KeyPair {
	t.Helper()
	k, err := ncrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.EnableWireV11(PeerConfigV11{Identity: k, ClientVersion: CurrentClientVersion}); err != nil {
		t.Fatal(err)
	}
	return k
}

func start19(t *testing.T, p *PeerNode) {
	t.Helper()
	p.allowLoopbackPEXForTest = true
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
}

func pending19(p *PeerNode) int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return len(p.transport.pending)
}

func wait19(t *testing.T, desc string, f func() bool) {
	t.Helper()
	waitExamCond(t, 5*time.Second, f, desc)
}

func TestV11_19_MutualDialConvergence(t *testing.T) {
	var times []time.Duration
	left, right := newUpgradeTestChain(t), newUpgradeTestChain(t)
	for i := 0; i < 50; i++ {
		a := NewPeerNode("a", left)
		b := NewPeerNode("b", right)
		enable19(t, a)
		enable19(t, b)
		start19(t, a)
		start19(t, b)
		a.AddPersistentPeers([]string{b.Addr()})
		b.AddPersistentPeers([]string{a.Addr()})
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, p := range []*PeerNode{a, b} {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; p.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond) }()
		}
		now := time.Now()
		close(start)
		wg.Wait()
		// Check both endpoints of the same TCP stream. Two half-closed sockets
		// temporarily left by crossed dials must never qualify as convergence.
		var stable *peerConn
		for {
			x, y := a.connectedPeers(nil), b.connectedPeers(nil)
			if len(x) == 1 && len(y) == 1 && x[0].conn.LocalAddr().String() == y[0].conn.RemoteAddr().String() && x[0].conn.RemoteAddr().String() == y[0].conn.LocalAddr().String() {
				if stable == x[0] {
					break
				}
				stable = x[0]
			} else {
				stable = nil
			}
			if time.Since(now) > 5*time.Second {
				t.Fatalf("round %d did not converge: %d/%d", i, len(x), len(y))
			}
			time.Sleep(5 * time.Millisecond)
		}
		times = append(times, time.Since(now))
		a.Close()
		b.Close()
	}
	slices.Sort(times)
	t.Logf("50 simultaneous dials: median=%v max=%v", (times[24]+times[25])/2, times[49])
}

func TestV11_19_Enable(t *testing.T) {
	p := NewPeerNode("late", newUpgradeTestChain(t))
	defer p.Close()
	if p.EnableWireV11(PeerConfigV11{}) == nil {
		t.Fatal("accepted nil identity")
	}
	k := p2pKey(t, "identity")
	cfg := PeerConfigV11{Identity: k}
	if p.EnableWireV11(PeerConfigV11{Identity: k, ClientVersion: strings.Repeat("x", MaxHandshakeFrameBytes)}) == nil {
		t.Fatal("oversized local hello accepted")
	}
	bad := *k
	bad.PublicKey = p2pKey(t, "other").PublicKey
	if p.EnableWireV11(PeerConfigV11{Identity: &bad}) == nil {
		t.Fatal("accepted mismatched key")
	}
	start19(t, p)
	if p.EnableWireV11(cfg) == nil {
		t.Fatal("enabled after listen")
	}
	q := NewPeerNode("dial", newUpgradeTestChain(t))
	defer q.Close()
	_ = q.Connect(p.Addr())
	if q.EnableWireV11(cfg) == nil {
		t.Fatal("enabled after Connect")
	}
	r := NewPeerNode("loop", newUpgradeTestChain(t))
	defer r.Close()
	r.StartReconnectLoop(time.Second, time.Second)
	if r.EnableWireV11(cfg) == nil {
		t.Fatal("enabled after reconnect loop")
	}
}

func TestV11_19_R18_AttachConnAfterCloseRejected(t *testing.T) {
	p := NewPeerNode("closed", newUpgradeTestChain(t))
	enable19(t, p)
	p.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if attached, dup := p.attachConnStatus(a, "93.184.216.34:19090", false); attached || dup || p.activeConnCount() != 0 || pending19(p) != 0 || p.addrBook.Has("93.184.216.34:19090") {
		t.Fatal("post-close attachment mutated node")
	}
}

func TestV11_19_R18_AttachConnRacingCloseNeverLeaksOrPanics(t *testing.T) {
	chain := newUpgradeTestChain(t)
	key := p2pKey(t, "close-race")
	for i := 0; i < 80; i++ {
		p := NewPeerNode("race", chain)
		if err := p.EnableWireV11(PeerConfigV11{Identity: key}); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for j := 0; j < 6; j++ {
			a, b := net.Pipe()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer b.Close()
				<-start
				if !p.attachConn(a, "", j%2 == 0) {
					a.Close()
					return
				}
				<-p.closed
			}()
		}
		close(start)
		p.Close()
		wg.Wait()
		if p.activeConnCount() != 0 || pending19(p) != 0 || p.nextConnID != 0 {
			t.Fatalf("iteration %d: leaked connection", i)
		}
	}
}

// A second listener reaches the same identity through a distinct IP:port, so
// the ordinary outbound address deduplicator cannot decide the result.
func alias19(t *testing.T, p *PeerNode) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if !p.attachConn(c, "", true) {
				c.Close()
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()
	return ln.Addr().String(), accepted
}

func TestV11_19_DuplicateIdentity(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(map[bool]string{true: "reverse", false: "forward"}[reverse], func(t *testing.T) {
			chain, prop, alloc, _ := buildLargeValidHistory(t, 3, 1)
			a := NewPeerNode("sync", cloneHistoryChain(t, prop, alloc, nil))
			b := NewPeerNode("source", chain)
			first, second := p2pKey(t, "dup1"), p2pKey(t, "dup2")
			if reverse {
				first, second = second, first
			}
			for p, k := range map[*PeerNode]*ncrypto.KeyPair{a: first, b: second} {
				if err := p.EnableWireV11(PeerConfigV11{Identity: k}); err != nil {
					t.Fatal(err)
				}
			}
			held, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			a.onBlockDecodedForTest = func(h uint64) {
				if h == 1 {
					select {
					case <-held:
					default:
						close(held)
					}
					<-release
				}
			}
			start19(t, a)
			start19(t, b)
			if err := a.Connect(b.Addr()); err != nil {
				t.Fatal(err)
			}
			select {
			case <-held:
			case <-time.After(5 * time.Second):
				t.Fatal("no sync")
			}
			oldA, oldB := a.connectedPeers(nil)[0], b.connectedPeers(nil)[0]
			check := func() {
				wait19(t, "duplicate decisions", func() bool { return pending19(a) == 0 && pending19(b) == 0 })
				for p, orig := range map[*PeerNode]*peerConn{a: oldA, b: oldB} {
					p.peersMu.RLock()
					_, still := p.peers[orig]
					ok := still && len(p.peers) == 1 && p.nextConnID == orig.connID && orig.score == 0
					p.peersMu.RUnlock()
					if !ok {
						t.Fatal("replaced or penalized original connection")
					}
				}
			}
			for range 2 {
				alias, accepted := alias19(t, b)
				if err := a.Connect(alias); err != nil {
					t.Fatal(err)
				}
				select {
				case <-accepted:
				case <-time.After(time.Second):
					t.Fatal("no alias connection")
				}
				check()
			}
			if err := b.Connect(a.Addr()); err != nil {
				t.Fatal(err)
			}
			check()
			unblock()
			wait19(t, "original sync finished", func() bool { return a.Height() == 3 })
			check()
		})
	}
}

func TestV11_19_SelfAlias(t *testing.T) {
	p := NewPeerNode("self", newUpgradeTestChain(t))
	enable19(t, p)
	p.BanThreshold = 1
	start19(t, p)
	alias, accepted := alias19(t, p)
	if err := p.Connect(alias); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("no alias dial")
	}
	wait19(t, "authenticated self", func() bool { return pending19(p) == 0 })
	if p.PeerCount() != 0 || p.BannedCount() != 0 || p.Connect(alias) == nil {
		t.Fatal("self not remembered or penalized")
	}
	p.AddPersistentPeers([]string{alias})
	p.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond)
	select {
	case <-accepted:
		t.Fatal("persistent/PEX redialed self")
	case <-time.After(200 * time.Millisecond):
	}
	p.peersMu.Lock()
	delete(p.persistentPeers, alias)
	p.peersMu.Unlock()
	select {
	case <-accepted:
		t.Fatal("PEX redialed self")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestV11_19_PendingAdmission(t *testing.T) {
	for _, byIP := range []bool{true, false} {
		p := NewPeerNode("limited", newUpgradeTestChain(t))
		enable19(t, p)
		p.HandshakeTimeout = 1500 * time.Millisecond
		p.MaxInboundPeers, p.MaxConnsPerIP = 4, 2
		if !byIP {
			p.MaxInboundPeers, p.MaxConnsPerIP = 2, 4
		}
		start19(t, p)
		half, err := net.Dial("tcp", p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer half.Close()
		wait19(t, "reserved handshake", func() bool { return pending19(p) == 1 })
		if p.activeConnCount() != 0 {
			t.Fatal("registered half-open connection")
		}
		q := NewPeerNode("honest", newUpgradeTestChain(t))
		enable19(t, q)
		start19(t, q)
		if err := q.Connect(p.Addr()); err != nil {
			t.Fatal(err)
		}
		wait19(t, "other accept not blocked", func() bool { return p.handshakesCompleteCount() == 1 && q.handshakesCompleteCount() == 1 })
		extra, err := net.Dial("tcp", p.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer extra.Close()
		wait19(t, "half-open counted", func() bool { return p.RejectedPeers() == 1 })
		if pending19(p) != 1 {
			t.Fatal("incorrect reservation")
		}
		hash := ncrypto.DomainHash("test", []byte("partial"))
		bundle := makeTestRealityBundle(t, 1, hash, "partial")
		p.BroadcastExamBundle(bundle, nil)
		wait19(t, "broadcast at limit", func() bool { _, ok := q.GetExamBundle(1, hash); return ok })
		if pending19(p) != 1 {
			t.Fatal("broadcast waited for timeout")
		}
		wait19(t, "timeout freed admission", func() bool { return pending19(p) == 0 })
		r := NewPeerNode("next", newUpgradeTestChain(t))
		enable19(t, r)
		start19(t, r)
		if err := r.Connect(p.Addr()); err != nil {
			t.Fatal(err)
		}
		wait19(t, "released slot reused", func() bool { return p.PeerCount() == 2 })
		r.Close()
		q.Close()
		p.Close()
	}
}

func TestV11_19_MixedVersions(t *testing.T) {
	for _, outbound := range []bool{false, true} {
		p := NewPeerNode("secure", newUpgradeTestChain(t))
		enable19(t, p)
		q := NewPeerNode("legacy", newUpgradeTestChain(t))
		p.BanThreshold = 1
		q.BanThreshold = 1
		start19(t, p)
		start19(t, q)
		src, dst := p, q
		if !outbound {
			src, dst = q, p
		}
		if err := src.Connect(dst.Addr()); err != nil {
			t.Fatal(err)
		}
		wait19(t, "version rejection", func() bool {
			return p.RejectedPeers() == 1 && pending19(p) == 0 && p.activeConnCount() == 0 && q.activeConnCount() == 0
		})
		if p.BannedCount() != 0 || q.BannedCount() != 0 {
			t.Fatal("mixed version penalized")
		}
		p.peersMu.RLock()
		_, bad := p.incompatiblePeers[q.Addr()]
		p.peersMu.RUnlock()
		if bad != outbound {
			t.Fatal("wrong incompatible address accounting")
		}
	}
}
