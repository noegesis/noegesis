package p2p

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPEXThreeNodeAutoMeshDiscovery(t *testing.T) {
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)
	chainC := newUpgradeTestChain(t)

	seedA := NewPeerNode("seed-A", chainA)
	nodeB := NewPeerNode("node-B", chainB)
	nodeC := NewPeerNode("node-C", chainC)
	for _, n := range []*PeerNode{seedA, nodeB, nodeC} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", n.ID, err)
		}
		defer n.Close()
	}

	// B dials ONLY Seed A
	if err := nodeB.Connect(seedA.Addr()); err != nil {
		t.Fatalf("B connect A: %v", err)
	}
	// Wait until Seed A learns B's ListenAddr via Hello
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		found := false
		for _, a := range seedA.KnownPeers() {
			if a == nodeB.Addr() {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// C dials ONLY Seed A -> PEX must deliver B's address so C auto-dials B!
	if err := nodeC.Connect(seedA.Addr()); err != nil {
		t.Fatalf("C connect A: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cKnown := nodeC.KnownPeers()
		hasB := false
		for _, a := range cKnown {
			if a == nodeB.Addr() {
				hasB = true
				break
			}
		}
		if hasB && nodeC.PeerCount() == 2 && nodeB.PeerCount() == 2 && seedA.PeerCount() == 2 {
			// Hold briefly to verify no lingering duplicate connection appears after PEX settles.
			time.Sleep(150 * time.Millisecond)
			if nodeC.PeerCount() != 2 || nodeB.PeerCount() != 2 || seedA.PeerCount() != 2 {
				t.Fatalf("duplicate peer connection after PEX mesh: A=%d B=%d C=%d (want 2 each)",
					seedA.PeerCount(), nodeB.PeerCount(), nodeC.PeerCount())
			}
			t.Logf("PEX AUTO-MESH VERIFIED: C learned B (%s) via Seed A (%s) and auto-connected (A=%d, B=%d, C=%d)",
				nodeB.Addr(), seedA.Addr(), seedA.PeerCount(), nodeB.PeerCount(), nodeC.PeerCount())
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("PEX failed to auto-mesh C<->B: C known=%v C peers=%d B peers=%d",
		nodeC.KnownPeers(), nodeC.PeerCount(), nodeB.PeerCount())
}

func TestPEXAntiPoisoningValidation(t *testing.T) {
	badAddrs := []string{
		"",
		"not-a-host-port",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"0.0.0.0:9090",
		"[::]:9090",
		strings.Repeat("a", 130) + ":9090",
	}
	for _, bad := range badAddrs {
		if got, ok := ValidatePeerAddr(bad); ok {
			t.Fatalf("expected invalid peer addr %q to be rejected, got %q", bad, got)
		}
	}
	if norm, ok := ValidatePeerAddr(" 127.0.0.1:9090 "); !ok || norm != "127.0.0.1:9090" {
		t.Fatalf("expected valid addr, got %q ok=%v", norm, ok)
	}
}

type stubResolver struct {
	records map[string][]string
}

func (r stubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	ips, ok := r.records[host]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	return ips, nil
}

func TestResolveDNSSeedsAndFallback(t *testing.T) {
	res := stubResolver{
		records: map[string][]string{
			"seed1.noegesis.com": {"203.0.113.10", "203.0.113.11"},
			"seed2.noegesis.com": {"203.0.113.11", "0.0.0.0"}, // duplicate + unspecified wildcard
		},
	}
	addrs := ResolveDNSSeeds(context.Background(), res, []string{
		"seed1.noegesis.com",
		"seed2.noegesis.com:9091",
		"offline.noegesis.com", // must be skipped gracefully
		"198.51.100.7:9090",    // direct IP literal
		fmt.Sprintf("bad:0"),   // invalid port
	}, 9090)

	want := []string{
		"198.51.100.7:9090",
		"203.0.113.10:9090",
		"203.0.113.11:9090",
		"203.0.113.11:9091",
	}
	if len(addrs) != len(want) {
		t.Fatalf("resolved %v, want %v", addrs, want)
	}
	for i := range want {
		if addrs[i] != want[i] {
			t.Fatalf("idx %d: got %s, want %s", i, addrs[i], want[i])
		}
	}
}

func TestAdvertiseAddrOverrideForWildcardAndNAT(t *testing.T) {
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)
	chainC := newUpgradeTestChain(t)

	seedA := NewPeerNode("seed-A", chainA)
	nodeB := NewPeerNode("nat-node-B", chainB)
	nodeC := NewPeerNode("host-node-C", chainC)
	seedA.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	nodeB.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	nodeC.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	// Valid IP-literal AdvertiseAddr is accepted directly into PEX.
	nodeB.AdvertiseAddr = "203.0.113.42:9090"
	// Hostname AdvertiseAddr MUST NOT enter PEX as a hostname; its port binds to
	// the observed TCP remote IP (127.0.0.1:9091) to prevent wildcard-DNS bucket bypass.
	nodeC.AdvertiseAddr = "peer-c.example.com:9091"

	if err := seedA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer seedA.Close()
	if err := nodeB.Start("0.0.0.0:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()
	if err := nodeC.Start("0.0.0.0:0"); err != nil {
		t.Fatal(err)
	}
	defer nodeC.Close()

	if err := nodeB.Connect(seedA.Addr()); err != nil {
		t.Fatal(err)
	}
	if err := nodeC.Connect(seedA.Addr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		known := seedA.KnownPeers()
		hasIP, hasCollapsed, hasHost := false, false, false
		for _, a := range known {
			if a == "203.0.113.42:9090" {
				hasIP = true
			}
			if a == "127.0.0.1:9091" {
				hasCollapsed = true
			}
			if a == "peer-c.example.com:9091" {
				hasHost = true
			}
		}
		if hasHost {
			t.Fatalf("hostname leaked into PEX known peers: %v", known)
		}
		if hasIP && hasCollapsed {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("expected seedA to record IP AdvertiseAddr 203.0.113.42:9090 and collapsed 127.0.0.1:9091, got %v", seedA.KnownPeers())
}

// TestP1_11_PEXSimultaneousMutualDialDeduplicatesByPeerID verifies Round-5 #11:
// when two or three nodes simultaneously mutual-dial each other (and also receive
// PEX gossip), atomic pre-dial checks plus deterministic PeerID deduplication on
// MsgHello ensure every node converges to strictly 1 connection per distinct peer
// (exact PeerCount()==1 for 2 nodes, exact PeerCount()==2 for 3 nodes).
func TestP1_11_PEXSimultaneousMutualDialDeduplicatesByPeerID(t *testing.T) {
	// 1. Direct simultaneous mutual dial between 2 peers -> MUST settle at PeerCount == 1 each!
	cA := newUpgradeTestChain(t)
	cB := newUpgradeTestChain(t)
	nA := NewPeerNode("peer-A", cA)
	nB := NewPeerNode("peer-B", cB)
	for _, n := range []*PeerNode{nA, nB} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", n.ID, err)
		}
		defer n.Close()
	}

	var wg sync.WaitGroup
	startCh := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-startCh
			_ = nA.Connect(nB.Addr())
		}()
		go func() {
			defer wg.Done()
			<-startCh
			_ = nB.Connect(nA.Addr())
		}()
	}
	close(startCh)
	wg.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if nA.PeerCount() == 1 && nB.PeerCount() == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if nA.PeerCount() != 1 || nB.PeerCount() != 1 {
		t.Fatalf("simultaneous mutual dial left duplicate connections: A=%d B=%d (want 1 each)",
			nA.PeerCount(), nB.PeerCount())
	}

	// 2. Self-dial MUST be rejected cleanly.
	if err := nA.Connect(nA.Addr()); err == nil {
		t.Fatalf("expected self-dial Connect(self) to fail")
	}

	// 3. 3-node simultaneous full-mesh mutual dial -> MUST settle at exact PeerCount == 2 each!
	c1, c2, c3 := newUpgradeTestChain(t), newUpgradeTestChain(t), newUpgradeTestChain(t)
	peers := []*PeerNode{
		NewPeerNode("mesh-1", c1),
		NewPeerNode("mesh-2", c2),
		NewPeerNode("mesh-3", c3),
	}
	for _, n := range peers {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", n.ID, err)
		}
		defer n.Close()
	}

	var wg3 sync.WaitGroup
	go3 := make(chan struct{})
	for i := range peers {
		for j := range peers {
			if i == j {
				continue
			}
			wg3.Add(1)
			go func(from, to *PeerNode) {
				defer wg3.Done()
				<-go3
				_ = from.Connect(to.Addr())
			}(peers[i], peers[j])
		}
	}
	close(go3)
	wg3.Wait()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if peers[0].PeerCount() == 2 && peers[1].PeerCount() == 2 && peers[2].PeerCount() == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if peers[0].PeerCount() != 2 || peers[1].PeerCount() != 2 || peers[2].PeerCount() != 2 {
		t.Fatalf("3-node simultaneous mutual dial left duplicate connections: %d, %d, %d (want 2 each)",
			peers[0].PeerCount(), peers[1].PeerCount(), peers[2].PeerCount())
	}
}
