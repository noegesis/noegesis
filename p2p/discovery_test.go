package p2p

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPEXThreeNodeAutoMeshDiscovery(t *testing.T) {
	runPEXThreeNodeAutoMeshDiscovery(t, false)
}

func runPEXThreeNodeAutoMeshDiscovery(t *testing.T, v11 bool) {
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)
	chainC := newUpgradeTestChain(t)

	seedA := NewPeerNode("seed-A", chainA)
	nodeB := NewPeerNode("node-B", chainB)
	nodeC := NewPeerNode("node-C", chainC)
	for _, n := range []*PeerNode{seedA, nodeB, nodeC} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
		n.allowLoopbackPEXForTest = true // Local loopback PEX mesh unit test opt-in
		if v11 {
			enable19(t, n)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", n.ID, err)
		}
		defer n.Close()
	}

	// B and C use A as their only seed.
	if err := nodeB.Connect(seedA.Addr()); err != nil {
		t.Fatalf("B connect A: %v", err)
	}
	// A must be able to include B in its reply to C's first PEX request.
	bAddr := nodeB.Addr()
	deadline := time.Now().Add(2 * time.Second)
	for !slices.Contains(seedA.KnownPeers(), bAddr) {
		if time.Now().After(deadline) {
			t.Fatalf("seed did not learn B (%s): known=%v", bAddr, seedA.KnownPeers())
		}
		time.Sleep(15 * time.Millisecond)
	}

	if err := nodeC.Connect(seedA.Addr()); err != nil {
		t.Fatalf("C connect A: %v", err)
	}

	// Let C discover and dial B through addrman first. With both loops
	// running, B could dial C first or both could select each other before
	// either Hello arrives. PeerCount explicitly permits mutual dials in v10.
	nodeC.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if slices.Contains(nodeC.KnownPeers(), bAddr) && nodeC.PeerCount() == 2 && nodeB.PeerCount() == 2 && seedA.PeerCount() == 2 {
			// B has processed C's Hello. Its PEX sweeps must now exclude C.
			nodeB.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond)
			time.Sleep(150 * time.Millisecond)
			if nodeC.PeerCount() != 2 || nodeB.PeerCount() != 2 || seedA.PeerCount() != 2 {
				t.Fatalf("duplicate peer connection after PEX mesh: A=%d B=%d C=%d (want 2 each)",
					seedA.PeerCount(), nodeB.PeerCount(), nodeC.PeerCount())
			}
			nodeC.peersMu.RLock()
			dialedB := nodeC.isOutboundConnectedToLocked(bAddr)
			nodeC.peersMu.RUnlock()
			if !dialedB {
				t.Fatalf("C has no outbound connection to discovered B (%s)", bAddr)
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
	seedA.allowLoopbackPEXForTest = true // Local loopback test verifies hostname->socket-IP collapse
	nodeB.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	nodeC.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	// Valid globally routable IP-literal AdvertiseAddr is accepted directly into PEX.
	nodeB.AdvertiseAddr = "93.184.216.42:9090"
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
			if a == "93.184.216.42:9090" {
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
	t.Fatalf("expected seedA to record IP AdvertiseAddr 93.184.216.42:9090 and collapsed 127.0.0.1:9091, got %v", seedA.KnownPeers())
}

// TestP1_11_ConcurrentOutboundDialDedupAndSelfDialRejection verifies that:
//  1. Concurrent outbound Connect(target) calls from the same node atomically
//     deduplicate via dialingAddrs + outbound dialedAddr to strictly 1 TCP link.
//  2. Self-dial Connect(self) is rejected locally via selfAddr.
//
// Note (Round-8 P0 #4): Cross-direction mutual-dial deduplication by PeerID is
// intentionally disabled until Wire v11 cryptographic mutual authentication
// (MsgHelloAuth, SPEC-003 §4.2) lands so unauthenticated self-reported PeerID
// can never be abused to evict or block honest connections.
func TestP1_11_ConcurrentOutboundDialDedupAndSelfDialRejection(t *testing.T) {
	runP1_11_ConcurrentOutboundDialDedupAndSelfDialRejection(t, false)
}

func runP1_11_ConcurrentOutboundDialDedupAndSelfDialRejection(t *testing.T, v11 bool) {
	cA := newUpgradeTestChain(t)
	cB := newUpgradeTestChain(t)
	nA := NewPeerNode("peer-A", cA)
	nB := NewPeerNode("peer-B", cB)
	for _, n := range []*PeerNode{nA, nB} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
		if v11 {
			enable19(t, n)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", n.ID, err)
		}
		defer n.Close()
	}

	// 1. Concurrent outbound dials from A -> B MUST settle at strictly 1 connection!
	var wg sync.WaitGroup
	startCh := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			_ = nA.Connect(nB.Addr())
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
		t.Fatalf("concurrent outbound dial left duplicate connections: A=%d B=%d (want 1 each)",
			nA.PeerCount(), nB.PeerCount())
	}

	// 2. Self-dial MUST be rejected cleanly locally via selfAddr.
	if err := nA.Connect(nA.Addr()); err == nil {
		t.Fatalf("expected self-dial Connect(self) to fail")
	}
}
