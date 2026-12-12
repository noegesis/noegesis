package p2p

import (
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func dialAndSendSpoofedHello(t *testing.T, target *PeerNode, spoofID, spoofListen string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", target.Addr(), err)
	}
	hello := HelloMsg{
		PeerID:          spoofID,
		NetworkID:       target.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		ListenAddr:      spoofListen,
		PolicyHash:      target.Chain.Policy().PolicyHash(),
		GenesisHash:     target.Chain.GenesisHash(),
		Height:          0,
	}
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		t.Fatalf("write spoofed hello to %s: %v", target.Addr(), err)
	}
	return conn
}

// dialAndSendSpoofedHelloAllowReject is strictly for per-IP connection-cap tests
// where the target is expected to close excess connections immediately during
// the handshake write. Impersonation tests MUST use dialAndSendSpoofedHello so a
// dropped Hello can never pass vacuously (Round-12 P2 #10).
func dialAndSendSpoofedHelloAllowReject(t *testing.T, target *PeerNode, spoofID, spoofListen string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", target.Addr(), err)
	}
	hello := HelloMsg{
		PeerID:          spoofID,
		NetworkID:       target.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		ListenAddr:      spoofListen,
		PolicyHash:      target.Chain.Policy().PolicyHash(),
		GenesisHash:     target.Chain.GenesisHash(),
		Height:          0,
	}
	_ = writeFrame(conn, MsgHello, hello)
	return conn
}

func newImpersonationTestChain(t *testing.T) (*ledger.Chain, *ncrypto.KeyPair) {
	t.Helper()
	proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r8-p0-4-imp", []byte("proposer")))
	if err != nil {
		t.Fatal(err)
	}
	sched := ledger.DefaultTestnetSchedule()
	sched.CommitBlocks = 30
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := ledger.NewChain(sched, pol, proposer, map[ncrypto.Address]uint64{
		proposer.Address: 1000 * protocol.NoetsPerNOE,
	}, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	return ch, proposer
}

// TestR8_P0_4_ImpersonatingHonestPeerIDCannotEvictOrBlockHonestPeer is the
// mandatory adversarial test for Round-8 P0 #4:
//  1. Eviction attack: an attacker claiming an already-connected honest peer's
//     PeerID MUST NOT evict or disrupt the honest connection.
//  2. Inbound blocking attack: an attacker connecting FIRST with an honest peer's
//     PeerID MUST NOT prevent the real honest peer from connecting inbound.
//  3. Outbound blocking & self-ID spoofing: an attacker connecting inbound and
//     claiming either the victim's own PeerID or an honest peer's ListenAddr
//     MUST NOT prevent the victim from dialing the honest peer outbound and
//     syncing blocks.
func TestR8_P0_4_ImpersonatingHonestPeerIDCannotEvictOrBlockHonestPeer(t *testing.T) {
	waitCond := func(timeout time.Duration, fn func() bool, desc string) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for %s", desc)
	}

	// --- Scenario 1: Impersonator tries to EVICT an existing honest outbound connection ---
	// Victim ("node-B") dials HonestA ("node-A"). Under PR #17's broken rule
	// (p.ID "node-B" > h.PeerID "node-A" && pc.inbound == true), an inbound attacker
	// claiming PeerID="node-A" immediately closed Victim's outbound connection to HonestA!
	chV1, prop := newImpersonationTestChain(t)
	chH1, _ := newImpersonationTestChain(t)
	victim1 := NewPeerNode("node-B", chV1)
	honest1 := NewPeerNode("node-A", chH1)
	for _, n := range []*PeerNode{victim1, honest1} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
	}

	if err := victim1.Connect(honest1.Addr()); err != nil {
		t.Fatalf("victim1 connect honest1: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim1.PeerCount() == 1 && honest1.PeerCount() == 1
	}, "victim1 <-> honest1 handshake")

	// Attacker connects inbound to victim1 claiming PeerID="node-A" AND honest1's ListenAddr.
	att1 := dialAndSendSpoofedHello(t, victim1, "node-A", honest1.Addr())
	defer att1.Close()

	waitCond(2*time.Second, func() bool {
		return victim1.PeerCount() == 2
	}, "attacker1 hello registered without evicting honest1")

	// Prove honest1's connection is STILL live by producing a block on honest1 and verifying victim1 syncs it!
	if _, err := honest1.ProduceAndBroadcast(prop, 1700000010); err != nil {
		t.Fatalf("honest1 ProduceAndBroadcast: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim1.Height() == 1 && honest1.PeerCount() == 1
	}, "victim1 synced block #1 from honest1 despite impersonator")

	// --- Scenario 2: Impersonator connects FIRST to BLOCK a new honest inbound peer ---
	// Attacker connects inbound to victim2 ("node-A") claiming PeerID="node-B".
	// Under PR #17's rule, when Honest2 ("node-B") later dialed victim2 inbound,
	// victim2 rejected Honest2 immediately.
	chV2, _ := newImpersonationTestChain(t)
	chH2, _ := newImpersonationTestChain(t)
	victim2 := NewPeerNode("node-A", chV2)
	honest2 := NewPeerNode("node-B", chH2)
	for _, n := range []*PeerNode{victim2, honest2} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
	}

	att2 := dialAndSendSpoofedHello(t, victim2, "node-B", honest2.Addr())
	defer att2.Close()
	waitCond(2*time.Second, func() bool {
		return victim2.PeerCount() == 1
	}, "attacker2 connected first with spoofed PeerID node-B")

	// Now real honest2 ("node-B") dials victim2 -> MUST NOT be blocked!
	if err := honest2.Connect(victim2.Addr()); err != nil {
		t.Fatalf("honest2 connect victim2: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim2.PeerCount() == 2 && honest2.PeerCount() == 1
	}, "honest2 admitted despite pre-existing impersonator with PeerID node-B")

	if _, err := honest2.ProduceAndBroadcast(prop, 1700000010); err != nil {
		t.Fatalf("honest2 ProduceAndBroadcast: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim2.Height() == 1
	}, "victim2 synced block #1 from honest2")

	// --- Scenario 3: Impersonator spoofs victim's own PeerID + honest3's ListenAddr ---
	// Victim3 MUST NOT reject/block outbound Connect(honest3.Addr()) based on the
	// inbound attacker's self-reported ListenAddr or PeerID.
	chV3, _ := newImpersonationTestChain(t)
	chH3, _ := newImpersonationTestChain(t)
	victim3 := NewPeerNode("node-C", chV3)
	honest3 := NewPeerNode("node-D", chH3)
	for _, n := range []*PeerNode{victim3, honest3} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
	}

	att3 := dialAndSendSpoofedHello(t, victim3, "node-C", honest3.Addr())
	defer att3.Close()
	waitCond(2*time.Second, func() bool {
		return victim3.PeerCount() == 1
	}, "attacker3 connected claiming victim3 PeerID and honest3 ListenAddr")

	// Victim3 explicitly dials honest3 -> MUST NOT be suppressed by attacker3's spoofed ListenAddr!
	if err := victim3.Connect(honest3.Addr()); err != nil {
		t.Fatalf("victim3 Connect(honest3) failed: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim3.PeerCount() == 2 && honest3.PeerCount() == 1
	}, "victim3 dialed honest3 despite attacker3 spoofing honest3 ListenAddr")

	if _, err := honest3.ProduceAndBroadcast(prop, 1700000010); err != nil {
		t.Fatalf("honest3 ProduceAndBroadcast: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim3.Height() == 1
	}, "victim3 synced block #1 from honest3")
}

// auditR9DWait and auditR9DPair are shared test helpers used by verbatim
// audit_r10D_repeathello_test.go.
func auditR9DWait(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", desc)
}

func auditR9DPair(t *testing.T, vID, hID string) (*PeerNode, *PeerNode) {
	t.Helper()
	chV, _ := newImpersonationTestChain(t)
	chH, _ := newImpersonationTestChain(t)
	v := NewPeerNode(vID, chV)
	h := NewPeerNode(hID, chH)
	for _, n := range []*PeerNode{v, h} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
		n.MaxConnsPerIP = 1000 // isolate ID semantics from the loopback per-IP cap
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
	}
	return v, h
}

// TestR9_P0_3_RepeatHelloCannotPoisonIncompatiblePeers verifies the
// Round-9 P0 #3 fix:
//  1. An inbound attacker sends a valid MsgHello advertising an honest persistent
//     peer's ListenAddr, then sends a SECOND MsgHello (incompatible) on the same TCP connection.
//  2. The victim MUST immediately treat the second MsgHello as a protocol
//     violation (disconnect + penalize), MUST NEVER insert the attacker's
//     spoofed ListenAddr into incompatiblePeers (which records ONLY our own
//     outbound dialedAddr), and its reconnect loop MUST still reconnect to the
//     honest persistent peer.
//  3. An inbound attacker sending an incompatible FIRST MsgHello claiming the
//     honest peer's ListenAddr MUST also never poison incompatiblePeers.
func TestR9_P0_3_RepeatHelloCannotPoisonIncompatiblePeers(t *testing.T) {
	waitCond := func(timeout time.Duration, fn func() bool, desc string) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for %s", desc)
	}

	chV, prop := newImpersonationTestChain(t)
	chH, _ := newImpersonationTestChain(t)
	victim := NewPeerNode("victim-r9d", chV)
	honest := NewPeerNode("honest-r9d", chH)
	for _, n := range []*PeerNode{victim, honest} {
		n.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
	}

	// Attack A: Inbound attacker completes Hello with honest.Addr() as ListenAddr,
	// then sends a SECOND incompatible MsgHello on the same connection.
	attA := dialAndSendSpoofedHello(t, victim, "attacker-a", honest.Addr())
	defer attA.Close()
	waitCond(2*time.Second, func() bool {
		return victim.PeerCount() == 1
	}, "attacker-a initial Hello accepted")

	badSecondHello := HelloMsg{
		PeerID:          "attacker-a",
		NetworkID:       "evil-wrong-network",
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		ListenAddr:      honest.Addr(),
		PolicyHash:      victim.Chain.Policy().PolicyHash(),
		GenesisHash:     ncrypto.DomainHash("evil", []byte("wrong-genesis")),
	}
	if err := writeFrame(attA, MsgHello, badSecondHello); err != nil {
		t.Fatalf("write second MsgHello: %v", err)
	}

	// Victim MUST disconnect attacker-a AND increment rejectedPeers (protocol violation).
	waitCond(2*time.Second, func() bool {
		return victim.PeerCount() == 0 && victim.RejectedPeers() >= 1
	}, "victim disconnected and penalized repeat MsgHello")

	// Attack B: Inbound attacker sends an incompatible FIRST MsgHello claiming honest.Addr().
	attB, err := net.DialTimeout("tcp", victim.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial victim for attack B: %v", err)
	}
	defer attB.Close()
	if err := writeFrame(attB, MsgHello, badSecondHello); err != nil {
		t.Fatalf("write incompatible first MsgHello: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim.RejectedPeers() >= 2
	}, "victim rejected incompatible first MsgHello")

	// Verify incompatiblePeers was NOT poisoned with honest.Addr()!
	victim.peersMu.RLock()
	_, poisoned := victim.incompatiblePeers[honest.Addr()]
	victim.peersMu.RUnlock()
	if poisoned {
		t.Fatalf("SECURITY BUG: attacker poisoned incompatiblePeers with spoofed ListenAddr %s", honest.Addr())
	}

	// Verify victim's persistent reconnect loop STILL dials and syncs with honest!
	victim.AddPersistentPeers([]string{honest.Addr()})
	victim.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond)
	waitCond(3*time.Second, func() bool {
		return victim.PeerCount() == 1 && honest.PeerCount() == 1
	}, "victim reconnect loop connected to honest persistent peer")

	if _, err := honest.ProduceAndBroadcast(prop, 1700000010); err != nil {
		t.Fatalf("honest ProduceAndBroadcast: %v", err)
	}
	waitCond(2*time.Second, func() bool {
		return victim.Height() == 1
	}, "victim synced block #1 from honest persistent peer")
}
