package p2p

import (
	"net"
	"testing"
	"time"
)

// Honest peer connects INBOUND first; impersonator arrives later claiming its ID.
func TestAuditR11D_R9Dcopy_HonestInboundFirstThenImpersonator(t *testing.T) {
	_, prop := newImpersonationTestChain(t)
	v, h := auditR9DPair(t, "node-A", "node-B") // pre-PR tie-break: p.ID<h.PeerID && !pc.inbound ... inbound honest evicted
	if err := h.Connect(v.Addr()); err != nil {
		t.Fatal(err)
	}
	auditR9DWait(t, 2*time.Second, func() bool { return v.PeerCount() == 1 && h.PeerCount() == 1 }, "handshake")
	att := dialAndSendSpoofedHello(t, v, "node-B", h.Addr())
	defer att.Close()
	auditR9DWait(t, 2*time.Second, func() bool { return v.PeerCount() == 2 }, "impersonator registered")
	if _, err := h.ProduceAndBroadcast(prop, 1700000010); err != nil {
		t.Fatal(err)
	}
	auditR9DWait(t, 2*time.Second, func() bool { return v.Height() == 1 && h.PeerCount() == 1 }, "honest inbound survives")
}

// Many (32) impersonators claiming the honest ID, before and after the honest peer joins.
func TestAuditR11D_R9Dcopy_ManyImpersonatorsBeforeAndAfter(t *testing.T) {
	_, prop := newImpersonationTestChain(t)
	v, h := auditR9DPair(t, "node-Z", "node-A")
	var conns []net.Conn
	for i := 0; i < 16; i++ {
		conns = append(conns, dialAndSendSpoofedHello(t, v, "node-A", h.Addr()))
	}
	auditR9DWait(t, 3*time.Second, func() bool { return v.PeerCount() == 16 }, "16 impersonators first")
	if err := v.Connect(h.Addr()); err != nil { // outbound from victim
		t.Fatal(err)
	}
	auditR9DWait(t, 2*time.Second, func() bool { return v.PeerCount() == 17 && h.PeerCount() == 1 }, "honest joins despite 16 impersonators")
	for i := 0; i < 16; i++ {
		conns = append(conns, dialAndSendSpoofedHello(t, v, "node-A", h.Addr()))
	}
	auditR9DWait(t, 3*time.Second, func() bool { return v.PeerCount() == 33 }, "16 more impersonators after")
	if _, err := h.ProduceAndBroadcast(prop, 1700000010); err != nil {
		t.Fatal(err)
	}
	auditR9DWait(t, 2*time.Second, func() bool { return v.Height() == 1 && h.PeerCount() == 1 }, "honest still syncs")
	for _, c := range conns {
		c.Close()
	}
}

// DoS bound after removing dedup: default per-IP inbound cap must still hold.
func TestAuditR11D_R9Dcopy_PerIPCapStillBoundsDuplicates(t *testing.T) {
	ch, _ := newImpersonationTestChain(t)
	v := NewPeerNode("node-V", ch)
	v.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
	if err := v.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	for i := 0; i < 20; i++ {
		c := dialAndSendSpoofedHelloAllowReject(t, v, "node-X", "")
		defer c.Close()
	}
	time.Sleep(500 * time.Millisecond)
	if n := v.PeerCount(); n > DefaultMaxConnsPerIP {
		t.Fatalf("one IP holds %d handshaked conns > DefaultMaxConnsPerIP=%d", n, DefaultMaxConnsPerIP)
	}
	t.Logf("20 same-IP dials -> %d peers (cap %d)", v.PeerCount(), DefaultMaxConnsPerIP)
}

// Residual primitive: a 2nd Hello on an inbound conn re-runs the compat checks;
// the self-reported ListenAddr recorded by the 1st Hello is written into
// incompatiblePeers, which makes the reconnect loop skip the honest persistent peer.
func TestAuditR11D_R9Dcopy_RepeatHelloPoisonsIncompatiblePeers(t *testing.T) {
	v, h := auditR9DPair(t, "node-V", "node-H")
	att := dialAndSendSpoofedHello(t, v, "node-H", h.Addr())
	defer att.Close()
	auditR9DWait(t, 2*time.Second, func() bool { return v.PeerCount() == 1 }, "first hello")
	bad := HelloMsg{PeerID: "node-H", NetworkID: "evil-net", ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion: DefaultMinPeerVersion, ClientVersion: CurrentClientVersion, ListenAddr: h.Addr(),
		PolicyHash: v.Chain.Policy().PolicyHash(), GenesisHash: v.Chain.GenesisHash()}
	if err := writeFrame(att, MsgHello, bad); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	norm, _ := ValidatePeerAddr(h.Addr())
	v.peersMu.RLock()
	_, poisoned := v.incompatiblePeers[norm]
	v.peersMu.RUnlock()
	v.AddPersistentPeers([]string{h.Addr()})
	v.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond)
	time.Sleep(1500 * time.Millisecond)
	if poisoned || h.PeerCount() == 0 {
		t.Fatalf("honest persistent peer blocked by spoofed ListenAddr: poisoned=%v honestPeers=%d victimPeers=%d",
			poisoned, h.PeerCount(), v.PeerCount())
	}
}
