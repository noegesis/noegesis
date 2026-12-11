package p2p

import (
	"bytes"
	"encoding/gob"
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func auditR10DHello(target *PeerNode, id, listen string, height uint64) HelloMsg {
	return HelloMsg{
		PeerID: id, NetworkID: target.NetworkID, ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion: DefaultMinPeerVersion, ClientVersion: CurrentClientVersion, ListenAddr: listen,
		PolicyHash: target.Chain.Policy().PolicyHash(), GenesisHash: target.Chain.GenesisHash(), Height: height,
	}
}

// A fully COMPATIBLE second Hello (different PeerID / ListenAddr / Height) on an
// inbound connection must disconnect and must not mutate peer state. Without the
// helloSeen guard this Hello passes every compat check and overwrites
// remoteID/remoteListen/round-state, so this is the only test that pins the guard.
func TestAuditR10D_CompatibleRepeatHelloInboundDisconnectsNoMutation(t *testing.T) {
	v, _ := auditR9DPair(t, "node-V", "node-H")
	att := dialAndSendSpoofedHello(t, v, "first-id", "")
	defer att.Close()
	auditR9DWait(t, 2*time.Second, func() bool { return v.PeerCount() == 1 }, "first hello")
	rej0 := v.RejectedPeers()
	second := auditR10DHello(v, "second-id", "10.9.9.9:4242", 777)
	if err := writeFrame(att, MsgHello, second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	ids := v.ConnectedPeerIDs()
	v.peersMu.RLock()
	_, learned := v.knownAddrs["10.9.9.9:4242"]
	v.peersMu.RUnlock()
	if v.PeerCount() != 0 || v.RejectedPeers() != rej0+1 || learned || len(ids) != 0 {
		t.Fatalf("compatible repeat Hello not treated as violation: peers=%d rejected=%d->%d learnedListen=%v ids=%v",
			v.PeerCount(), rej0, v.RejectedPeers(), learned, ids)
	}
	// Socket must be closed by the victim.
	_ = att.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1<<16)
	for {
		if _, err := att.Read(buf); err != nil {
			break
		}
	}
}

// Outbound direction: victim dials a fake server that answers with a valid Hello,
// then a second INCOMPATIBLE Hello. The repeat must disconnect before the compat
// checks run, so the dialed address must NOT be recorded as incompatible.
func TestAuditR10D_RepeatHelloOutboundRejectedBeforeCompatChecks(t *testing.T) {
	v, _ := auditR9DPair(t, "node-V", "node-H")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = readFrame(c) // victim's Hello
		_ = writeFrame(c, MsgHello, auditR10DHello(v, "srv", "", 0))
		bad := auditR10DHello(v, "srv", "", 0)
		bad.NetworkID = "evil-net"
		bad.GenesisHash = ncrypto.DomainHash("evil", []byte("g"))
		time.Sleep(200 * time.Millisecond)
		_ = writeFrame(c, MsgHello, bad)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			if _, _, err := readFrame(c); err != nil {
				return
			}
		}
	}()
	addr := ln.Addr().String()
	if err := v.Connect(addr); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("victim did not close outbound conn after repeat Hello")
	}
	norm, _ := ValidatePeerAddr(addr)
	v.peersMu.RLock()
	_, rec := v.incompatiblePeers[norm]
	v.peersMu.RUnlock()
	if rec || v.PeerCount() != 0 {
		t.Fatalf("repeat Hello reached compat checks: incompatibleRecorded=%v peers=%d", rec, v.PeerCount())
	}
}

// Positive control: a FIRST incompatible Hello on an outbound conn records exactly
// the locally dialed (normalized) address and nothing else; an inbound one records nothing.
func TestAuditR10D_IncompatibleRecordsOnlyDialedAddr(t *testing.T) {
	v, _ := auditR9DPair(t, "node-V", "node-H")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = readFrame(c)
		bad := auditR10DHello(v, "srv", "10.7.7.7:7777", 0) // claims a different ListenAddr
		bad.GenesisHash = ncrypto.DomainHash("evil", []byte("g"))
		_ = writeFrame(c, MsgHello, bad)
		time.Sleep(time.Second)
	}()
	_ = v.Connect(ln.Addr().String())
	// inbound incompatible first Hello claiming some address
	c, err := net.Dial("tcp", v.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bad := auditR10DHello(v, "in", "10.8.8.8:8888", 0)
	bad.NetworkID = "evil"
	var b bytes.Buffer
	_ = gob.NewEncoder(&b).Encode(bad)
	_ = writeFrame(c, MsgHello, bad)
	norm, _ := ValidatePeerAddr(ln.Addr().String())
	auditR9DWait(t, 2*time.Second, func() bool {
		v.peersMu.RLock()
		defer v.peersMu.RUnlock()
		_, ok := v.incompatiblePeers[norm]
		return ok && v.RejectedPeers() >= 2
	}, "outbound dialedAddr recorded")
	v.peersMu.RLock()
	defer v.peersMu.RUnlock()
	if len(v.incompatiblePeers) != 1 {
		t.Fatalf("incompatiblePeers=%v, want only %s", v.incompatiblePeers, norm)
	}
}
