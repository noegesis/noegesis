package p2p

import (
	"bytes"
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// Each original test and its encrypted variant run exactly the same scenario.
// Only the constructors and the peers at the other end of a raw socket vary.

func TestV11_19_PEXThreeNodeAutoMeshDiscovery(t *testing.T) {
	runPEXThreeNodeAutoMeshDiscovery(t, true)
}

func TestV11_19_P1_11_ConcurrentOutboundDialDedupAndSelfDialRejection(t *testing.T) {
	runP1_11_ConcurrentOutboundDialDedupAndSelfDialRejection(t, true)
}

func TestV11_19_P2PAsyncSend_MutualHistorySync20x(t *testing.T) {
	runP2PAsyncSend_MutualHistorySync20x(t, true)
}

func TestV11_19_P2PAsyncSend_HalfFrameWriteTimeoutClosesConnAndStopsWrites(t *testing.T) {
	runP2PAsyncSend_HalfFrameWriteTimeoutClosesConnAndStopsWrites(t, true)
}

func TestV11_19_P2PAsyncSend_StalledPeerDoesNotDelayHonestPeer(t *testing.T) {
	runP2PAsyncSend_StalledPeerDoesNotDelayHonestPeer(t, true)
}

func TestV11_19_P2PAsyncSend_CloseWaitsForWriterGoroutines(t *testing.T) {
	runP2PAsyncSend_CloseWaitsForWriterGoroutines(t, true)
}

func TestV11_19_AuditR22_SyncReadHandoffThroughReadLoop(t *testing.T) {
	runAuditR22_SyncReadHandoffThroughReadLoop(t, true)
}

func listenMode19(t *testing.T, v11 bool, id string, ch *ledger.Chain, configure func(*PeerNode)) *PeerNode {
	t.Helper()
	if !v11 {
		return newListeningPeerNode(t, id, ch, configure)
	}
	return newListeningPeerNode(t, id, ch, func(p *PeerNode) {
		if configure != nil {
			configure(p)
		}
		enable19(t, p)
	})
}

func dialMode19(t *testing.T, v11 bool, p *PeerNode, label string) (net.Conn, *peerSession) {
	t.Helper()
	if !v11 {
		return dialRawHandshakedPeer(t, p.Addr(), label, true), nil
	}
	c, err := net.DialTimeout("tcp", p.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s, err := HandshakeInitiatorV11(c, config19(p, p2pKey(t, label)))
	if err != nil {
		t.Fatal(err)
	}
	session := &peerSession{s}
	step := NewRoundStepMsg{Height: s.RemoteHello().Height + 1, Step: uint8(StepPropose)}
	if err := session.clientWrite(c, MsgNewRoundStep, step); err != nil {
		c.Close()
		t.Fatal(err)
	}
	return c, session
}

// These two bare-writer fixtures have no handshake or remote node. Use
// matching, direction-specific test keys for the in-memory capture only.
func fixtureSession19(t *testing.T, c net.Conn, initiator bool) *peerSession {
	t.Helper()
	s, err := newSessionV11(c, HelloMsgV11{}, initiator, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &peerSession{s}
}

type recording19 struct {
	net.Conn
	r *bytes.Reader
}

func (c recording19) Read(b []byte) (int, error) { return c.r.Read(b) }

func decodedTypes19(t *testing.T, v11 bool, g *gatedConn) []byte {
	t.Helper()
	if !v11 {
		return g.decodedMsgTypes(t)
	}
	g.mu.Lock()
	r := bytes.NewReader(bytes.Clone(g.written))
	g.mu.Unlock()
	s := fixtureSession19(t, recording19{g, r}, false)
	var types []byte
	for r.Len() != 0 {
		mt, _, err := s.ReadMsg()
		if err != nil {
			t.Fatalf("recorded session: %v", err)
		}
		types = append(types, mt)
	}
	return types
}

// Pass STS through the pipe until it clears the handshake deadline. The
// first write from the asynchronous writer then parks on the original gate.
type handshakeGate19 struct {
	*gatedConn
	ready bool
}

func (c *handshakeGate19) SetDeadline(d time.Time) error {
	c.ready = d.IsZero()
	return c.Conn.SetDeadline(d)
}
func (c *handshakeGate19) Write(b []byte) (int, error) {
	if !c.ready {
		return c.Conn.Write(b)
	}
	return c.gatedConn.Write(b)
}

func attachGate19(t *testing.T, v11 bool, p *PeerNode, g *gatedConn, client net.Conn) bool {
	t.Helper()
	if !v11 {
		return p.attachConn(g, "", true)
	}
	k, err := ncrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !p.attachConn(&handshakeGate19{g, false}, "", true) {
		return false
	}
	if _, err = HandshakeInitiatorV11(client, config19(p, k)); err != nil {
		t.Fatal(err)
	}
	return true
}

// The handoff fixture cannot inspect an encrypted message type. Its three
// signed blocks each fit in one write and differ in size from STS and control
// frames. Include the authentication tag, which is charged to the read budget.
func blockFrameSizes19(t *testing.T, blocks []*ledger.Block) map[int]bool {
	t.Helper()
	sizes := map[int]bool{}
	for _, b := range blocks {
		wb, err := toWireBlock(b)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := encodeWireFrame(MsgBlock, wb)
		if err != nil {
			t.Fatal(err)
		}
		sizes[len(frame)+frameTagBytes] = true
	}
	return sizes
}
