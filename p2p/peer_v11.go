package p2p

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"fmt"
	"github.com/noegesis/noegesis/internal/legacytest"
	"net"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// ProtocolVersionV11 identifies the authenticated transport.
const ProtocolVersionV11 uint32 = 11

// PeerConfigV11 configures a node identity independent of validator signing.
type PeerConfigV11 struct {
	Identity      *ncrypto.KeyPair
	ClientVersion string
}

// All maps are protected by peersMu. Pending connections consume admission
// slots but cannot receive broadcasts or participate in identity decisions.
type peerTransport struct {
	// Installed before starting the network.
	blocks         *blockReceiverV11
	onErrorForTest func(*peerConn, error)
	identity       ncrypto.KeyPair
	client         string
	pending        map[*peerConn]string
	self           map[string]bool
}

type peerSession struct{ *SessionV11 }

// EnableWireV11 selects authenticated transport before any network activity.
func (p *PeerNode) EnableWireV11(cfg PeerConfigV11) error {
	k := cfg.Identity
	if k == nil || k.PrivateKey == nil || k.PublicKey == nil || len(k.PublicKeyBytes()) != ncrypto.PublicKeySize || !bytes.Equal(k.PrivateKey.PublicKey().Bytes(), k.PublicKeyBytes()) {
		return errors.New("p2p: invalid transport identity")
	}
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
	}
	if p.networkStarted || p.reconnectStarted || p.transport != nil {
		return errors.New("p2p: transport already selected")
	}
	// Only v11 nodes register the new gob schema. Keep all type IDs
	// assigned by a v10-only process unchanged.
	primeProposalV11()
	id := *k
	id.Address = ncrypto.AddressFromPublicKey(id.PublicKeyBytes())
	// Check the largest local Hello (initiator, including KEM key) before
	// accepting peers so a local encoding error cannot count against them.
	// Start may bind a listener after this check. Allow a full IPv6
	// address and port when there is no explicit advertised address.
	addr := p.advertiseAddr()
	if addr == "" {
		addr = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
	}
	if len(cfg.ClientVersion) > MaxHandshakeFrameBytes || len(p.NetworkID) > MaxHandshakeFrameBytes || len(addr) > MaxHandshakeFrameBytes {
		return errors.New("p2p: oversized local hello")
	}
	raw, err := encodeWireFrame(MsgHello, HelloMsgV11{
		NetworkID: p.NetworkID, ProtocolVersion: ProtocolVersionV11,
		MinPeerVersion: ProtocolVersionV11, ClientVersion: cfg.ClientVersion,
		ListenAddr: addr, Height: ^uint64(0), NodePubKey: id.PublicKeyBytes(),
		EphKEMPub: make([]byte, mlkem.EncapsulationKeySize768),
	})
	if err != nil || len(raw)-4 > MaxHandshakeFrameBytes {
		return errors.New("p2p: oversized local hello")
	}
	p.transport = &peerTransport{
		identity: id, client: cfg.ClientVersion,
		pending: make(map[*peerConn]string), self: make(map[string]bool),
	}
	p.ProtocolVersion, p.MinPeerVersion, p.ClientVersion = ProtocolVersionV11, ProtocolVersionV11, cfg.ClientVersion
	return nil
}

func (t *peerTransport) isSelf(addr string) bool { return t != nil && t.self[addr] }
func (t *peerTransport) dialPending(addr string) bool {
	if t != nil {
		for pc, target := range t.pending {
			if !pc.inbound && target != "" && (target == addr || pc.dialedAddr == addr) {
				return true
			}
		}
	}
	return false
}

func (t *peerTransport) excludeDials(exclude map[string]bool) {
	if t == nil {
		return
	}
	for addr := range t.self {
		exclude[addr] = true
	}
	for pc, target := range t.pending {
		if !pc.inbound && target != "" {
			exclude[target] = true
			exclude[pc.dialedAddr] = true
		}
	}
}

func (t *peerTransport) inboundCounts(ip string) (n, same int) {
	if t != nil {
		for pc := range t.pending {
			if pc.inbound {
				n++
				if pc.remoteIP == ip {
					same++
				}
			}
		}
	}
	return
}

func (t *peerTransport) pendingSockets() []net.Conn {
	var sockets []net.Conn
	if t != nil {
		for pc := range t.pending {
			sockets = append(sockets, pc.conn)
		}
	}
	return sockets
}

func (p *PeerNode) transportConfigLocked(policy, genesis ncrypto.Hash, height uint64) HandshakeConfigV11 {
	return HandshakeConfigV11{
		Identity: &p.transport.identity, NetworkID: p.NetworkID,
		ProtocolVersion: ProtocolVersionV11, MinPeerVersion: ProtocolVersionV11,
		ClientVersion: p.transport.client, ListenAddr: p.advertiseAddr(),
		PolicyHash: policy, GenesisHash: genesis, Height: height, Timeout: p.handshakeTimeout(),
	}
}

func (p *PeerNode) beginHandshakeLocked(pc *peerConn, target string, policy, genesis ncrypto.Hash, height uint64) {
	cfg := p.transportConfigLocked(policy, genesis, height)
	p.transport.pending[pc] = target
	p.wg.Add(1)
	go p.authenticate(pc, cfg)
}

func (p *PeerNode) authenticate(pc *peerConn, cfg HandshakeConfigV11) {
	defer p.wg.Done()
	handshake := HandshakeInitiatorV11
	if pc.inbound {
		handshake = HandshakeResponderV11
	}
	session, err := handshake(pc.conn, cfg)
	if err != nil {
		p.handleTransportError(pc, err)
		p.peersMu.Lock()
		delete(p.transport.pending, pc)
		p.peersMu.Unlock()
		return
	}
	id := session.RemotePeerID().String()
	h := session.RemoteHello()
	myHeight := p.Height()
	p.peersMu.Lock()
	target := p.transport.pending[pc]
	delete(p.transport.pending, pc)
	if !p.admitIdentityLocked(pc, target, id) {
		p.peersMu.Unlock()
		_ = session.Close()
		return
	}
	pc.session = &peerSession{session}
	pc.helloSentHeight = cfg.Height
	writer := p.initWriter(pc)
	session.conn = progressSocket{pc.conn, writer.effectiveIdleWriteTimeout()}
	p.registerLocked(pc)
	firstPeer := len(p.peers) == 1
	p.finishHelloLocked(pc, HelloMsg{
		PeerID: id, NetworkID: h.NetworkID,
		ProtocolVersion: h.ProtocolVersion, MinPeerVersion: h.MinPeerVersion,
		ClientVersion: h.ClientVersion, ListenAddr: h.ListenAddr,
		PolicyHash: h.PolicyHash, GenesisHash: h.GenesisHash, Height: h.Height,
	}, myHeight)
	go p.writeLoop(writer)
	go p.readLoop(pc)
	if firstPeer {
		p.relayPendingV11(pc)
	}
}

// First registered connection wins, independent of direction and ID order.
func (p *PeerNode) admitIdentityLocked(pc *peerConn, target, id string) bool {
	select {
	case <-p.closed:
		return false
	default:
	}
	if id == p.transport.identity.Address.String() {
		if !pc.inbound {
			for _, a := range []string{target, pc.dialedAddr} {
				if a != "" {
					p.transport.self[a] = true
				}
			}
		}
		return false
	}
	for existing := range p.peers {
		if existing.session != nil && existing.remoteID == id {
			return false
		}
	}
	return true
}

func (p *PeerNode) handleTransportError(pc *peerConn, err error) {
	if observe := p.transport.onErrorForTest; observe != nil {
		defer observe(pc, err)
	}
	select {
	case <-p.closed:
		return
	default:
	}
	switch {
	case errors.Is(err, ErrHandshakeRejected):
		p.peersMu.Lock()
		p.rejectedPeers++
		if errors.Is(err, ErrRejectPolicyHash) {
			p.policyMismatches++
		}
		if !pc.inbound && pc.dialedAddr != "" {
			p.incompatiblePeers[pc.dialedAddr] = struct{}{}
		}
		p.peersMu.Unlock()
	case errors.Is(err, ErrHandshakeProtocol), errors.Is(err, ErrHandshakeAuth), errors.Is(err, ErrSessionProtocol):
		p.penalizePeer(pc, 50)
	}
}

// Apply the existing progress deadline to the ciphertext, including the tag.
// Handshake writes use their own single deadline before this adapter is installed.
type progressSocket struct {
	net.Conn
	idle time.Duration
}

func (c progressSocket) Write(b []byte) (int, error) {
	if err := writeFullChunked(c.Conn, b, c.idle); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *peerSession) writeQueued(c net.Conn, raw []byte) error {
	if s == nil {
		return writeFull(c, raw)
	}
	if len(raw) < 5 {
		return fmt.Errorf("p2p: truncated queued frame")
	}
	return s.WriteMsg(raw[4], raw[5:])
}

func (s *peerSession) header(c net.Conn, idle time.Duration) (int, error) {
	if s == nil {
		return readFrameHeader(c, idle)
	}
	if idle > 0 {
		_ = c.SetReadDeadline(time.Now().Add(idle))
	}
	return s.readLength()
}

func (s *peerSession) body(c net.Conn, n int, timeout time.Duration) (byte, []byte, error) {
	if s == nil {
		return readFramePayload(c, n, timeout)
	}
	if timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(timeout))
	}
	return s.readBody(n)
}

func (s *peerSession) read(c net.Conn, idle, timeout time.Duration) (byte, []byte, error) {
	if s == nil {
		return readFrameWithTimeout(c, idle, timeout)
	}
	n, err := s.header(c, idle)
	if err != nil {
		return 0, nil, err
	}
	return s.body(c, n, timeout)
}

func (p *PeerNode) shortSession(c net.Conn, timeout time.Duration) (*peerSession, error) {
	k, err := ncrypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	p.chainMu.RLock()
	policy, genesis, height := p.helloChainLocked()
	p.chainMu.RUnlock()
	// A short dial is never a peer, but Close must interrupt a blocked STS
	// exchange just as it does for a regular outbound handshake.
	pc := &peerConn{conn: c}
	p.peersMu.Lock()
	select {
	case <-p.closed:
		p.peersMu.Unlock()
		return nil, net.ErrClosed
	default:
	}
	cfg := p.transportConfigLocked(policy, genesis, height)
	p.transport.pending[pc] = ""
	p.wg.Add(1)
	p.peersMu.Unlock()
	defer func() {
		p.peersMu.Lock()
		delete(p.transport.pending, pc)
		p.peersMu.Unlock()
		p.wg.Done()
	}()
	cfg.Identity = k
	cfg.Timeout = min(timeout, cfg.Timeout)
	session, err := HandshakeInitiatorV11(c, cfg)
	if err != nil {
		return nil, err
	}
	return &peerSession{session}, nil
}

// A nil owner selects the standalone legacy client. Keep its single overall
// deadline, including after STS clears the temporary handshake deadline.
func (p *PeerNode) clientHello(c net.Conn, label string, limit time.Duration) (*peerSession, error) {
	deadline := time.Now().Add(limit)
	_ = c.SetDeadline(deadline)
	if p != nil {
		p.peersMu.RLock()
		encrypted := p.transport != nil
		p.peersMu.RUnlock()
		if encrypted {
			s, err := p.shortSession(c, limit)
			if err != nil {
				return nil, err
			}
			return s, c.SetDeadline(deadline)
		}
	}
	if legacytest.Signer == nil {
		return nil, errors.New("p2p: authenticated v11 session required")
	}
	return nil, completeClientHello(c, label)
}

func (s *peerSession) clientRead(c net.Conn) (byte, []byte, error) {
	if s == nil {
		return readFrame(c)
	}
	return s.ReadMsg()
}

func (s *peerSession) clientWrite(c net.Conn, typ byte, value any) error {
	if s == nil {
		return writeFrame(c, typ, value)
	}
	raw, err := encodeWireFrame(typ, value)
	if err != nil {
		return err
	}
	return s.writeQueued(c, raw)
}
