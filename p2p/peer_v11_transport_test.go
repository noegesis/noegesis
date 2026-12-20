package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/storage"
)

func config19(p *PeerNode, k *ncrypto.KeyPair) HandshakeConfigV11 {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	return HandshakeConfigV11{Identity: k, NetworkID: p.NetworkID, ProtocolVersion: 11, MinPeerVersion: 11, PolicyHash: p.Chain.Policy().PolicyHash(), GenesisHash: p.Chain.GenesisHash(), Height: p.Chain.Height(), Timeout: 5 * time.Second}
}

func pipe19(t *testing.T, p *PeerNode) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { b.Close() })
	if !p.attachConn(a, "", true) {
		t.Fatal("pipe rejected")
	}
	return b
}

func session19(t *testing.T, p *PeerNode, c net.Conn) *SessionV11 {
	t.Helper()
	s, err := HandshakeInitiatorV11(c, config19(p, p2pKey(t, "remote")))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	for range 2 {
		if _, _, err := s.ReadMsg(); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

type observed19 struct {
	pc  *peerConn
	err error
}

func observe19(p *PeerNode) chan observed19 {
	ch := make(chan observed19, 16)
	p.transport.onErrorForTest = func(pc *peerConn, err error) { ch <- observed19{pc, err} }
	return ch
}

func checkError19(t *testing.T, p *PeerNode, events <-chan observed19, want error, points int) {
	t.Helper()
	select {
	case e := <-events:
		p.peersMu.RLock()
		score := e.pc.score
		p.peersMu.RUnlock()
		if !errors.Is(e.err, want) || score != points {
			t.Fatalf("err=%v score=%d want %v/%d", e.err, score, want, points)
		}
		wait19(t, "failed socket removed", func() bool {
			p.peersMu.RLock()
			defer p.peersMu.RUnlock()
			_, pending := p.transport.pending[e.pc]
			_, active := p.peers[e.pc]
			return !pending && !active
		})
	case <-time.After(6 * time.Second):
		t.Fatalf("missing error %v", want)
	}
}

func TestV11_19_Impersonation(t *testing.T) {
	p := NewPeerNode("server", newUpgradeTestChain(t))
	enable19(t, p)
	events := observe19(p)
	honest := NewPeerNode("honest", newUpgradeTestChain(t))
	k := enable19(t, honest)
	start19(t, p)
	start19(t, honest)
	if err := honest.Connect(p.Addr()); err != nil {
		t.Fatal(err)
	}
	wait19(t, "authenticated connection", func() bool { return p.PeerCount() == 1 })
	first := p.connectedPeers(nil)[0]
	// Use the honest public key in the signed transcript but an unrelated
	// private key for the initiator's signature. The responder must reject it.
	impostor := *p2pKey(t, "wrong-signer")
	impostor.PublicKey = k.PublicKey
	c := pipe19(t, p)
	_, _ = HandshakeInitiatorV11(c, config19(p, &impostor))
	checkError19(t, p, events, ErrHandshakeAuth, 50)
	if peers := p.connectedPeers(nil); len(peers) != 1 || peers[0] != first || first.remoteID != k.Address.String() {
		t.Fatal("honest connection displaced")
	}
}

func TestV11_19_Scoring(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   error
		points int
	}{
		{"protocol", ErrHandshakeProtocol, 50}, {"rejected", ErrHandshakeRejected, 0}, {"timeout", ErrHandshakeTimeout, 0},
		{"hello", ErrSessionProtocol, 50}, {"auth", ErrSessionProtocol, 50}, {"tag", ErrFrameAuthFailed, 0}, {"nonce", ErrNonceExhausted, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPeerNode("server", newUpgradeTestChain(t))
			enable19(t, p)
			defer p.Close()
			events := observe19(p)
			if tc.name == "timeout" {
				p.HandshakeTimeout = 100 * time.Millisecond
			}
			if tc.name == "nonce" {
				// Install an exhausted receive direction before starting the sole reader.
				a, b := net.Pipe()
				defer b.Close()
				s, err := newSessionV11(a, HelloMsgV11{}, false, make([]byte, 32), make([]byte, 32))
				if err != nil {
					t.Fatal(err)
				}
				s.recv.seq = math.MaxUint64
				pc := &peerConn{conn: a, session: &peerSession{s}, helloSeen: true}
				p.peersMu.Lock()
				p.peers[pc] = struct{}{}
				p.wg.Add(1)
				p.peersMu.Unlock()
				go p.readLoop(pc)
				checkError19(t, p, events, tc.want, tc.points)
				if _, err := b.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("socket open: %v", err)
				}
				return
			}
			c := pipe19(t, p)
			switch tc.name {
			case "protocol":
				_ = writeFrame(c, MsgGetPeers, GetPeersMsg{})
			case "rejected":
				// Change only the Hello delivered to the responder. If both
				// ends reject, the initiator may close before sending its Hello
				// and the responder correctly reports a framing EOF instead.
				relay := &v11Relay{Conn: c, editHello: func(h *HelloMsgV11) { h.PolicyHash[0] ^= 1 }}
				_, _ = HandshakeInitiatorV11(relay, config19(p, p2pKey(t, "bad-policy")))
			case "timeout":
			default:
				s := session19(t, p, c)
				switch tc.name {
				case "hello":
					_ = s.WriteMsg(MsgHello, nil)
				case "auth":
					_ = s.WriteMsg(MsgHelloAuthV11, nil)
				case "tag":
					_ = writeFull(c, append(binary.BigEndian.AppendUint32(nil, 17), make([]byte, 17)...))
				}
			}
			checkError19(t, p, events, tc.want, tc.points)
			if tc.name == "rejected" && (p.RejectedPeers() != 1 || p.PolicyMismatchCount() != 1) {
				t.Fatal("missing compatibility counters")
			}
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Fatal("failed connection still open")
			}
		})
	}
}

// Hold the responder at the successful end of STS. Otherwise its correct
// post-shutdown rejection can close net.Pipe before the initiator clears
// its own handshake deadline, making that unrelated SetDeadline fail.
type registrationGate19 struct {
	net.Conn
	ready  chan struct{}
	resume chan struct{}
}

func (g registrationGate19) SetDeadline(d time.Time) error {
	if err := g.Conn.SetDeadline(d); err != nil {
		return err
	}
	if d.IsZero() {
		close(g.ready)
		<-g.resume
	}
	return nil
}

func TestV11_19_PreRegistrationClose(t *testing.T) {
	p := NewPeerNode("closing", newUpgradeTestChain(t))
	enable19(t, p)
	defer p.Close()
	a, c := net.Pipe()
	defer c.Close()
	g := registrationGate19{a, make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(g.resume) })
	defer release()
	if !p.attachConn(g, "", true) {
		t.Fatal("pipe rejected")
	}
	if pending19(p) != 1 || p.activeConnCount() != 0 {
		t.Fatal("registered before handshake")
	}
	if _, err := HandshakeInitiatorV11(c, config19(p, p2pKey(t, "late"))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-g.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("responder did not finish authentication")
	}
	p.SignalClose()
	release()
	wait19(t, "close gate", func() bool { return pending19(p) == 0 })
	p.Close()
	if p.nextConnID != 0 {
		t.Fatal("registered after close signal")
	}
}

func TestV11_19_BodyDeadlineAndCiphertextBudget(t *testing.T) {
	for _, credit := range []int{16, 17} {
		a, b := net.Pipe()
		i, r := v11Configs(t)
		tx, rx := v11Connected(t, a, b, i, r)
		budget := new(syncReadBudget)
		held := int64(syncReadLimit - credit)
		budget.reserve(held)
		stop := make(chan struct{})
		frames := budget.readSyncBatch(b, 3*time.Second, 150*time.Millisecond, stop, &peerSession{rx})
		time.Sleep(220 * time.Millisecond) // idle longer than a complete body deadline
		go func() { _ = tx.WriteMsg(MsgBlock, nil) }()
		f := <-frames
		if f.err != nil {
			t.Fatal(f.err)
		}
		if credit == 16 {
			if f.size != 17 || rx.recv.seq != 0 || budget.used.Load() != held {
				t.Fatal("did not hand off encrypted body before decrypt")
			}
			f.typ, f.payload, f.err = rx.readBody(f.size)
		} else if f.size != 0 || f.charge() != 17 || budget.used.Load() != syncReadLimit {
			t.Fatal("ciphertext reserve/refund mismatch")
		}
		if f.err != nil || f.typ != MsgBlock {
			t.Fatalf("frame=%+v", f)
		}
		close(stop)
		a.Close()
		b.Close()
		for range frames {
		}
	}
	// Handoff cannot restart the clock on the consumer side.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	i, r := v11Configs(t)
	_, rx := v11Connected(t, a, b, i, r)
	budget := new(syncReadBudget)
	budget.reserve(syncReadLimit)
	frames := budget.readSyncBatch(b, time.Second, 100*time.Millisecond, nil, &peerSession{rx})
	_, _ = a.Write(binary.BigEndian.AppendUint32(nil, 17))
	f := <-frames
	if f.size != 17 {
		t.Fatal("no handoff")
	}
	time.Sleep(150 * time.Millisecond)
	// Bound the negative control without setting another deadline on b.
	watchdog := time.AfterFunc(time.Second, func() { _ = a.Close() })
	defer watchdog.Stop()
	_, _, err := (&peerSession{rx}).body(b, f.size, 0)
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expired body deadline: %v", err)
	}
}

type capture19 struct {
	net.Conn
	mu   sync.Mutex
	wire bytes.Buffer
}

func (c *capture19) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.wire.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func TestV11_19_AuthenticatedTCP(t *testing.T) {
	chain, _, _, _ := buildLargeValidHistory(t, 0, 0)
	a := NewPeerNode("private-label-a", chain)
	ka := enable19(t, a)
	b := NewPeerNode("private-label-b", chain.CloneForProposal())
	kb := enable19(t, b)
	start19(t, a)
	start19(t, b)
	c, err := net.Dial("tcp", b.Addr())
	if err != nil {
		t.Fatal(err)
	}
	tap := &capture19{Conn: c}
	if !a.attachConn(tap, b.Addr(), false) {
		t.Fatal("attach")
	}
	wait19(t, "both IDs", func() bool {
		return slices.Equal(a.ConnectedPeerIDs(), []string{kb.Address.String()}) && slices.Equal(b.ConnectedPeerIDs(), []string{ka.Address.String()})
	})
	tx, err := ledger.NewTransferTx(p2pSecKey(t, "async-send-sender-a"), p2pSecKey(t, "async-send-recv").Address, 1, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	a.BroadcastTx(tx, nil)
	wait19(t, "transaction delivery", func() bool { b.chainMu.RLock(); defer b.chainMu.RUnlock(); return b.Chain.MempoolCount() == 1 })
	wt, err := toWireTx(tx)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encodeWireFrame(MsgTx, TxMsg{Tx: wt})
	if err != nil {
		t.Fatal(err)
	}
	tap.mu.Lock()
	defer tap.mu.Unlock()
	if tap.wire.Len() < len(raw) || bytes.Contains(tap.wire.Bytes(), raw[4:]) || bytes.Contains(tap.wire.Bytes(), []byte(a.ID)) {
		t.Fatal("plaintext transaction or local ID on wire")
	}
}

// Pair the wire capture with a session reader: absence of a plaintext
// substring is meaningful only when the matching message actually arrived.
func TestV11_19_EncryptedBlockAndVote(t *testing.T) {
	chain, key, _, blocks := buildLargeValidHistory(t, 1, 1)
	p := NewPeerNode("producer", chain)
	enable19(t, p)
	defer p.Close()
	a, b := net.Pipe()
	defer b.Close()
	tap := &capture19{Conn: a}
	if !p.attachConn(tap, "", true) {
		t.Fatal("attach")
	}
	s := session19(t, p, b)
	pc := p.connectedPeers(nil)[0]
	blk := blocks[0]
	wb, err := toWireBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	vote, err := ledger.SignPrevote(key, chain.GenesisHash(), 1, 0, blk.Hash())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		typ   byte
		value any
	}{
		{MsgBlock, wb},
		{MsgPrevote, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypePrevote, BlockHash: blk.Hash(), Vote: vote}},
	} {
		raw, err := encodeWireFrame(tc.typ, tc.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := pc.send(tc.typ, tc.value); err != nil {
			t.Fatal(err)
		}
		typ, payload, err := s.ReadMsg()
		if err != nil || typ != tc.typ || !bytes.Equal(payload, raw[5:]) {
			t.Fatalf("received %x want %x: %v", typ, tc.typ, err)
		}
		tap.mu.Lock()
		plain := bytes.Contains(tap.wire.Bytes(), raw[4:])
		tap.mu.Unlock()
		if plain {
			t.Fatalf("plaintext message %x", tc.typ)
		}
	}
}

func TestV11_19_ShortClients(t *testing.T) {
	server := NewPeerNode("server", newUpgradeTestChain(t))
	client := NewPeerNode("client", newUpgradeTestChain(t))
	if err := server.Chain.EnableDAS(storage.NewCASStore(), 4); err != nil {
		t.Fatal(err)
	}
	brain := server.Chain.ActiveEpochBaseline()
	enable19(t, server)
	long := enable19(t, client)
	events := observe19(server)
	hash := ncrypto.DomainHash("short-client", []byte("bundle"))
	bundle := makeTestRealityBundle(t, 1, hash, "short")
	if _, err := server.PutExamBundle(bundle); err != nil {
		t.Fatal(err)
	}
	start19(t, server)
	start19(t, client)
	if err := client.Connect(server.Addr()); err != nil {
		t.Fatal(err)
	}
	// Let the initial sync drain before forcing a cache miss. A cache hit
	// would not prove anything about a separate authenticated connection.
	wait19(t, "initial exam sync", func() bool { _, ok := client.GetExamBundle(1, hash); return ok })
	client.examMu.Lock()
	delete(client.examBundles, 1)
	client.examMu.Unlock()
	first := server.connectedPeers(nil)[0]
	seen := map[string]bool{long.Address.String(): true}
	check := func() {
		t.Helper()
		select {
		case ev := <-events:
			id := ev.pc.remoteID
			if id == "" || seen[id] || !ev.pc.inbound || ev.pc.session == nil {
				t.Fatalf("unexpected short identity %q: %v", id, ev.err)
			}
			seen[id] = true
		case <-time.After(5 * time.Second):
			t.Fatal("no authenticated short connection released")
		}
		wait19(t, "short slot released", func() bool { return server.PeerCount() == 1 && pending19(server) == 0 })
		client.peersMu.RLock()
		count := client.nextConnID
		client.peersMu.RUnlock()
		if server.connectedPeers(nil)[0] != first || count != 1 || client.PeerCount() != 1 {
			t.Fatal("persistent connection replaced or short client registered")
		}
	}
	if got, ok := client.FetchExamBundleFromPeers(1, hash); !ok || got.ExamRoot != bundle.ExamRoot {
		t.Fatal("exam fetch")
	}
	check()
	got, stats, err := client.syncBaselineDelta(server.Addr(), storage.NewCASStore(), brain.ArchHash(), brain.WeightRoot())
	if err != nil || stats.FetchedChunks == 0 || got.WeightRoot() != brain.WeightRoot() {
		t.Fatalf("delta sync: %+v, %v", stats, err)
	}
	check()
	if !client.probePeerHandshake(server.Addr(), 3*time.Second) {
		t.Fatal("probe")
	}
	check()
}
