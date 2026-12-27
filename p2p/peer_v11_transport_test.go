package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	_ "github.com/noegesis/noegesis/internal/legacytest/fixture"
	"io"
	"math"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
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
		{"protocol", ErrHandshakeProtocol, 50}, {"policy", ErrRejectPolicyHash, 0}, {"network", ErrRejectNetworkID, 0},
		{"closed", ErrHandshakeClosed, 0}, {"timeout", ErrHandshakeTimeout, 0},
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
			if tc.name == "closed" {
				a, b := net.Pipe()
				defer b.Close()
				const addr = "127.0.0.1:12345"
				if !p.attachConn(a, addr, false) {
					t.Fatal("outbound attach failed")
				}
				if err := readHandshakeV11(b, MsgHello, new(HelloMsgV11)); err != nil {
					t.Fatal(err)
				}
				b.Close()
				checkError19(t, p, events, tc.want, tc.points)
				p.peersMu.RLock()
				defer p.peersMu.RUnlock()
				if _, bad := p.incompatiblePeers[addr]; bad || p.rejectedPeers != 0 || p.policyMismatches != 0 {
					t.Fatal("closed address counted as incompatible")
				}
				return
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
			case "policy", "network":
				// Change one direction only so this endpoint always receives a
				// complete rejection reason. The two-sided TCP race is tested separately.
				relay := &v11Relay{Conn: c, editHello: func(h *HelloMsgV11) {
					if tc.name == "policy" {
						h.PolicyHash[0] ^= 1
					} else {
						h.NetworkID += "x"
					}
				}}
				_, _ = HandshakeInitiatorV11(relay, config19(p, p2pKey(t, "bad-hello")))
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
			if (tc.name == "policy" && (p.RejectedPeers() != 1 || p.PolicyMismatchCount() != 1)) || (tc.name == "network" && (p.RejectedPeers() != 1 || p.PolicyMismatchCount() != 0)) {
				t.Fatal("missing compatibility counters")
			}
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Fatal("failed connection still open")
			}
		})
	}
	t.Run("wrapped_reasons", func(t *testing.T) {
		p := NewPeerNode("server", newUpgradeTestChain(t))
		enable19(t, p)
		defer p.Close()
		pc := &peerConn{inbound: true}
		p.handleTransportError(pc, fmt.Errorf("%w: PolicyHash", ErrRejectNetworkID))
		if p.PolicyMismatchCount() != 0 {
			t.Fatal("counted misleading text")
		}
		p.handleTransportError(pc, fmt.Errorf("%w: nested", ErrRejectPolicyHash))
		if p.PolicyMismatchCount() != 1 || p.RejectedPeers() != 2 {
			t.Fatal("lost wrapped reason")
		}
	})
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

func TestV11_19_MutualPolicyMismatch(t *testing.T) {
	proposer := p2pKey(t, "policy-proposer")
	schedule := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	newNode := func(id string) (*PeerNode, <-chan observed19) {
		ch, err := ledger.NewChain(schedule, policy, proposer, nil, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		p := NewPeerNode(id, ch)
		enable19(t, p)
		events := observe19(p)
		start19(t, p)
		return p, events
	}
	a, ea := newNode("a")
	policy.RUnitQ16++
	b, eb := newNode("b")
	start := make(chan struct{})
	dialed := make(chan error, 2)
	go func() { <-start; dialed <- a.Connect(b.Addr()) }()
	go func() { <-start; dialed <- b.Connect(a.Addr()) }()
	close(start)
	for range 2 {
		if err := <-dialed; err != nil {
			t.Fatal(err)
		}
	}
	// A peer may close before sending its own Hello. For each stream at
	// least one side must have observed the actual policy rejection.
	rejected := 0
	for _, side := range []struct {
		p      *PeerNode
		events <-chan observed19
	}{{a, ea}, {b, eb}} {
		for range 2 {
			select {
			case ev := <-side.events:
				if errors.Is(ev.err, ErrRejectPolicyHash) {
					rejected++
				} else if !errors.Is(ev.err, ErrHandshakeClosed) {
					t.Fatalf("unexpected failure: %v", ev.err)
				}
				if ev.pc.score != 0 {
					t.Fatalf("%s scored %d: %v", side.p.Addr(), ev.pc.score, ev.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("missing mutual dial result")
			}
		}
		wait19(t, "no pending handshakes", func() bool { return pending19(side.p) == 0 })
		if side.p.PeerCount() != 0 || side.p.BannedCount() != 0 {
			t.Fatal("incompatible peers registered or banned")
		}
	}
	if rejected < 2 {
		t.Fatalf("only %d policy rejections across two streams", rejected)
	}
}

func TestV10OrdinaryReadDeadline(t *testing.T)     { ordinaryReadDeadline19(t, false) }
func TestV11_19_OrdinaryReadDeadline(t *testing.T) { ordinaryReadDeadline19(t, true) }

func ordinaryReadDeadline19(t *testing.T, v11 bool) {
	const frame = 200 * time.Millisecond
	for _, mode := range []string{"prefix_only", "idle_then_complete"} {
		t.Run(mode, func(t *testing.T) {
			p := listenMode19(t, v11, "server", newUpgradeTestChain(t), func(p *PeerNode) {
				p.IdleReadTimeout = 3 * time.Second
				p.FrameReadTimeout = frame
			})
			defer p.Close()
			c, s := dialMode19(t, v11, p, "deadline-client")
			defer c.Close()
			query := func() {
				t.Helper()
				if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if err := s.clientWrite(c, MsgGetPeers, GetPeersMsg{MaxCount: 1}); err != nil {
					t.Fatal(err)
				}
				for {
					typ, _, err := s.clientRead(c)
					if err != nil {
						t.Fatal(err)
					}
					if typ == MsgPeers {
						break
					}
				}
				if p.PeerCount() != 1 {
					t.Fatal("connection lost")
				}
			}
			// Complete one round trip to ensure readLoop is processing ordinary
			// frames. Both endpoints are at the same height, so no sync batch runs.
			query()
			if mode == "idle_then_complete" {
				time.Sleep(600 * time.Millisecond)
				query()
				return
			}
			length := uint32(1)
			if v11 {
				length += frameTagBytes
			}
			start := time.Now()
			if err := c.SetReadDeadline(start.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := writeFull(c, binary.BigEndian.AppendUint32(nil, length)); err != nil {
				t.Fatal(err)
			}
			// Drain any outstanding startup notifications, waiting for the TCP close.
			_, err := io.Copy(io.Discard, c)
			elapsed := time.Since(start)
			if err != nil || elapsed < frame || elapsed >= time.Second {
				t.Fatalf("prefix only: elapsed=%v peers=%d err=%v", elapsed, p.PeerCount(), err)
			}
			// The encrypted reader can close the socket just before readLoop unregisters it.
			wait19(t, "timed-out peer removed", func() bool { return p.PeerCount() == 0 })
		})
	}
}

func TestV11_19_CloseInterruptsHandshake(t *testing.T) {
	for _, mode := range []string{"inbound", "outbound", "delta"} {
		t.Run(mode, func(t *testing.T) {
			before := runtime.NumGoroutine()
			p := NewPeerNode("local", newUpgradeTestChain(t))
			enable19(t, p)
			p.HandshakeTimeout = 30 * time.Second
			defer p.Close()
			var delta chan error
			if mode == "inbound" {
				start19(t, p)
				c, err := net.DialTimeout("tcp", p.Addr(), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
			} else {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				if err := ln.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				addr := ln.Addr().String()
				if mode == "outbound" {
					if err := p.Connect(addr); err != nil {
						t.Fatal(err)
					}
				} else {
					delta = make(chan error, 1)
					go func() {
						_, _, err := p.syncBaselineDelta(addr, storage.NewCASStore(), ncrypto.Hash{}, ncrypto.Hash{})
						delta <- err
					}()
				}
				c, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
			}
			wait19(t, "pending handshake", func() bool { return pending19(p) == 1 })
			closed := make(chan error, 1)
			deadline := time.After(2 * time.Second)
			go func() { closed <- p.Close() }()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-deadline:
				t.Fatal("Close did not interrupt handshake in 2s")
			}
			if pending19(p) != 0 || p.PeerCount() != 0 || p.nextConnID != 0 {
				t.Fatal("pending or registered connection after Close")
			}
			if delta != nil {
				select {
				case err := <-delta:
					if err == nil {
						t.Fatal("delta sync unexpectedly succeeded")
					}
				case <-deadline:
					t.Fatal("delta sync did not return after Close")
				}
			}
			waitExamCond(t, 2*time.Second, func() bool { return runtime.NumGoroutine() <= before }, fmt.Sprintf("handshake goroutines to exit (baseline %d)", before))
		})
	}
}
