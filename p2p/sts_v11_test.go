package p2p

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"math"
	randv2 "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

func TestV11_18_HandshakeGolden(t *testing.T) {
	fill := func(b byte) [32]byte { return [32]byte(bytes.Repeat([]byte{b}, 32)) }
	i := HelloMsgV11{
		NetworkID: "noegesis-testnet-1", ProtocolVersion: 11, MinPeerVersion: 11, ClientVersion: "noegesis-node/0.9.1",
		ListenAddr: "198.51.100.1:9090", PolicyHash: fill(0x21), GenesisHash: fill(0x22), Height: 42,
		NodePubKey: bytes.Repeat([]byte{0x31}, 4), Nonce: fill(0x41), EphXPub: fill(0x51), EphKEMPub: bytes.Repeat([]byte{0x61}, 4),
	}
	r := i
	r.ListenAddr, r.Height = "198.51.100.2:9090", 43
	r.NodePubKey, r.Nonce, r.EphXPub, r.EphKEMPub = bytes.Repeat([]byte{0x32}, 4), fill(0x42), fill(0x52), nil
	for _, tc := range []struct {
		hello HelloMsgV11
		size  int
		sum   string
	}{
		{i, 226, "a40ce61dcd9612beb2f8dc20fc0e05d91c8e42a16b572911f9c05e2561b675b6"},
		{r, 222, "2b3afa79cc80e53633bd7392067a28af1d5874528107bd7c072dc261b92a4f29"},
	} {
		raw := canonicalHelloBytesV11(tc.hello)
		if len(raw) != tc.size || fmt.Sprintf("%x", sha256.Sum256(raw)) != tc.sum {
			t.Fatalf("hello %d %x", len(raw), sha256.Sum256(raw))
		}
	}
	ct := bytes.Repeat([]byte{0x71}, 4)
	th := transcriptHashV11(i, r, ct)
	if th.Hex() != "add7657ef2c4b4d590d99b4ec9ea50d594dbd2dcbfa23044eccd404e65b45715" {
		t.Fatal(th)
	}
	if rev := transcriptHashV11(r, i, ct); rev == th || rev.Hex() != "c94b5bb3af06f17146f2ca791a5c10b4f0eb575fd480c6e4f09288b35ee30bb4" {
		t.Fatal(rev)
	}
	if got := authMessageV11(authDomainRV11, th); got.Hex() != "ae30e776193b68771198ee775a9a41fb9ac7bbe255c49ca9c9f103d59ab7357e" {
		t.Fatal(got)
	}
	if got := authMessageV11(authDomainIV11, th); got.Hex() != "0430c5e2b552e8599ff4df48e4fbede5aaf519fa944a6fabe823dde414037990" {
		t.Fatal(got)
	}
	x, k := fill(0x81), fill(0x82)
	a, b, err := deriveKeysV11(x[:], k[:], th)
	if err != nil || hex.EncodeToString(a) != v11I2RKey || hex.EncodeToString(b) != v11R2IKey {
		t.Fatalf("keys %x %x %v", a, b, err)
	}
	rev, _, err := deriveKeysV11(k[:], x[:], th)
	if err != nil || bytes.Equal(rev, a) || hex.EncodeToString(rev) != "910dd4365aeb10807f4dde2e9492d23877989031cc6c00e7101afff932f1a747" {
		t.Fatalf("reversed %x %v", rev, err)
	}
	if handshakeContextV11 != "noegesis/v1/sig/p2p-handshake" || MsgHelloAuthV11 != 0x14 {
		t.Fatal("handshake constants")
	}
}

func v11Configs(t *testing.T) (HandshakeConfigV11, HandshakeConfigV11) {
	t.Helper()
	i := HandshakeConfigV11{Identity: p2pKey(t, "item18-I"), NetworkID: "testnet", ProtocolVersion: 11, MinPeerVersion: 11, ClientVersion: "client-i",
		ListenAddr: "127.0.0.1:9001", PolicyHash: ncrypto.Hash{1}, GenesisHash: ncrypto.Hash{2}, Height: 17}
	r := i
	r.Identity, r.ListenAddr, r.ClientVersion, r.Height = p2pKey(t, "item18-R"), "127.0.0.1:9002", "client-r", 19
	return i, r
}

type v11Result struct {
	s   *SessionV11
	err error
}

func v11HandshakePair(t *testing.T, a, b net.Conn, i, r HandshakeConfigV11) (v11Result, v11Result) {
	t.Helper()
	t.Cleanup(func() { a.Close(); b.Close() })
	ic, rc := make(chan v11Result, 1), make(chan v11Result, 1)
	go func() { s, err := HandshakeInitiatorV11(a, i); ic <- v11Result{s, err} }()
	go func() { s, err := HandshakeResponderV11(b, r); rc <- v11Result{s, err} }()
	timeout := time.After(15 * time.Second)
	wait := func(c chan v11Result) v11Result {
		select {
		case result := <-c:
			return result
		case <-timeout:
			t.Fatal("handshake stalled")
			return v11Result{}
		}
	}
	return wait(ic), wait(rc)
}

func v11RequireHandshakeError(t *testing.T, got v11Result, category error) {
	t.Helper()
	if got.s != nil || !errors.Is(got.err, ErrHandshakeV11) || !errors.Is(got.err, category) {
		t.Fatalf("got %v, want %v", got.err, category)
	}
	for _, other := range []error{ErrHandshakeRejected, ErrPeerIdentityMismatch, ErrHandshakeAuth, ErrHandshakeProtocol, ErrHandshakeTimeout, ErrHandshakeClosed} {
		if other != category && errors.Is(got.err, other) {
			t.Fatalf("mixed categories: %v", got.err)
		}
	}
}

// The test relay operates only on the two local test endpoints. It records
// each Hello as sent and optionally changes one frame before delivering it.
type v11Relay struct {
	net.Conn
	sent       int
	hello      HelloMsgV11
	editHello  func(*HelloMsgV11)
	editAuth   func(*HelloAuthMsgV11)
	authWrites atomic.Int32
	closed     atomic.Bool
}

func (c *v11Relay) Close() error { c.closed.Store(true); return c.Conn.Close() }
func (c *v11Relay) Write(p []byte) (int, error) {
	c.sent++
	if c.sent > 2 || len(p) < 5 {
		return c.Conn.Write(p)
	}
	var value any
	switch p[4] {
	case MsgHello:
		if err := gob.NewDecoder(bytes.NewReader(p[5:])).Decode(&c.hello); err != nil {
			return 0, err
		}
		if c.editHello != nil {
			c.editHello(&c.hello)
			value = c.hello
		}
	case MsgHelloAuthV11:
		c.authWrites.Add(1)
		if c.editAuth != nil {
			var auth HelloAuthMsgV11
			if err := gob.NewDecoder(bytes.NewReader(p[5:])).Decode(&auth); err != nil {
				return 0, err
			}
			c.editAuth(&auth)
			value = auth
		}
	}
	if value == nil {
		return c.Conn.Write(p)
	}
	frame, err := encodeWireFrame(p[4], value)
	if err != nil {
		return 0, err
	}
	if err := writeFull(c.Conn, frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

func v11Pipe() (*v11Relay, *v11Relay) {
	a, b := net.Pipe()
	return &v11Relay{Conn: a}, &v11Relay{Conn: b}
}

func v11Connected(t *testing.T, a, b net.Conn, i, r HandshakeConfigV11) (*SessionV11, *SessionV11) {
	t.Helper()
	x, y := v11HandshakePair(t, a, b, i, r)
	if x.err != nil || y.err != nil {
		t.Fatalf("I: %v, R: %v", x.err, y.err)
	}
	if x.s.RemotePeerID() != ncrypto.AddressFromPublicKey(r.Identity.PublicKeyBytes()) || y.s.RemotePeerID() != ncrypto.AddressFromPublicKey(i.Identity.PublicKeyBytes()) {
		t.Fatal("wrong authenticated peer")
	}
	return x.s, y.s
}

func TestV11_18_Interoperability(t *testing.T) {
	for _, transport := range []string{"pipe", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			var a, b net.Conn
			if transport == "pipe" {
				a, b = net.Pipe()
			} else {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				a, err = net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				b, err = ln.Accept()
				if err != nil {
					a.Close()
					t.Fatal(err)
				}
			}
			i, r := v11Configs(t)
			i.ExpectedPeerID = &r.Identity.Address
			left, right := &v11Relay{Conn: a}, &v11Relay{Conn: b}
			x, y := v11Connected(t, left, right, i, r)
			if !reflect.DeepEqual(x.RemoteHello(), right.hello) || !reflect.DeepEqual(y.RemoteHello(), left.hello) {
				t.Fatal("remote Hello differs from wire")
			}
			copyHello := y.RemoteHello()
			copyHello.NodePubKey[0] ^= 1
			copyHello.EphKEMPub[0] ^= 1
			if !reflect.DeepEqual(y.RemoteHello(), left.hello) {
				t.Fatal("RemoteHello aliased session")
			}
			// After the handshake the relay passes ciphertext through untouched.
			if err := a.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := b.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 4)
			stream := func(s *SessionV11, seed uint64, write bool) error {
				rng := randv2.New(randv2.NewPCG(18, seed))
				for j := 0; j < 1000; j++ {
					size := rng.IntN(2048)
					if j == 0 {
						size = 0
					}
					if j == 999 {
						size = MaxFrameBytes - 1
					}
					p := bytes.Repeat([]byte{byte(rng.Uint32())}, size)
					typ := byte(32 + j%200)
					if write {
						if err := s.WriteMsg(typ, p); err != nil {
							return fmt.Errorf("write %d: %w", j, err)
						}
					} else {
						got, data, err := s.ReadMsg()
						if err != nil || got != typ || !bytes.Equal(data, p) {
							return fmt.Errorf("read %d: type %d, length %d, err %v", j, got, len(data), err)
						}
					}
				}
				return nil
			}
			go func() { done <- stream(x, 1, true) }()
			go func() { done <- stream(y, 1, false) }()
			go func() { done <- stream(y, 2, true) }()
			go func() { done <- stream(x, 2, false) }()
			for range 4 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestV11_18_ConcurrentWriters(t *testing.T) {
	a, b := net.Pipe()
	i, r := v11Configs(t)
	x, y := v11Connected(t, a, b, i, r)
	a.SetDeadline(time.Now().Add(10 * time.Second))
	b.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan error, 8)
	for w := range 8 {
		go func() {
			for j := range 40 {
				if err := x.WriteMsg(15, []byte{byte(w), byte(j)}); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	var next [8]byte
	for range 320 {
		typ, p, err := y.ReadMsg()
		if err != nil || typ != 15 || len(p) != 2 || p[0] >= 8 || p[1] != next[p[0]] {
			t.Fatalf("order: %x %v", p, err)
		}
		next[p[0]]++
	}
	for range 8 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestV11_18_HelloValidation(t *testing.T) {
	i, r := v11Configs(t)
	for _, version := range []uint32{11, 12} {
		cfg := i
		cfg.ProtocolVersion = version
		a, b := v11Pipe()
		v11Connected(t, a, b, cfg, r)
	}
	for _, tc := range []struct {
		name string
		want error
		edit func(*HelloMsgV11)
	}{
		{"network", ErrRejectNetworkID, func(h *HelloMsgV11) { h.NetworkID += "x" }},
		{"version", ErrRejectProtocolVersion, func(h *HelloMsgV11) { h.ProtocolVersion = 10 }},
		{"policy", ErrRejectPolicyHash, func(h *HelloMsgV11) { h.PolicyHash[0] ^= 1 }},
		{"genesis", ErrRejectGenesisHash, func(h *HelloMsgV11) { h.GenesisHash[0] ^= 1 }},
		{"empty node key", ErrRejectNodePubKey, func(h *HelloMsgV11) { h.NodePubKey = nil }},
		{"short node key", ErrRejectNodePubKey, func(h *HelloMsgV11) { h.NodePubKey = h.NodePubKey[:ncrypto.PublicKeySize-1] }},
		{"long node key", ErrRejectNodePubKey, func(h *HelloMsgV11) { h.NodePubKey = append(h.NodePubKey, 0) }},
		{"empty KEM", ErrRejectEphKEMPub, func(h *HelloMsgV11) { h.EphKEMPub = nil }},
		{"short KEM", ErrRejectEphKEMPub, func(h *HelloMsgV11) { h.EphKEMPub = h.EphKEMPub[:1183] }},
		{"long KEM", ErrRejectEphKEMPub, func(h *HelloMsgV11) { h.EphKEMPub = append(h.EphKEMPub, 0) }},
		{"invalid KEM", ErrRejectEphKEMPub, func(h *HelloMsgV11) { h.EphKEMPub = bytes.Repeat([]byte{0xff}, 1184) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := v11Pipe()
			a.editHello = tc.edit
			x, y := v11HandshakePair(t, a, b, i, r)
			v11RequireHandshakeError(t, y, ErrHandshakeRejected)
			requireRejectReason(t, y.err, tc.want)
			// Reject a malformed size before asking ML-KEM to parse the key.
			switch tc.name {
			case "empty KEM", "short KEM", "long KEM":
				if !strings.Contains(y.err.Error(), "EphKEMPub length") {
					t.Fatalf("late rejection: %v", y.err)
				}
			}
			if x.err == nil || !a.closed.Load() || !b.closed.Load() {
				t.Fatal("failure did not close both endpoints")
			}
		})
	}
	a, b := v11Pipe()
	b.editHello = func(h *HelloMsgV11) { h.EphKEMPub = []byte{1} }
	x, y := v11HandshakePair(t, a, b, i, r)
	v11RequireHandshakeError(t, x, ErrHandshakeRejected)
	requireRejectReason(t, x.err, ErrRejectEphKEMPub)
	if y.err == nil || !a.closed.Load() || !b.closed.Load() {
		t.Fatal("responder KEM failure did not close both endpoints")
	}
	a, b = v11Pipe()
	a.editHello = func(h *HelloMsgV11) { h.EphXPub = [32]byte{} }
	_, y = v11HandshakePair(t, a, b, i, r)
	v11RequireHandshakeError(t, y, ErrHandshakeAuth)
}

func TestV11_18_PeerIdentityAndTranscript(t *testing.T) {
	i, r := v11Configs(t)
	a, b := v11Pipe()
	bad := i
	bad.ExpectedPeerID = &i.Identity.Address
	x, _ := v11HandshakePair(t, a, b, bad, r)
	v11RequireHandshakeError(t, x, ErrPeerIdentityMismatch)
	if a.authWrites.Load() != 0 || !a.closed.Load() {
		t.Fatal("sent auth or kept connection after wrong identity")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{"I", "R"} {
		for _, tc := range []struct {
			name string
			edit func(*HelloMsgV11)
		}{
			{"listen", func(h *HelloMsgV11) { h.ListenAddr += "0" }},
			{"height", func(h *HelloMsgV11) { h.Height++ }},
			{"nonce", func(h *HelloMsgV11) { h.Nonce[0] ^= 1 }},
			{"ephemeral X", func(h *HelloMsgV11) { copy(h.EphXPub[:], key.PublicKey().Bytes()) }},
			{"ephemeral KEM", func(h *HelloMsgV11) { h.EphKEMPub = dk.EncapsulationKey().Bytes() }},
		} {
			t.Run(side+"/"+tc.name, func(t *testing.T) {
				a, b := v11Pipe()
				if side == "I" {
					a.editHello = tc.edit
				} else {
					b.editHello = tc.edit
				}
				x, y := v11HandshakePair(t, a, b, i, r)
				category := ErrHandshakeAuth
				if side == "R" && tc.name == "ephemeral KEM" {
					category = ErrHandshakeRejected
				}
				v11RequireHandshakeError(t, x, category)
				if y.err == nil || !a.closed.Load() || !b.closed.Load() {
					t.Fatal("altered handshake succeeded")
				}
			})
		}
	}
	for _, wrongRole := range []bool{true, false} {
		a, b := v11Pipe()
		b.editAuth = func(auth *HelloAuthMsgV11) {
			th := transcriptHashV11(a.hello, b.hello, auth.KEMCiphertext)
			signer, domain := i.Identity, authDomainRV11
			if wrongRole {
				signer, domain = r.Identity, authDomainIV11
			}
			msg := authMessageV11(domain, th)
			sig, err := signer.SignDeterministic(handshakeContextV11, msg[:])
			if err != nil {
				t.Error(err)
			}
			auth.Signature = sig
		}
		x, _ := v11HandshakePair(t, a, b, i, r)
		v11RequireHandshakeError(t, x, ErrHandshakeAuth)
	}
	// An unchanged handshake reaches the session phase. An unrelated valid
	// frame from the fixed test vectors must fail in either direction.
	for _, toI := range []bool{false, true} {
		a, b := v11Pipe()
		x, y := v11Connected(t, a, b, i, r)
		dest, link, raw := y, a.Conn, v11I0
		if toI {
			dest, link, raw = x, b.Conn, v11R0
		}
		frame := v11Hex(t, raw)
		done := make(chan error, 1)
		go func() { done <- writeFull(link, frame) }()
		if _, _, err := dest.ReadMsg(); !errors.Is(err, ErrFrameAuthFailed) {
			t.Fatalf("injected frame: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestV11_18_AuthValidation(t *testing.T) {
	i, r := v11Configs(t)
	for _, n := range []int{0, 1087} {
		a, b := v11Pipe()
		b.editAuth = func(h *HelloAuthMsgV11) { h.KEMCiphertext = h.KEMCiphertext[:n] }
		x, _ := v11HandshakePair(t, a, b, i, r)
		v11RequireHandshakeError(t, x, ErrHandshakeAuth)
		if !strings.Contains(x.err.Error(), "ciphertext length") {
			t.Fatalf("late rejection: %v", x.err)
		}
	}
	for _, edit := range []func(*HelloAuthMsgV11){
		func(h *HelloAuthMsgV11) { h.KEMCiphertext = []byte{1} },
		func(h *HelloAuthMsgV11) { h.Signature[0] ^= 1 },
	} {
		a, b := v11Pipe()
		a.editAuth = edit
		_, y := v11HandshakePair(t, a, b, i, r)
		v11RequireHandshakeError(t, y, ErrHandshakeAuth)
	}
}

// v11ScriptedPeer drives only the local protocol parser via an unbuffered pipe.
// An independent watchdog bounds regressions even when deadlines are removed.
func v11ScriptedPeer(t *testing.T, initiator bool, limit time.Duration, script func(net.Conn), want error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	i, r := v11Configs(t)
	i.Timeout, r.Timeout = limit, limit
	start := time.Now()
	done := make(chan v11Result, 1)
	go func() {
		var result v11Result
		if initiator {
			result.s, result.err = HandshakeInitiatorV11(a, i)
		} else {
			result.s, result.err = HandshakeResponderV11(a, r)
		}
		done <- result
	}()
	bound := 5 * time.Second
	if want == ErrHandshakeTimeout {
		bound = 2 * time.Second
	}
	b.SetDeadline(start.Add(bound))
	script(b)
	select {
	case got := <-done:
		v11RequireHandshakeError(t, got, want)
		if time.Since(start) >= bound {
			t.Fatalf("exceeded %v", bound)
		}
	case <-time.After(time.Until(start.Add(bound))):
		t.Fatalf("handshake exceeded %v", bound)
	}
}

func v11ScriptHello(t *testing.T, c net.Conn) {
	t.Helper()
	var h HelloMsgV11
	if err := readHandshakeV11(c, MsgHello, &h); err != nil {
		t.Fatal(err)
	}
	h.EphKEMPub = nil
	if err := writeHandshakeV11(c, MsgHello, h); err != nil {
		t.Fatal(err)
	}
}

func TestV11_18_HandshakeProtocolAndLimits(t *testing.T) {
	v11ScriptedPeer(t, false, 10*time.Second, func(c net.Conn) {
		if err := writeHandshakeV11(c, MsgHello, HelloMsgV11{NetworkID: "wrong"}); err != nil {
			t.Fatal(err)
		}
	}, ErrHandshakeRejected)
	for _, n := range []uint32{0, 16385, math.MaxUint32} {
		v11ScriptedPeer(t, false, 10*time.Second, func(c net.Conn) {
			if err := writeFull(c, binary.BigEndian.AppendUint32(nil, n)); err != nil {
				t.Fatal(err)
			}
		}, ErrHandshakeProtocol)
	}
	for _, raw := range [][]byte{{0, 0, 0, 1, 0x14}, {0, 0, 0, 1, 0x0f}, {0, 0, 0, 3, 1, 0xff, 0xff}} {
		v11ScriptedPeer(t, false, 10*time.Second, func(c net.Conn) {
			if err := writeFull(c, raw); err != nil {
				t.Fatal(err)
			}
		}, ErrHandshakeProtocol)
	}
	for _, typ := range []byte{MsgHello, 0x0f} {
		v11ScriptedPeer(t, true, 10*time.Second, func(c net.Conn) {
			v11ScriptHello(t, c)
			if err := writeFull(c, []byte{0, 0, 0, 1, typ}); err != nil {
				t.Fatal(err)
			}
		}, ErrHandshakeProtocol)
	}
	// The gob string length prefix has the same width throughout this range.
	h := HelloMsgV11{ClientVersion: strings.Repeat("c", 15000)}
	raw, err := encodeWireFrame(MsgHello, h)
	if err != nil {
		t.Fatal(err)
	}
	h.ClientVersion += strings.Repeat("c", 16384-(len(raw)-4))
	var buf bytes.Buffer
	if err := writeHandshakeV11(&buf, MsgHello, h); err != nil || buf.Len() != 16388 {
		t.Fatalf("maximum frame %d: %v", buf.Len(), err)
	}
	var got HelloMsgV11
	if err := readHandshakeV11(&buf, MsgHello, &got); err != nil || got.ClientVersion != h.ClientVersion {
		t.Fatalf("maximum decode: %v", err)
	}
	h.ClientVersion += "x"
	if err := writeHandshakeV11(&buf, MsgHello, h); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
}

func TestV11_18_Deadline(t *testing.T) {
	const limit = 300 * time.Millisecond
	for _, step := range []int{0, 1, 2} {
		v11ScriptedPeer(t, true, limit, func(c net.Conn) {
			if step == 0 {
				return
			}
			v11ScriptHello(t, c)
			if step == 2 {
				if err := writeFull(c, []byte{0, 0, 0, 10, 0x14, 1, 2, 3, 4}); err != nil {
					t.Fatal(err)
				}
			}
		}, ErrHandshakeTimeout)
	}
	i, r := v11Configs(t)
	i.Timeout, r.Timeout = limit, limit
	a, b := net.Pipe()
	x, y := v11Connected(t, a, b, i, r)
	time.Sleep(limit + 50*time.Millisecond)
	for _, pair := range [][2]*SessionV11{{x, y}, {y, x}} {
		done := make(chan error, 1)
		go func() { done <- pair[0].WriteMsg(15, nil) }()
		if typ, _, err := pair[1].ReadMsg(); err != nil || typ != 15 {
			t.Fatalf("idle session: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestV11_18_ConfigRejectedBeforeIO(t *testing.T) {
	i, r := v11Configs(t)
	i.Identity = nil
	r.ExpectedPeerID = &r.Identity.Address
	for _, init := range []bool{true, false} {
		// No embedded connection: even SetDeadline would panic.
		c := new(v11FrameConn)
		var got v11Result
		if init {
			got.s, got.err = HandshakeInitiatorV11(c, i)
		} else {
			got.s, got.err = HandshakeResponderV11(c, r)
		}
		v11RequireHandshakeError(t, got, ErrHandshakeRejected)
		requireRejectReason(t, got.err, nil)
		if c.reads != 0 || c.buf.Len() != 0 || !c.closed {
			t.Fatal("configuration rejection performed I/O or failed to close")
		}
	}
}

// Resolve methods by declaration so unrelated Close methods are not flagged.
// The repository-wide identifier scan also covers build-tagged files and other
// packages: any use of a session outside p2p requires a guarded package symbol.
func TestV11_18_ProductionCodeDoesNotReferenceV11SessionSymbols(t *testing.T) {
	fset := token.NewFileSet()
	allowedFiles := map[string]bool{filepath.Join("..", "p2p", "peer_v11.go"): true}
	targets := map[string]bool{filepath.Join("..", "p2p", "sts_v11.go"): true, filepath.Join("..", "p2p", "aead_v11.go"): true}
	names, methods := map[string]bool{}, map[string]bool{}
	var files []*ast.File
	for path := range targets {
		src, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, src)
		for _, decl := range src.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() {
					if d.Recv == nil {
						names[d.Name.Name] = true
					} else {
						methods[d.Name.Name] = true
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							names[s.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.IsExported() {
								names[id.Name] = true
							}
						}
					}
				}
			}
		}
	}
	if len(names) < 18 || len(methods) < 5 || !methods["Close"] {
		t.Fatalf("missing declarations: %v %v", names, methods)
	}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if targets[path] || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && names[id.Name] && !allowedFiles[path] {
				t.Errorf("%s references %s", fset.Position(id.Pos()), id.Name)
			}
			return true
		})
		if filepath.Dir(path) == filepath.Join("..", "p2p") {
			match, err := build.Default.MatchFile(".", d.Name())
			if err != nil {
				return err
			}
			if match {
				files = append(files, f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Use module-aware export data for the local crypto and ledger packages.
	out, err := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok {
			exports[path] = file
		}
	}
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	cfg := types.Config{Importer: imp}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	if _, err := cfg.Check("github.com/noegesis/noegesis/p2p", fset, files, info); err != nil {
		t.Fatal(err)
	}
	for id, obj := range info.Uses {
		if methods[id.Name] && targets[fset.Position(obj.Pos()).Filename] && !targets[fset.Position(id.Pos()).Filename] && !allowedFiles[fset.Position(id.Pos()).Filename] {
			t.Errorf("%s references SessionV11.%s", fset.Position(id.Pos()), id.Name)
		}
	}
}

func TestV11_18_V10HelloControl(t *testing.T) {
	typ := reflect.TypeOf(HelloMsg{})
	want := []string{"PeerID", "NetworkID", "ProtocolVersion", "MinPeerVersion", "ClientVersion", "ListenAddr", "PolicyHash", "GenesisHash", "Height"}
	if typ.NumField() != len(want) || CurrentProtocolVersion != 10 {
		t.Fatalf("unexpected v10 layout or version: %v / %d", typ, CurrentProtocolVersion)
	}
	for j, name := range want {
		if typ.Field(j).Name != name {
			t.Fatalf("field %d: %s", j, typ.Field(j).Name)
		}
	}
	if _, ok := reflect.TypeOf(HelloMsgV11{}).FieldByName("PeerID"); ok {
		t.Fatal("v11 must derive the authenticated peer ID")
	}
}

func requireRejectReason(t *testing.T, err, want error) {
	t.Helper()
	for _, reason := range []error{ErrRejectNetworkID, ErrRejectProtocolVersion, ErrRejectPolicyHash, ErrRejectGenesisHash, ErrRejectNodePubKey, ErrRejectEphKEMPub, ErrRejectEphXPub} {
		if errors.Is(err, reason) != (reason == want) {
			t.Fatalf("got %v, want only %v", err, want)
		}
	}
}

func TestV11_18_EphXPubValidation(t *testing.T) {
	i, r := v11Configs(t)
	// NewPublicKey only checks the length for X25519. Even all zeroes
	// pass the fixed [32]byte field here and fail later at ECDH.
	h := HelloMsgV11{NetworkID: r.NetworkID, ProtocolVersion: r.ProtocolVersion, PolicyHash: r.PolicyHash, GenesisHash: r.GenesisHash, NodePubKey: r.Identity.PublicKeyBytes()}
	pub, _, err := validateHelloV11(i, h, true)
	if err != nil || pub == nil {
		t.Fatalf("unexpected key rejection: %v", err)
	}
	if !errors.Is(ErrRejectEphXPub, ErrHandshakeRejected) || !errors.Is(ErrRejectEphXPub, ErrHandshakeV11) {
		t.Fatal("missing rejection parent")
	}
	requireRejectReason(t, ErrRejectEphXPub, ErrRejectEphXPub)
}

func TestV11_18_HandshakeClosedTCP(t *testing.T) {
	for _, initiator := range []bool{true, false} {
		for _, stage := range []string{"before_hello", "partial_hello", "after_hello", "partial_auth"} {
			for _, reset := range []bool{false, true} {
				t.Run(fmt.Sprintf("initiator=%t/%s/reset=%t", initiator, stage, reset), func(t *testing.T) {
					ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer ln.Close()
					local, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
					if err != nil {
						t.Fatal(err)
					}
					defer local.Close()
					peer, err := ln.AcceptTCP()
					if err != nil {
						t.Fatal(err)
					}
					defer peer.Close()
					if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
						t.Fatal(err)
					}
					i, r := v11Configs(t)
					done := make(chan v11Result, 1)
					go func() {
						var res v11Result
						if initiator {
							res.s, res.err = HandshakeInitiatorV11(local, i)
						} else {
							res.s, res.err = HandshakeResponderV11(local, r)
						}
						done <- res
					}()
					// Consume the local Hello even when sending no bytes, so a graceful
					// close is not turned into a reset by unread data on the scripted side.
					var h HelloMsgV11
					if err := readHandshakeV11(peer, MsgHello, &h); err != nil {
						t.Fatal(err)
					}
					half := func(typ byte, v any) {
						t.Helper()
						frame, err := encodeWireFrame(typ, v)
						if err != nil {
							t.Fatal(err)
						}
						if err := writeFull(peer, frame[:len(frame)/2]); err != nil {
							t.Fatal(err)
						}
					}
					if stage != "before_hello" {
						h.EphKEMPub = nil
						if !initiator {
							dk, err := mlkem.GenerateKey768()
							if err != nil {
								t.Fatal(err)
							}
							h.EphKEMPub = dk.EncapsulationKey().Bytes()
						}
						if stage == "partial_hello" {
							half(MsgHello, h)
						} else {
							if err := writeHandshakeV11(peer, MsgHello, h); err != nil {
								t.Fatal(err)
							}
							if !initiator {
								if err := readHandshakeV11(peer, MsgHelloAuthV11, new(HelloAuthMsgV11)); err != nil {
									t.Fatal(err)
								}
							}
							if stage == "partial_auth" {
								half(MsgHelloAuthV11, HelloAuthMsgV11{Signature: make([]byte, 256)})
							}
						}
					}
					if reset {
						if err := peer.SetLinger(0); err != nil {
							t.Fatal(err)
						}
					}
					if err := peer.Close(); err != nil {
						t.Fatal(err)
					}
					select {
					case got := <-done:
						v11RequireHandshakeError(t, got, ErrHandshakeClosed)
					case <-time.After(5 * time.Second):
						t.Fatal("handshake did not exit on close")
					}
				})
			}
		}
	}
}

// Model a blocked read that wakes only because the Hello writer closed
// the socket. TCP alone cannot force this particular scheduling order.
type failedHelloWriter struct{ net.Conn }

func (c failedHelloWriter) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "tcp", Err: handshakeReset}
}
func (c failedHelloWriter) Read(b []byte) (int, error) {
	_, _ = c.Conn.Read(b)
	return 0, net.ErrClosed
}

func TestV11_18_HelloWriterReset(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	i, _ := v11Configs(t)
	s, err := HandshakeInitiatorV11(failedHelloWriter{a}, i)
	v11RequireHandshakeError(t, v11Result{s, err}, ErrHandshakeClosed)
	if !errors.Is(err, handshakeReset) {
		t.Fatal("original write failure lost")
	}
}

func TestV11_18_ProtocolBeforeClose(t *testing.T) {
	// A complete frame with empty gob payload returns io.EOF from the
	// decoder. It must not be mistaken for a transport closure.
	for _, typ := range []byte{MsgHello, MsgHelloAuthV11} {
		v11ScriptedPeer(t, false, 5*time.Second, func(c net.Conn) {
			if err := writeFull(c, []byte{0, 0, 0, 1, typ}); err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
		}, ErrHandshakeProtocol)
	}
}
