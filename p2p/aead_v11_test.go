package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"testing"
)

// A memory connection for checking exact wire bytes and supplied read buffers.
type v11FrameConn struct {
	net.Conn
	buf          bytes.Buffer
	closed       bool
	firstBodyCap int
	reads        int
}

func (c *v11FrameConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 2 {
		c.firstBodyCap = cap(p)
	}
	return c.buf.Read(p)
}
func (c *v11FrameConn) Write(p []byte) (int, error) { return c.buf.Write(p) }
func (c *v11FrameConn) Close() error                { c.closed = true; return nil }

func v11Hex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	v11I2RKey = "bc2d440beda8cc83bcc1a821485910989738d67a964d1651bec98b2a667c8e1f"
	v11R2IKey = "433798cfeabce83aee4649d678eb89fd49b4437866303e618870a2f7d7d053e1"
	v11I0     = "000000190bc838ad39d0280fc2945e105cf5a0f13c8bc781ffff1690a5"
	v11I1     = "00000019847c57ffc4e53d2924f462fc7739b73437d8d551c8b9eb534f"
	v11R0     = "0000001907f3987f503b6215eab5e9ba768b1c8f80ed0043aaa402d762"
)

func v11FrameSession(t *testing.T, c net.Conn, initiator bool) *SessionV11 {
	t.Helper()
	s, err := newSessionV11(c, HelloMsgV11{}, initiator, v11Hex(t, v11I2RKey), v11Hex(t, v11R2IKey))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestV11_18_FrameGolden(t *testing.T) {
	if got := hex.EncodeToString(frameAADV11(1, 0)); got != "6e6f6567657369732f76312f7032702d6672616d6500010000000000000000" {
		t.Fatal(got)
	}
	if got := hex.EncodeToString(frameAADV11(2, math.MaxUint64-1)); got != "6e6f6567657369732f76312f7032702d6672616d650002fffffffffffffffe" {
		t.Fatal(got)
	}
	n := frameNonceV11(1)
	if hex.EncodeToString(n[:]) != "000000000000000000000001" {
		t.Fatalf("nonce %x", n)
	}
	for _, initiator := range []bool{true, false} {
		c := new(v11FrameConn)
		sender, receiver := v11FrameSession(t, c, initiator), v11FrameSession(t, c, !initiator)
		frames := []string{v11I0, v11I1}
		if !initiator {
			frames = []string{v11R0}
		}
		for _, want := range frames {
			if err := sender.WriteMsg(0x0f, []byte("noegesis")); err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(c.buf.Bytes()); got != want {
				t.Fatalf("frame %s, want %s", got, want)
			}
			typ, payload, err := receiver.ReadMsg()
			if typ != 0x0f || string(payload) != "noegesis" || err != nil {
				t.Fatalf("read %d %q %v", typ, payload, err)
			}
		}
	}
}

func v11AssertClosed(t *testing.T, s *SessionV11, c *v11FrameConn) {
	t.Helper()
	if !c.closed {
		t.Fatal("connection still open")
	}
	if _, _, err := s.ReadMsg(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("read after close: %v", err)
	}
	if err := s.WriteMsg(15, nil); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestV11_18_FrameLimits(t *testing.T) {
	for _, n := range []uint32{0, 16, MaxFrameBytes + 17, math.MaxUint32} {
		c := new(v11FrameConn)
		c.buf.Write(binary.BigEndian.AppendUint32(nil, n))
		s := v11FrameSession(t, c, false)
		if _, _, err := s.ReadMsg(); !errors.Is(err, ErrSessionProtocol) || c.reads != 1 {
			t.Fatalf("length %d: %v, reads %d", n, err, c.reads)
		}
		v11AssertClosed(t, s, c)
	}
	// Supply only the length. The injected reader observes the actual backing
	// array capacity offered to the first body read, then reports EOF.
	c := new(v11FrameConn)
	c.buf.Write(binary.BigEndian.AppendUint32(nil, 16<<20))
	s := v11FrameSession(t, c, false)
	if _, _, err := s.ReadMsg(); !errors.Is(err, io.EOF) || c.firstBodyCap <= 0 || c.firstBodyCap > 64<<10 {
		t.Fatalf("first allocation %d, err %v", c.firstBodyCap, err)
	}
	c = new(v11FrameConn)
	if err := v11FrameSession(t, c, true).WriteMsg(15, make([]byte, MaxFrameBytes)); !errors.Is(err, ErrFrameTooLarge) || c.buf.Len() != 0 {
		t.Fatalf("oversize write: %v", err)
	}
}

func TestV11_18_FrameIntegrity(t *testing.T) {
	for _, tc := range []struct {
		name, raw            string
		flip                 int
		initiator, readFirst bool
	}{
		{"ciphertext", v11I0, 4, false, false}, {"tag", v11I0, 28, false, false},
		{"replay", v11I0 + v11I0, -1, false, true}, {"omission", v11I1, -1, false, false},
		{"reorder", v11I1 + v11I0, -1, false, false}, {"reflection", v11I0, -1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := v11Hex(t, tc.raw)
			if tc.flip >= 0 {
				raw[tc.flip] ^= 1
			}
			c := new(v11FrameConn)
			c.buf.Write(raw)
			s := v11FrameSession(t, c, tc.initiator)
			if tc.readFirst {
				if _, _, err := s.ReadMsg(); err != nil {
					t.Fatal(err)
				}
			}
			if _, p, err := s.ReadMsg(); !errors.Is(err, ErrFrameAuthFailed) || p != nil {
				t.Fatalf("got %x, %v", p, err)
			}
			v11AssertClosed(t, s, c)
		})
	}
}

func TestV11_18_DuplicateHandshake(t *testing.T) {
	for _, typ := range []byte{0x01, 0x14} {
		c := new(v11FrameConn)
		a, b := v11FrameSession(t, c, true), v11FrameSession(t, c, false)
		if err := a.WriteMsg(typ, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := b.ReadMsg(); !errors.Is(err, ErrSessionProtocol) {
			t.Fatalf("type %x: %v", typ, err)
		}
		v11AssertClosed(t, b, c)
	}
}

func TestV11_18_NonceExhaustion(t *testing.T) {
	send, recv := new(v11FrameConn), new(v11FrameConn)
	a, b := v11FrameSession(t, send, true), v11FrameSession(t, recv, false)
	a.send.seq, b.recv.seq = math.MaxUint64-1, math.MaxUint64-1
	if err := a.WriteMsg(15, nil); err != nil {
		t.Fatal(err)
	}
	recv.buf.Write(send.buf.Bytes())
	if typ, p, err := b.ReadMsg(); typ != 15 || len(p) != 0 || err != nil {
		t.Fatalf("last frame: %d %x %v", typ, p, err)
	}
	if err := a.WriteMsg(15, nil); !errors.Is(err, ErrNonceExhausted) {
		t.Fatal(err)
	}
	v11AssertClosed(t, a, send)
	if _, _, err := b.ReadMsg(); !errors.Is(err, ErrNonceExhausted) {
		t.Fatal(err)
	}
	v11AssertClosed(t, b, recv)
}
