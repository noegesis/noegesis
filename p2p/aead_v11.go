package p2p

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

var (
	ErrFrameAuthFailed = errors.New("p2p: frame authentication failed")
	ErrNonceExhausted  = errors.New("p2p: session nonce exhausted")
	ErrSessionClosed   = errors.New("p2p: session closed")
	ErrSessionProtocol = errors.New("p2p: invalid session frame")
)

const (
	dirI2R        byte = 0x01
	dirR2I        byte = 0x02
	frameTagBytes      = 16
)

type frameDirectionV11 struct {
	aead cipher.AEAD
	dir  byte
	seq  uint64
}

// SessionV11 is a single authenticated connection (SPEC-003 §4.2 #4).
// One reader and multiple writers may operate concurrently. Only the caller
// sets post-handshake read deadlines. Test-only until plan item 22.
type SessionV11 struct {
	conn       net.Conn
	remote     HelloMsgV11
	send, recv frameDirectionV11
	writeMu    sync.Mutex
	closed     atomic.Bool
}

func newSessionV11(conn net.Conn, remote HelloMsgV11, initiator bool, i2r, r2i []byte) (*SessionV11, error) {
	direction := func(key []byte, dir byte) (frameDirectionV11, error) {
		if len(key) != 32 {
			return frameDirectionV11{}, errors.New("p2p: expected AES-256 session key")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return frameDirectionV11{}, err
		}
		aead, err := cipher.NewGCM(block)
		return frameDirectionV11{aead: aead, dir: dir}, err
	}
	send, err := direction(i2r, dirI2R)
	if err != nil {
		return nil, err
	}
	recv, err := direction(r2i, dirR2I)
	if err != nil {
		return nil, err
	}
	if !initiator {
		send, recv = recv, send
	}
	return &SessionV11{conn: conn, remote: remote, send: send, recv: recv}, nil
}

// RemotePeerID derives the peer ID from the authenticated identity key.
func (s *SessionV11) RemotePeerID() ncrypto.Address {
	return ncrypto.AddressFromPublicKey(s.remote.NodePubKey)
}

// RemoteHello returns an independent copy of the authenticated Hello.
func (s *SessionV11) RemoteHello() HelloMsgV11 {
	h := s.remote
	h.NodePubKey = bytes.Clone(h.NodePubKey)
	h.EphKEMPub = bytes.Clone(h.EphKEMPub)
	return h
}

func frameNonceV11(seq uint64) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func frameAADV11(dir byte, seq uint64) []byte {
	aad := append([]byte("noegesis/v1/p2p-frame"), 0, dir)
	return binary.BigEndian.AppendUint64(aad, seq)
}

// Close also interrupts blocked reads and writes without taking writeMu.
func (s *SessionV11) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	return s.conn.Close()
}

func (s *SessionV11) fail(err error) error {
	_ = s.Close()
	return err
}

// WriteMsg serializes sealing and writing together so sequence order is wire order.
func (s *SessionV11) WriteMsg(msgType byte, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return ErrSessionClosed
	}
	d := &s.send
	if d.seq == math.MaxUint64 {
		return s.fail(ErrNonceExhausted)
	}
	if len(payload) >= MaxFrameBytes {
		return ErrFrameTooLarge
	}
	// Reserve the length prefix and seal in place over the plaintext.
	frame := make([]byte, 5+len(payload), 5+len(payload)+frameTagBytes)
	frame[4] = msgType
	copy(frame[5:], payload)
	nonce := frameNonceV11(d.seq)
	frame = d.aead.Seal(frame[:4], nonce[:], frame[4:], frameAADV11(d.dir, d.seq))
	d.seq++
	binary.BigEndian.PutUint32(frame[:4], uint32(len(frame)-4))
	if err := writeFull(s.conn, frame); err != nil {
		return s.fail(err)
	}
	return nil
}

// The single reader alternates readLength and readBody. A validated length
// may pass to the sync consumer without advancing the receive sequence.
func (s *SessionV11) readLength() (int, error) {
	if s.closed.Load() {
		return 0, ErrSessionClosed
	}
	if s.recv.seq == math.MaxUint64 {
		return 0, s.fail(ErrNonceExhausted)
	}
	var prefix [4]byte
	if _, err := io.ReadFull(s.conn, prefix[:]); err != nil {
		return 0, s.fail(err)
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n < 1+frameTagBytes || n > MaxFrameBytes+frameTagBytes {
		return 0, s.fail(fmt.Errorf("%w: %w: cipherLen=%d", ErrSessionProtocol, ErrFrameTooLarge, n))
	}
	return int(n), nil
}

// Grow only as data arrives. Leave room for the tag at power-of-two boundaries.
func (s *SessionV11) readBody(n int) (byte, []byte, error) {
	buf := make([]byte, min(n, 64*1024))
	for offset := 0; ; {
		if _, err := io.ReadFull(s.conn, buf[offset:]); err != nil {
			return 0, nil, s.fail(err)
		}
		if len(buf) == n {
			break
		}
		offset = len(buf)
		next := make([]byte, min(n, 2*offset+frameTagBytes))
		copy(next, buf)
		buf = next
	}
	d := &s.recv
	nonce := frameNonceV11(d.seq)
	plain, err := d.aead.Open(buf[:0], nonce[:], buf, frameAADV11(d.dir, d.seq))
	if err != nil {
		return 0, nil, s.fail(ErrFrameAuthFailed)
	}
	d.seq++
	if plain[0] == MsgHello || plain[0] == MsgHelloAuthV11 {
		return 0, nil, s.fail(ErrSessionProtocol)
	}
	return plain[0], plain[1:], nil
}

// ReadMsg authenticates one frame before exposing its message type or payload.
func (s *SessionV11) ReadMsg() (byte, []byte, error) {
	n, err := s.readLength()
	if err != nil {
		return 0, nil, err
	}
	return s.readBody(n)
}
