package brainfetch

import (
	"bytes"
	"context"
	"encoding/gob"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/p2p"
)

const (
	getTable   byte = 0x04
	tableNode  byte = 0x05
	getWeight  byte = 0x06
	weightNode byte = 0x07
	brainHave  byte = 0x18
)

// The download library does not import concrete session types or own a
// handshake. The caller provides an already authenticated connection.
type messageWriter interface {
	WriteMsg(byte, []byte) error
}

type authenticatedSession interface {
	messageWriter
	RemotePeerID() ncrypto.Address
	ReadMsg() (byte, []byte, error)
	Close() error
}

// SessionPeer adapts an exclusively owned authenticated session to the
// requester. Never share its reader with a v11 read loop: the message codes
// overlap. Attestation and prior announcements are supplied by the caller.
func SessionPeer(s authenticatedSession, attester, have bool) Peer {
	return Peer{ID: s.RemotePeerID(), Attester: attester, Have: have, Source: &sessionSource{session: s, slot: make(chan struct{}, 1)}}
}

type sessionSource struct {
	session authenticatedSession
	slot    chan struct{}
	score   atomic.Int32
	latest  atomic.Pointer[BrainHave]
}

// Match the existing malformed-frame penalty. Quarantine within a download
// is immediate, and the score persists across downloads on the same peer.
func (s *sessionSource) Penalize() {
	if s.score.Add(50) >= p2p.DefaultBanThreshold {
		_ = s.session.Close()
	}
}

func (s *sessionSource) exchange(ctx context.Context, code byte, q, r any) error {
	select {
	case s.slot <- struct{}{}:
		defer func() { <-s.slot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(q); err != nil {
		return err
	}
	// Interrupt blocked reads and writes. A reply to a timed-out request
	// must never be confused with the next request on this connection.
	stop := context.AfterFunc(ctx, func() { _ = s.session.Close() })
	defer stop()
	if err := s.session.WriteMsg(code, b.Bytes()); err != nil {
		return err
	}
	typ, raw, err := s.session.ReadMsg()
	if err != nil {
		return err
	}
	// A peer can update its inventory while a request is outstanding.
	// Keep at most one 64-root hint, never use it to authenticate data.
	for typ == brainHave {
		var hint BrainHave
		if err := decode(raw, &hint); err != nil || len(hint.Roots) > 64 {
			return ErrInvalidNode
		}
		s.latest.Store(&hint)
		typ, raw, err = s.session.ReadMsg()
		if err != nil {
			return err
		}
	}
	if typ != code+1 {
		return ErrInvalidNode
	}
	return decode(raw, r)
}

func decode(raw []byte, r any) error {
	rd := bytes.NewReader(raw)
	if err := gob.NewDecoder(rd).Decode(r); err != nil || rd.Len() != 0 {
		return ErrInvalidNode
	}
	return nil
}
func (s *sessionSource) Table(ctx context.Context, q TableRequest) (TableNode, error) {
	var r TableNode
	err := s.exchange(ctx, getTable, q, &r)
	return r, err
}
func (s *sessionSource) Weight(ctx context.Context, q WeightRequest) (WeightNode, error) {
	var r WeightNode
	err := s.exchange(ctx, getWeight, q, &r)
	return r, err
}

// BrainHave is an inventory hint. The caller selects at most 64 complete
// retained brains; partial downloads must never be included.
type BrainHave struct{ Roots []ncrypto.Hash }

// Announcer is owned by one connection. The owner calls Send after the
// handshake and on inventory changes. A rate-limited update returns false.
type Announcer struct {
	mu      sync.Mutex
	last    time.Time
	session messageWriter
}

func NewAnnouncer(s messageWriter) *Announcer { return &Announcer{session: s} }

func (a *Announcer) Send(complete []ncrypto.Hash) (bool, error) {
	if len(complete) > 64 {
		return false, ErrInvalidNode
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.last) < 10*time.Second {
		return false, nil
	}
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(BrainHave{complete}); err != nil {
		return false, err
	}
	if err := a.session.WriteMsg(brainHave, b.Bytes()); err != nil {
		return false, err
	}
	a.last = time.Now()
	return true, nil
}

// ForRoot refreshes the scheduling hint on later downloads, retaining the
// same peer's connection, outstanding-request limit and fault counter.
func (p Peer) ForRoot(root ncrypto.Hash, attester bool) Peer {
	p.Attester = attester
	p.Have = false
	if s, ok := p.Source.(*sessionSource); ok {
		if hint := s.latest.Load(); hint != nil {
			p.Have = slices.Contains(hint.Roots, root)
		}
	}
	return p
}
