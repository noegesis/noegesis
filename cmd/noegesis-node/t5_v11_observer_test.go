package main

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// One independent encrypted session per validator. Echo only that peer's
// round step to keep its height-filtered vote gossip active. No vote,
// proposal or block can travel between partitions through this listener.
func (c *faultNetV11) watch(p *t5NodeProc) *t5VoteWatch {
	c.t.Helper()
	id, err := ncrypto.GenerateKeyPair()
	if err != nil {
		c.t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", p.p2pAddr, 3*time.Second)
	if err != nil {
		c.t.Fatal(err)
	}
	o := c.observer
	s, err := p2p.HandshakeInitiatorV11(conn, p2p.HandshakeConfigV11{
		Identity: id, NetworkID: protocol.TechTestnetID, ProtocolVersion: 11, MinPeerVersion: 11,
		ClientVersion: p2p.CurrentClientVersion, GenesisHash: o.genesis,
		PolicyHash: protocol.PolicyHashV3(protocol.TechTestnetEdgePolicy(), protocol.TechTestnetSunsetPolicyParams()),
	})
	if err != nil {
		conn.Close()
		c.t.Fatal(err)
	}
	w := &t5VoteWatch{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := o.listenV11(s)
		var op *net.OpError
		if w.killing.Load() && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, p2p.ErrSessionClosed) || errors.As(err, &op)) {
			return
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.err == nil {
			o.err = fmt.Errorf("%s observer: %w", p.name, err)
		}
	}()
	w.stop = sync.OnceFunc(func() {
		w.killing.Store(true)
		s.Close()
		<-done
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.err != nil {
			c.t.Error(o.err)
		}
	})
	c.t.Cleanup(w.stop)
	return w
}

func (o *t5VoteObserver) listenV11(s *p2p.SessionV11) error {
	for {
		kind, payload, err := s.ReadMsg()
		if err != nil {
			return err
		}
		switch kind {
		case p2p.MsgNewRoundStep:
			if err := s.WriteMsg(kind, payload); err != nil {
				return err
			}
		case p2p.MsgPrevote, p2p.MsgPrecommit:
			var vote p2p.BFTVoteMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&vote); err != nil {
				return err
			}
			if err := o.record(kind, vote); err != nil {
				return err
			}
		}
	}
}
