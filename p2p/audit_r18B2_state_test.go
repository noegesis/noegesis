package p2p

import (
	"fmt"
	"testing"
	"time"
)

// State: LRU eviction must not cancel live cooldowns; active table drains.
func TestAuditR18B2_StrikeFlushAndActiveTable(t *testing.T) {
	e := newR11IEnv(t, "r18b2-s", false)
	s := newR18Sim(e.victim, "r18s")
	s.add("203.0.113.9")
	s.tick()
	markSolicited := func(pc *peerConn) {
		s.p.bftMu.Lock()
		s.p.bft.pendingFetchInFlight = true
		s.p.bft.pendingFetchTargetConnID = pc.connID
		s.p.bftMu.Unlock()
		s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash)
	}
	b := s.add("198.51.100.1")
	for i := 0; i < 4; i++ { // ramp to the 200-tick level
		markSolicited(b)
		for k := 0; i < 3 && s.p.bft.pendingFetchBadPeers["198.51.100.1"] != 0; k++ {
			s.tick()
		}
	}
	exp := s.p.bft.pendingFetchBadPeers["198.51.100.1"]
	if exp-s.p.bft.pendingFetchTick != 200 {
		t.Fatalf("cooldown=%d", exp-s.p.bft.pendingFetchTick)
	}
	for i := 0; i < 20000; i++ {
		pc := s.add(fmt.Sprintf("2a01:4f8:%x:%x::1", i/65536+1, i%65536))
		markSolicited(pc)
		s.drop(pc)
	}
	if got := s.p.bft.pendingFetchBadPeers["198.51.100.1"]; got != exp {
		t.Fatalf("flush changed live cooldown: %d -> %d", exp, got)
	}
	peak := len(s.p.bft.pendingFetchBadPeers)
	st := time.Now()
	s.tick()
	cost := time.Since(st)
	for s.p.bft.pendingFetchTick < exp-1 {
		s.tick()
		if s.tgt() == b.connID {
			t.Fatal("asked while cooling")
		}
	}
	s.tick()
	if drained := len(s.p.bft.pendingFetchBadPeers); drained != 0 {
		t.Fatalf("active cooldown table did not drain after expiry: len=%d", drained)
	}
	// Unsolicited bad reply at expiry must NOT re-cool the key.
	s.p.markPendingFetchPeerBad(b, s.p.bft.pendingQuorumHash)
	if len(s.p.bft.pendingFetchBadPeers) != 0 {
		t.Fatalf("unsolicited bad reply cooled key: %v", s.p.bft.pendingFetchBadPeers)
	}
	// Solicited bad reply at exact expiry tick counts.
	markSolicited(b)
	nextCD := s.p.bft.pendingFetchBadPeers["198.51.100.1"] - s.p.bft.pendingFetchTick
	if nextCD == 0 {
		t.Fatalf("solicited bad reply at expiry failed to schedule cooldown")
	}
	t.Logf("active table peak=%d (one tick %v), after drain=%d; strike level after 20k-key flush=%d, next cooldown=%d (was 200)",
		peak, cost, len(s.p.bft.pendingFetchBadPeers), s.p.bft.pendingFetchBadStrikes.Get("198.51.100.1"),
		nextCD)
}
