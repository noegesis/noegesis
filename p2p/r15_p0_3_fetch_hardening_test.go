package p2p

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated OS CSPRNG failure")
}

// TestR15_P0_3_CSPRNGFailureReturnsErrorNoPublicIDFallback verifies Round-15 P0 #3:
// if OS CSPRNG fails, peer construction MUST fail closed with ErrCSPRNGUnavailable
// rather than falling back to a publicly derivable hash of node ID.
func TestR15_P0_3_CSPRNGFailureReturnsErrorNoPublicIDFallback(t *testing.T) {
	if _, err := newFetchSecretKey(failingEntropyReader{}); !errors.Is(err, ErrCSPRNGUnavailable) {
		t.Fatalf("newFetchSecretKey on CSPRNG error = %v, want ErrCSPRNGUnavailable", err)
	}
	kp := p2pSecKey(t, "r15-csprng-fail")
	sched := ledger.DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := ledger.NewChain(sched, pol, kp, map[ncrypto.Address]uint64{}, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	pn, err := newPeerNodeWithRand("public-node-id", ch, nil, failingEntropyReader{})
	if pn != nil || !errors.Is(err, ErrCSPRNGUnavailable) {
		t.Fatalf("newPeerNodeWithRand on CSPRNG error = (%v, %v), want (nil, ErrCSPRNGUnavailable)", pn, err)
	}
}

// TestR15_P0_3_GlobalTimeoutClearsOnSuccessfulBlockDelivery verifies Round-15 P0 #3:
// cross-height global fetch timeout demotion is cleared to 0 once a peer in that
// group delivers a valid block over MsgBlock.
func TestR15_P0_3_GlobalTimeoutClearsOnSuccessfulBlockDelivery(t *testing.T) {
	e := newR11IEnv(t, "r15-clear-glob", false)
	good, err := toWireBlock(e.cand)
	if err != nil {
		t.Fatal(err)
	}
	const honestIP = "203.0.113.42"
	e.victim.bftMu.Lock()
	e.victim.bft.pendingFetchGlobalTimeouts.Record(honestIP)
	e.victim.bft.pendingFetchGlobalTimeouts.Record(honestIP)
	before := e.victim.bft.pendingFetchGlobalTimeouts.Get(honestIP)
	e.victim.bftMu.Unlock()
	if before != 2 {
		t.Fatalf("precondition: expected global timeouts=2, got %d", before)
	}

	// Install pending quorum for cand, then let honestIP deliver the valid block.
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, 0, ledger.VoteTypeCommit, e.cand.Hash())
		if err != nil {
			t.Fatal(err)
		}
		e.victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypeCommit, BlockHash: e.cand.Hash(), Vote: cv})
	}
	honest := r15b1Attach(t, e.victim, honestIP+":5000", "honest-clear", nil)
	if err := writeFrame(honest.conn, MsgBlock, good); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return r15b1Height(e.victim) == 1 }, "victim commits valid block from honestIP")

	e.victim.bftMu.Lock()
	after := e.victim.bft.pendingFetchGlobalTimeouts.Get(honestIP)
	e.victim.bftMu.Unlock()
	if after != 0 {
		t.Fatalf("expected global timeouts for %s to reset to 0 after valid block delivery, got %d", honestIP, after)
	}
}

// TestR16_B2_CrossHeightDemotionYieldsOnceNotZero verifies Round-16 #72:
// removing the one-pass cross-height global demotion yield MUST fail this test.
// When peer A (globalTimeouts=1) ranks strictly ahead of peer B (globalTimeouts=0)
// on the secret-keyed ring, Ask 1 MUST pick B (A yields once), and Ask 2 MUST
// pick A (A yielded strictly once, not permanently).
func TestR16_B2_CrossHeightDemotionYieldsOnceNotZero(t *testing.T) {
	e := newR11IEnv(t, "r16-demotion-yield", false)
	checked := 0
	for tr := 0; tr < 40 && checked < 8; tr++ {
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r16-yield-%d", tr))
		a := s.add(v4("203.0.113.1"))
		b := s.add(v4("198.51.100.2"))
		rankA := fetchPeerRank(s.p.fetchSecretKey, fetchRemoteGroupKey(a), a.connID)
		rankB := fetchPeerRank(s.p.fetchSecretKey, fetchRemoteGroupKey(b), b.connID)
		if bytes.Compare(rankA[:], rankB[:]) >= 0 {
			continue
		}
		checked++
		s.p.bft.pendingFetchGlobalTimeouts.Record("203.0.113.1")
		// Ask 1: A ranks first on the ring, so without demotion yield A would be picked first.
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
		s.p.bftMu.Lock()
		first := s.p.bft.pendingFetchTargetConnID
		s.p.bftMu.Unlock()
		if first != b.connID {
			t.Fatalf("trial %d: globally demoted peer A (rank < B) did NOT yield on Ask 1 (got connID=%d, want B=%d)", tr, first, b.connID)
		}
		// Advance until B times out; Ask 2 must pick A (one-pass yield only).
		asks, _ := s.run(a, 5, func(uint64) {})
		if asks != 0 {
			t.Fatalf("trial %d: expected A to be asked immediately after B timed out (extra asks=%d)", tr, asks)
		}
	}
	if checked == 0 {
		t.Fatal("vacuous: never generated a trial with rank(A) < rank(B)")
	}
}

// TestR16_B2_BadPeerPerKeyCooldownAndExponentialBackoff verifies Round-16 #72:
// removing per-key bad-peer cooldown or exponential strike doubling MUST fail
// this test. Each bad key cools down independently of other candidates' state,
// expires on its own timer, and doubles cooldown per strike up to the cap.
func TestR16_B2_BadPeerPerKeyCooldownAndExponentialBackoff(t *testing.T) {
	e := newR11IEnv(t, "r16-bad-cooldown", false)
	s := newR15B1Sim(t, e.victim, "r16-cd")
	bad := s.add(v4("203.0.113.1"))
	other := s.add(v4("198.51.100.2"))
	markSolicited := func(pc *peerConn) {
		s.p.bftMu.Lock()
		s.p.bft.pendingFetchInFlight = true
		s.p.bft.pendingFetchTargetConnID = pc.connID
		s.p.bftMu.Unlock()
		_ = s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash)
	}
	// Initialize pendingFetchHash on tick 1 so markPendingFetchPeerBad tracks tick accurately.
	s.p.requestPendingQuorumBlockIfNeeded(true, false)
	markSolicited(bad)

	s.p.bftMu.Lock()
	startTick := s.p.bft.pendingFetchTick
	exp1, ok := s.p.bft.pendingFetchBadPeers["203.0.113.1"]
	s.p.bftMu.Unlock()
	if !ok {
		t.Fatal("bad key missing immediately after markPendingFetchPeerBad")
	}
	if exp1-startTick != pendingFetchBadBaseCooldownTicks {
		t.Fatalf("strike 1 cooldown = %d ticks, want %d", exp1-startTick, pendingFetchBadBaseCooldownTicks)
	}

	// During the cooldown window, bad MUST NOT be asked (even if other churns to fresh IPs).
	for i := uint64(0); i < pendingFetchBadBaseCooldownTicks-1; i++ {
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
		s.p.markPendingFetchPeerBad(bad, s.p.bft.pendingQuorumHash)
		if got := s.p.bft.pendingFetchBadStrikes.Get("203.0.113.1"); got != 1 || s.p.bft.pendingFetchBadPeers["203.0.113.1"] != exp1 {
			t.Fatalf("cooldown refreshed at tick %d: strikes=%d", i+1, got)
		}
		s.p.bftMu.Lock()
		target := s.p.bft.pendingFetchTargetConnID
		_, stillBad := s.p.bft.pendingFetchBadPeers["203.0.113.1"]
		s.p.bftMu.Unlock()
		if !stillBad || target == bad.connID {
			t.Fatalf("tick +%d/%d: bad peer exited cooldown early (stillBad=%v target=%d bad=%d)",
				i+1, pendingFetchBadBaseCooldownTicks, stillBad, target, bad.connID)
		}
	}
	_ = other
	// Next tick hits exp1: bad key MUST expire independently of other peers.
	s.p.requestPendingQuorumBlockIfNeeded(true, false)
	s.p.bftMu.Lock()
	_, stillBad := s.p.bft.pendingFetchBadPeers["203.0.113.1"]
	s.p.bftMu.Unlock()
	if stillBad {
		t.Fatal("bad key did not expire when pendingFetchTick reached expiresTick")
	}

	// Strikes 2, 3, 4, 5: cooldown doubles per strike and caps at pendingFetchBadMaxCooldownTicks.
	wantCDs := []uint64{
		pendingFetchBadBaseCooldownTicks * 2, // strike 2: 50
		pendingFetchBadBaseCooldownTicks * 4, // strike 3: 100
		pendingFetchBadMaxCooldownTicks,      // strike 4: 200 (cap)
		pendingFetchBadMaxCooldownTicks,      // strike 5: 200 (capped)
	}
	for idx, want := range wantCDs {
		s.p.bftMu.Lock()
		tNow := s.p.bft.pendingFetchTick
		s.p.bftMu.Unlock()
		markSolicited(bad)
		s.p.bftMu.Lock()
		got := s.p.bft.pendingFetchBadPeers["203.0.113.1"] - tNow
		s.p.bftMu.Unlock()
		if got != want {
			t.Fatalf("strike %d cooldown = %d ticks, want %d", idx+2, got, want)
		}

		for j := uint64(0); j < want; j++ {
			s.p.requestPendingQuorumBlockIfNeeded(true, false)
		}
	}
}

func TestR17BadStrikeLRUEvictsOnlyOldest(t *testing.T) {
	e := newR11IEnv(t, "r17-strikes", false)
	s := newR15B1Sim(t, e.victim, "r17-strikes")
	s.add(v4("203.0.113.9")) // Keep the gossip tick advancing between marks.
	mark := func(i int) {
		pc := s.add(v4(fmt.Sprintf("198.51.%d.%d", i/256, i%256)))
		s.p.bftMu.Lock()
		s.p.bft.pendingFetchInFlight = true
		s.p.bft.pendingFetchTargetConnID = pc.connID
		s.p.bftMu.Unlock()
		s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash)
		s.drop(pc)
	}
	s.p.requestPendingQuorumBlockIfNeeded(true, false)
	for i := 0; i < 1024; i++ {
		mark(i)
	}
	for i := uint64(0); i < pendingFetchBadBaseCooldownTicks; i++ {
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
	}
	mark(0)
	mark(1024)
	l := s.p.bft.pendingFetchBadStrikes
	if len(l.items) != 1024 || l.Get("198.51.0.0") != 2 || l.Get("198.51.0.1") != 0 || l.Get("198.51.4.0") != 1 {
		t.Fatalf("wrong LRU after strike churn: size=%d retained=%d oldest=%d newest=%d", len(l.items), l.Get("198.51.0.0"), l.Get("198.51.0.1"), l.Get("198.51.4.0"))
	}
}
