package p2p

import (
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// r13b1Raw is a raw TCP peer that completes the Hello handshake with the victim,
// never answers anything, and counts the MsgGetBlocks frames it receives.
type r13b1Raw struct {
	id   string
	conn net.Conn
	gets atomic.Int64
}

type r13b1Log struct {
	mu  sync.Mutex
	seq []string
}

func (l *r13b1Log) add(id string) {
	l.mu.Lock()
	l.seq = append(l.seq, id)
	l.mu.Unlock()
}
func (l *r13b1Log) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seq...)
}

func r13b1Dial(t *testing.T, addr, id string, log *r13b1Log) *r13b1Raw {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := completeClientHello(conn, id); err != nil {
		t.Fatal(err)
	}
	r := &r13b1Raw{id: id, conn: conn}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		for {
			mt, _, err := readFrame(conn)
			if err != nil {
				return
			}
			if mt == MsgGetBlocks {
				r.gets.Add(1)
				if log != nil {
					log.add(id)
				}
			}
		}
	}()
	return r
}

func r13b1Node(t *testing.T, e *r11IEnv, id string) *PeerNode {
	t.Helper()
	const t0 int64 = 1796930000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ab := map[ncrypto.Address]uint64{}
	for _, kp := range e.kps {
		ab[kp.Address] = 500 * protocol.NoetsPerNOE
	}
	ch, err := ledger.NewChainWithCommittee(sched, policy, e.kps[0], ab, testfixtures.NewGenesisUniformBrain(), e.vs)
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode(id, ch)
	pn.NowFunc = func() time.Time { return time.Unix(t0+10, 0) }
	pn.DisableAutoTimers = true
	if err := pn.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pn.Close() })
	return pn
}

// Positive control for "penalize + refetch from another peer": after a
// tampered body from mal, an honest server holding the proposal must be asked
// and the victim must commit height 1, without fatal.
func TestAuditR13B1_HonestRefetchCommits_NoteCommitsViaTimeoutRotationBeforePush(t *testing.T) {
	e := newR11IEnv(t, "r13b1-a", true)
	h := r13b1Node(t, e, "r13b1-a-honest")
	h.processProposalMsg(nil, e.pm)
	if len(h.cachedProposalsForHeight(1)) == 0 {
		t.Fatal("precondition: honest server has no cached proposal")
	}
	if err := e.victim.Connect(h.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return e.victim.PeerCount() == 2 }, "victim has 2 peers")
	wb, err := toWireBlock(e.tampered(t))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	e.victim.chainMu.RLock()
	pre := e.victim.Chain.Height()
	e.victim.chainMu.RUnlock()
	t.Logf("victim height before tampered push = %d", pre)
	start := time.Now()
	_ = e.mal.connectedPeers(nil)[0].send(MsgBlock, wb)
	ok := false
	for time.Since(start) < 4*time.Second {
		e.victim.chainMu.RLock()
		ht := e.victim.Chain.Height()
		e.victim.chainMu.RUnlock()
		if ht == 1 {
			ok = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e.victim.FatalError() != nil {
		t.Fatalf("victim fatal: %v", e.victim.FatalError())
	}
	if !ok {
		t.Fatalf("victim did not refetch from honest peer and commit within 4s")
	}
	t.Logf("victim committed h=1 via honest refetch after %v", time.Since(start))
}

// Rotation: K silent raw peers + silent mal, no honest server. A real
// round-robin rotation contacts every peer once before any peer is asked a
// second time. Measured sequence of GetBlocks recipients among raw peers.
func TestAuditR13B1_SilentPeersRotationIsRoundRobin(t *testing.T) {
	t.Parallel()
	// Connect all K+1 peers BEFORE injecting the quorum precommits so a slow
	// final dial cannot arrive after the first 1s fetch timeout and inherit
	// the group's timeout pass before the initial round-robin sweep begins.
	e := newR11IEnv(t, "r13b1-rot", false)
	log := &r13b1Log{}
	const K = 4
	raws := make([]*r13b1Raw, K)
	for i := 0; i < K; i++ {
		raws[i] = r13b1Dial(t, e.victim.Addr(), fmt.Sprintf("silent-%d", i), log)
	}
	waitExamCond(t, 3*time.Second, func() bool { return e.victim.PeerCount() == K+1 }, "victim has K+1 peers")
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, 0, ledger.VoteTypeCommit, e.cand.Hash())
		if err != nil {
			t.Fatal(err)
		}
		e.victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: e.cand.Hash(), Vote: cv})
	}
	if e.victim.pendingQuorumQCFor(1, e.cand.Hash()) == nil {
		t.Fatal("precondition: victim has no pendingQuorumQC")
	}
	time.Sleep(22 * time.Second)
	seq := log.snapshot()
	t.Logf("GetBlocks recipient sequence among raw peers (mal not observable): %v", seq)
	if len(seq) < K {
		t.Fatalf("expected at least %d GetBlocks asks across raw peers, got %d (%v)", K, len(seq), seq)
	}
	seen := map[string]int{}
	violation := ""
	for i, id := range seq {
		seen[id]++
		if seen[id] == 2 && len(seen) < K && violation == "" {
			violation = fmt.Sprintf("at request #%d peer %s asked twice while only %d/%d raw peers ever asked", i, id, len(seen), K)
		}
	}
	if violation != "" {
		t.Errorf("rotation is not round-robin (connectedPeers is map-ordered): %s", violation)
	}
}

// Single-in-flight under Byzantine input: N inbound peers each push the
// header-matching tampered body twice. Each push cancels the in-flight request
// (markPendingFetchPeerBad clears pendingFetchInFlight) and forceRotate sends a
// fresh GetBlocks immediately. After wave 1 every attacker is marked bad, so
// wave 2 funnels all forced requests to the only good peer, mal (an honest
// PeerNode with GetBlocks burst 8 / 4 per s / 20 points per excess).
func TestAuditR13B1_TamperedBodyFloodForcesFetchStormAndHonestBan(t *testing.T) {
	e := newR11IEnv(t, "r13b1-storm", true)
	N := 16
	if os.Getenv("R13B1_N8") == "1" {
		N = 7 // default MaxConnsPerIP=8 inbound from ONE IP, no config change
	} else {
		e.victim.peersMu.Lock()
		e.victim.MaxConnsPerIP = 64 // stands in for attackers on 2 IPs (8 per IP default)
		e.victim.peersMu.Unlock()
	}
	log := &r13b1Log{}
	atk := make([]*r13b1Raw, N)
	for i := 0; i < N; i++ {
		atk[i] = r13b1Dial(t, e.victim.Addr(), fmt.Sprintf("atk-%d", i), log)
	}
	waitExamCond(t, 3*time.Second, func() bool { return e.victim.PeerCount() == N+1 }, "victim has N+1 peers")
	wb, err := toWireBlock(e.tampered(t))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("R13B1_CONTROL") == "1" {
		N2 := 0
		_ = N2
		time.Sleep(800 * time.Millisecond)
		t.Logf("CONTROL (no pushes): mal connected=%v", e.mal.PeerCount() > 0)
		return
	}
	for wave := 0; wave < 2; wave++ {
		for _, a := range atk {
			_ = writeFrame(a.conn, MsgBlock, wb)
		}
		time.Sleep(150 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	var atkGets int64
	for _, a := range atk {
		atkGets += a.gets.Load()
	}
	var malScore int
	mpcs := e.mal.connectedPeers(nil)
	if len(mpcs) > 0 {
		e.mal.peersMu.RLock()
		malScore = mpcs[0].score
		e.mal.peersMu.RUnlock()
	}
	e.mal.peersMu.RLock()
	malRejected := e.mal.rejectedPeers
	malBanned := len(e.mal.bannedIPs)
	e.mal.peersMu.RUnlock()
	t.Logf("mal.rejectedPeers=%d mal.bannedIPs=%d", malRejected, malBanned)
	t.Logf("tampered pushes=%d, GetBlocks received by attackers=%d, honest mal still connected=%v, mal's score for victim=%d, victim fatal=%v",
		2*N, atkGets, len(mpcs) > 0, malScore, e.victim.FatalError())
	if e.victim.FatalError() != nil {
		t.Fatalf("victim fatal: %v", e.victim.FatalError())
	}
	if len(mpcs) == 0 || malScore > 0 {
		t.Fatalf("single-in-flight violated under Byzantine input: honest server penalized/banned the honest requester (connected=%v score=%d)", len(mpcs) > 0, malScore)
	}
}
