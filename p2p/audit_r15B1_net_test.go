package p2p

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

type r15b1Wrap struct {
	net.Conn
	ra net.Addr
}

func (c *r15b1Wrap) RemoteAddr() net.Addr { return c.ra }

type r15b1Raw struct {
	conn      net.Conn
	gets      atomic.Int64
	precommit atomic.Int64
	bytesIn   atomic.Int64
}

// r15b1Attach connects a raw peer to victim through a real TCP pair; victim sees
// it as an inbound connection from remote address ra. onGet runs per GetBlocks.
func r15b1Attach(t *testing.T, victim *PeerNode, ra, id string, onGet func(r *r15b1Raw)) *r15b1Raw {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := victim.attachConnStatus(&r15b1Wrap{Conn: <-ch, ra: r15b1Addr(ra)}, "", true); !ok {
		t.Fatalf("attach %s refused", ra)
	}
	if err := completeClientHello(cl, id); err != nil {
		t.Fatal(err)
	}
	r := &r15b1Raw{conn: cl}
	t.Cleanup(func() { _ = cl.Close() })
	go func() {
		for {
			mt, pl, err := readFrame(cl)
			if err != nil {
				return
			}
			switch mt {
			case MsgGetBlocks:
				r.gets.Add(1)
				if onGet != nil {
					onGet(r)
				}
			case MsgPrecommit:
				r.precommit.Add(1)
				r.bytesIn.Add(int64(len(pl)))
			}
		}
	}()
	return r
}

func r15b1Height(p *PeerNode) uint64 {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	return p.Chain.Height()
}

// One unsolicited tampered body from an attacker behind the same NAT IP as the
// only honest server: after all candidates are marked bad and cooldown expires,
// pendingFetchBadPeers must clear so the honest neighbor is asked and victim commits.
func TestAuditR15B1_NATBadBodySkipsHonestNeighbour(t *testing.T) {
	t.Parallel()
	for _, sameIP := range []bool{false, true} {
		sameIP := sameIP
		t.Run(fmt.Sprintf("sameIP=%v", sameIP), func(t *testing.T) {
			t.Parallel()
			e := newR11IEnv(t, fmt.Sprintf("r15b1-nat-%v", sameIP), false)
			good, err := toWireBlock(e.cand)
			if err != nil {
				t.Fatal(err)
			}
			bad, err := toWireBlock(e.tampered(t))
			if err != nil {
				t.Fatal(err)
			}
			atkIP := "198.51.100.7"
			if sameIP {
				atkIP = "203.0.113.1"
			}
			atk := r15b1Attach(t, e.victim, atkIP+":4000", "atk", nil)
			for i := 0; i < 3; i++ {
				cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, 0, ledger.VoteTypeCommit, e.cand.Hash())
				if err != nil {
					t.Fatal(err)
				}
				e.victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypeCommit, BlockHash: e.cand.Hash(), Vote: cv})
			}
			if err := writeFrame(atk.conn, MsgBlock, bad); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond)
			honest := r15b1Attach(t, e.victim, "203.0.113.1:5000", "honest", func(r *r15b1Raw) { _ = writeFrame(r.conn, MsgBlock, good) })
			_ = atk.conn.Close() // attacker leaves; only honest NAT neighbor remains
			start := time.Now()
			for time.Since(start) < 12*time.Second && r15b1Height(e.victim) == 0 {
				time.Sleep(50 * time.Millisecond)
			}
			e.victim.bftMu.Lock()
			bp := len(e.victim.bft.pendingFetchBadPeers)
			e.victim.bftMu.Unlock()
			t.Logf("sameIP=%v: after %.1fs victim height=%d, honest GetBlocks=%d, badPeers=%d", sameIP, time.Since(start).Seconds(), r15b1Height(e.victim), honest.gets.Load(), bp)
			if r15b1Height(e.victim) != 1 || honest.gets.Load() == 0 {
				t.Fatalf("sameIP=%v: honest NAT neighbor was never retried after cooldown (height=%d honestGets=%d badPeers=%d)",
					sameIP, r15b1Height(e.victim), honest.gets.Load(), bp)
			}
		})
	}
}

// B1-1 regression with IP keys: while conn T (IP X) is in flight, ANOTHER conn
// from IP X pushes a tampered body. In-flight must stay on T and no refetch fires.
func TestAuditR15B1_SameIPBadBodyDoesNotCancelInFlight(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r15b1-inflight", true)
	bad, err := toWireBlock(e.tampered(t))
	if err != nil {
		t.Fatal(err)
	}
	tgt := r15b1Attach(t, e.victim, "203.0.113.1:5000", "tgt", nil)
	atk := r15b1Attach(t, e.victim, "203.0.113.1:5001", "atk", nil)
	waitExamCond(t, 5*time.Second, func() bool { return tgt.gets.Load()+atk.gets.Load() > 0 }, "one same-IP conn asked")
	pusher := atk
	if atk.gets.Load() > 0 {
		pusher = tgt
	}
	snap := func() (uint64, bool) {
		e.victim.bftMu.Lock()
		defer e.victim.bftMu.Unlock()
		return e.victim.bft.pendingFetchTargetConnID, e.victim.bft.pendingFetchInFlight
	}
	id0, in0 := snap()
	g0 := tgt.gets.Load() + atk.gets.Load()
	_ = writeFrame(pusher.conn, MsgBlock, bad)
	time.Sleep(150 * time.Millisecond)
	id1, in1 := snap()
	g1 := tgt.gets.Load() + atk.gets.Load()
	t.Logf("target %d/%v -> %d/%v; gets %d -> %d", id0, in0, id1, in1, g0, g1)
	if id0 != id1 || !in1 || g1 != g0 {
		t.Errorf("in-flight disturbed by non-target conn on same IP")
	}
}

// LastCommit: lagging peer at H gets every commit precommit exactly once; a peer
// lying about (H,R,S) repeatedly cannot reset the bit array; reconnect re-sends once.
func TestAuditR15B1_LastCommitLaggingAndLiar(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r15b1-lc", true)
	b := e.cand
	qc := e.victim.pendingQuorumQCFor(1, b.Hash())
	if _, err := e.victim.commitWithQC(b, qc); err != nil {
		t.Fatal(err)
	}
	e.victim.EnsureBFTHeight(2)
	votes := len(e.victim.LastCommitPrecommits(1))
	lag := r15b1Attach(t, e.victim, "203.0.113.1:1", "lag", nil)
	_ = writeFrame(lag.conn, MsgNewRoundStep, NewRoundStepMsg{Height: 1, Round: 3, Step: 2})
	liar := r15b1Attach(t, e.victim, "203.0.113.2:1", "liar", nil)
	stop := time.Now().Add(2 * time.Second)
	sent := 0
	for time.Now().Before(stop) {
		for _, m := range []NewRoundStepMsg{{Height: 1, Round: uint32(sent % 1000), Step: uint8(sent % 3)}, {Height: 1}} {
			_ = writeFrame(liar.conn, MsgNewRoundStep, m)
			sent++
		}
		time.Sleep(2 * time.Millisecond)
	}
	// move to H+1/Propose then replay
	for i := 0; i < 100; i++ {
		_ = writeFrame(liar.conn, MsgNewRoundStep, NewRoundStepMsg{Height: 2, Round: uint32(i), Step: 0})
		_ = writeFrame(liar.conn, MsgNewRoundStep, NewRoundStepMsg{Height: 1})
		time.Sleep(5 * time.Millisecond)
	}
	waitExamCond(t, 3*time.Second, func() bool { return int(lag.precommit.Load()) == votes }, "lagging peer receives LastCommit")
	time.Sleep(300 * time.Millisecond)
	t.Logf("LastCommit votes=%d; lagging peer got %d precommits (%d B); liar sent %d NRS, got %d precommits", votes, lag.precommit.Load(), lag.bytesIn.Load(), sent+200, liar.precommit.Load())
	if int(lag.precommit.Load()) != votes {
		t.Errorf("lagging peer did not get exactly the LastCommit set")
	}
	if int(liar.precommit.Load()) > votes {
		t.Errorf("liar reset the bit array")
	}
	// reconnect loop
	total, bytesIn, conns := int64(0), int64(0), 0
	t0 := time.Now()
	for time.Since(t0) < 1500*time.Millisecond {
		r := r15b1Attach(t, e.victim, "203.0.113.3:1", "rc", nil)
		dl := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(dl) && int(r.precommit.Load()) < votes {
			time.Sleep(5 * time.Millisecond)
		}
		_ = r.conn.Close()
		total += r.precommit.Load()
		bytesIn += r.bytesIn.Load()
		conns++
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("reconnect loop 1.5s: conns=%d precommits=%d (%.1f KiB/s, single serial conn)", conns, total, float64(bytesIn)/1.5/1024)
}

// Honest victim lagging at H round 0 reaches a +2/3 quorum from LastCommit votes at a later commit round.
func TestAuditR15B1_LaggingCommitsFromHigherRoundVotes(t *testing.T) {
	t.Parallel()
	for _, r := range []uint32{0, 1, 7, 50} {
		e := newR11IEnv(t, fmt.Sprintf("r15b1-hr%d", r), false)
		src := r15b1Attach(t, e.victim, "203.0.113.1:1", "src", nil)
		for i := 0; i < 3; i++ {
			cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, r, ledger.VoteTypeCommit, e.cand.Hash())
			if err != nil {
				t.Fatal(err)
			}
			_ = writeFrame(src.conn, MsgPrecommit, BFTVoteMsg{Height: 1, Round: r, VoteType: ledger.VoteTypeCommit, BlockHash: e.cand.Hash(), Vote: cv})
		}
		waitExamCond(t, 3*time.Second, func() bool {
			return e.victim.pendingQuorumQCFor(1, e.cand.Hash()) != nil
		}, fmt.Sprintf("victim pending quorum at commit round %d", r))
		t.Logf("commit round %d: victim got pending quorum = true", r)
	}
}

func TestAuditR15B1_LatchRace(t *testing.T) {
	t.Parallel()
	lost := 0
	for n := 0; n < 3000; n++ {
		shared := NewFatalLatch()
		var fired atomic.Int32
		shared.SetOnFirstFatal(func() { fired.Add(1) })
		p := &PeerNode{bft: newBFTState(), fatalLatch: NewFatalLatch()}
		ss := &SignStateStore{}
		p.bft.signState = ss
		var wg sync.WaitGroup
		for _, f := range []func(){
			func() { ss.LockOutFatal(errors.New("ss")) },
			func() { p.SetFatalLatch(shared) },
		} {
			wg.Add(1)
			go func(f func()) { defer wg.Done(); f() }(f)
		}
		wg.Wait()
		if shared.Err() == nil {
			lost++
		} else if fired.Load() != 1 {
			t.Fatalf("callback fired %d times", fired.Load())
		}
	}
	t.Logf("LockOutFatal racing AttachFatalLatch (startup window): lost fatals = %d/3000", lost)
	if lost != 0 {
		t.Fatalf("LockOutFatal racing AttachFatalLatch lost %d/3000 fatals (want 0)", lost)
	}
	// all attached: concurrent first-error-wins
	for n := 0; n < 500; n++ {
		p := &PeerNode{bft: newBFTState(), fatalLatch: NewFatalLatch()}
		ss := &SignStateStore{}
		ss.AttachFatalLatch(p.fatalLatch)
		p.bft.signState = ss
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if i%2 == 0 {
					ss.LockOutFatal(fmt.Errorf("e%d", i))
				} else {
					_ = p.LatchFatalStop(fmt.Errorf("e%d", i))
				}
			}(i)
		}
		wg.Wait()
		if p.FatalError() == nil || p.FatalError() != ss.FatalError() || !errors.Is(p.FatalError(), ErrFatalConsensusStop) {
			t.Fatalf("drift: %v vs %v", p.FatalError(), ss.FatalError())
		}
	}
}
