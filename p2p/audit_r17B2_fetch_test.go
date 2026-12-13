package p2p

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// A: honest shares its NAT IP with an attacker that pushes one UNSOLICITED bad
// body per interval (new conn each time, so never 100 points). Cooldown is
// not to be re-armed while still running. No other attacker connections exist.
func TestAuditR17B2_UnsolicitedRefreshKeepsNATPeerCooling(t *testing.T) {
	e := newR11IEnv(t, "r17b2-a", false)
	for _, every := range []int{20, 45, 95, 190} { // ticks between pushes (after the ramp-up)
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17a-%d", every))
		s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
		h := s.add(v4("203.0.113.1"))
		push := func() {
			bad := s.add(v4("203.0.113.1"))
			if s.p.markPendingFetchPeerBad(bad, s.p.bft.pendingQuorumHash) {
				s.p.requestPendingQuorumBlockIfNeeded(false, true)
			}
			s.drop(bad)
		}
		other := s.add(v4("198.51.100.9")) // silent third party so the loop has a target
		_ = other
		s.drop(h)
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
		s.p.peersMu.Lock()
		s.p.peers[h] = struct{}{}
		s.p.peersMu.Unlock()
		for i := 0; i < 4; i++ {
			push() // duplicates must not raise the strike level
		}
		asked, pushes := -1, 4
		for tk := 1; tk <= 18000; tk++ { // one hour
			if tk%every == 0 {
				push()
				pushes++
			}
			s.p.requestPendingQuorumBlockIfNeeded(true, false)
			if s.p.bft.pendingFetchTargetConnID == h.connID {
				asked = tk
				break
			}
		}
		t.Logf("A push every %.0fs: honest NAT peer first asked at tick %d (-1 = never in 1h), bad bodies=%d", float64(every)*0.2, asked, pushes)
		if asked < 0 || asked > 100 {
			t.Errorf("A every=%d ticks: honest same-NAT peer asked at %d, want 0..100 ticks", every, asked)
		}
	}
}

// B: same as A over real TCP and the real gossip loop.
func TestAuditR17B2_NetUnsolicitedRefresh(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		refresh := refresh
		t.Run(fmt.Sprintf("refresh=%v", refresh), func(t *testing.T) {
			t.Parallel()
			e := newR11IEnv(t, fmt.Sprintf("r17b2-net-%v", refresh), false)
			good, err := toWireBlock(e.cand)
			if err != nil {
				t.Fatal(err)
			}
			tam, err := toWireBlock(e.tampered(t))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, 0, ledger.VoteTypeCommit, e.cand.Hash())
				if err != nil {
					t.Fatal(err)
				}
				e.victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypeCommit, BlockHash: e.cand.Hash(), Vote: cv})
			}
			r15b1Attach(t, e.victim, "198.51.100.9:1", "silent", nil)
			time.Sleep(600 * time.Millisecond)
			pushes := 0
			push := func() {
				pushes++
				b := r15b1Attach(t, e.victim, fmt.Sprintf("203.0.113.1:%d", 5000+pushes), fmt.Sprintf("bad%d", pushes), nil)
				_ = writeFrame(b.conn, MsgBlock, tam)
				time.Sleep(150 * time.Millisecond)
				_ = b.conn.Close()
			}
			push()
			honest := r15b1Attach(t, e.victim, "203.0.113.1:6000", "honest", func(r *r15b1Raw) { _ = writeFrame(r.conn, MsgBlock, good) })
			start, lastPush := time.Now(), time.Now()
			for time.Since(start) < 60*time.Second && r15b1Height(e.victim) == 0 {
				iv := []time.Duration{4, 8, 16, 30, 30}[min(pushes-1, 4)] * time.Second
				if refresh && time.Since(lastPush) > iv {
					push()
					lastPush = time.Now()
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("B refresh=%v: after %.1fs height=%d honestGets=%d badBodies=%d", refresh, time.Since(start).Seconds(), r15b1Height(e.victim), honest.gets.Load(), pushes)
			if r15b1Height(e.victim) != 1 {
				t.Errorf("B refresh=%v: honest same-NAT peer never used (gets=%d) with %d bad bodies in 60s", refresh, honest.gets.Load(), pushes)
			}
		})
	}
}

// C: honest shares a /32 with an attacker rotating /64s of a /48, each answering
// every ask at once with a bad body (never a timeout).
func TestAuditR17B2_SameSlash32BadBodyRotation(t *testing.T) {
	e := newR11IEnv(t, "r17b2-c", false)
	for _, other := range []int{0, 1} {
		for _, m := range []int{1, 8, 32} {
			var asks []int
			for tr := 0; tr < 40; tr++ {
				s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17c-%d-%d-%d", other, m, tr))
				s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
				pcs := map[uint64]*peerConn{}
				n := 0
				mk := func() {
					n++
					pc := s.add(r16b2v6(fmt.Sprintf("2a01:4f8:aaaa:%x::1", n%65536)))
					pcs[pc.connID] = pc
				}
				for j := 0; j < m; j++ {
					mk()
				}
				for j := 0; j < other; j++ {
					s.add(v4("198.51.100.9"))
				}
				h := s.add(r16b2v6("2a01:4f8:bbbb::1"))
				s.p.requestPendingQuorumBlockIfNeeded(true, false)
				a := 0
				for a < 3000 {
					id := s.p.bft.pendingFetchTargetConnID
					if id == h.connID {
						break
					}
					if pc := pcs[id]; pc != nil {
						a++
						delete(pcs, id)
						tgt := s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash)
						s.drop(pc)
						mk()
						if tgt {
							s.p.requestPendingQuorumBlockIfNeeded(false, true)
						}
						continue
					}
					s.p.requestPendingQuorumBlockIfNeeded(true, false)
				}
				asks = append(asks, a)
			}
			capped := 0
			for _, a := range asks {
				if a >= 3000 {
					capped++
				}
			}
			t.Logf("C same-/32 rotating-/64 bad bodies m=%d otherGroups=%d: attacker asks before honest %s; capped(3000)=%d/40", m, other, r15q(asks), capped)
			if _, _, worst := r15Stats(asks); worst > 128 {
				t.Errorf("C m=%d other=%d: worst=%d, want <=128 asks", m, other, worst)
			}
		}
	}
}

// D: k already-asked attacker groups stay online + m rotating fresh groups.
func TestAuditR17B2_LongRevisitQueue(t *testing.T) {
	e := newR11IEnv(t, "r17b2-d", false)
	for _, k := range []int{8, 32, 60} {
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17d-%d", k))
		s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
		fixed := map[uint64]bool{}
		for i := 0; i < k; i++ {
			fixed[s.add(v4(fmt.Sprintf("198.51.100.%d", i+1))).connID] = true
		}
		h := s.add(v4("203.0.113.1"))
		pcs := map[uint64]*peerConn{}
		n := 0
		mk := func() { n++; pc := s.add(v4(r16b2Fresh4(n))); pcs[pc.connID] = pc }
		for j := 0; j < 3; j++ {
			mk()
		}
		on := func(id uint64) {
			if pc := pcs[id]; pc != nil {
				s.drop(pc)
				mk()
			}
		}
		first, tk1 := s.run(h, 5000, on)
		var gaps, ticks []int
		for i := 0; i < 8; i++ {
			a, tk := s.run(h, 5000, on)
			gaps = append(gaps, a)
			ticks = append(ticks, tk)
		}
		t.Logf("D k=%d online + 3 fresh rotating: first ask after %d (%.0fs); later gaps %v ticks %v", k, first, float64(tk1)*0.2, gaps, ticks)
		for _, g := range gaps {
			if g > 2*(k+1)+8 {
				t.Errorf("D k=%d gap %d > 2*(fixed groups + 1) + 8", k, g)
			}
		}
	}
}

// E: only 3 attacker conns online at a time, FIFO over a pool of P already-asked
// IPs. A returning group keeps its old lastAsk, so it outranks honest.
func TestAuditR17B2_PoolRotationBeatsOnlineBound(t *testing.T) {
	e := newR11IEnv(t, "r17b2-e", false)
	for _, pool := range []int{16, 254, 1024} {
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17e-%d", pool))
		s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
		h := s.add(v4("203.0.113.1"))
		pcs := map[uint64]*peerConn{}
		n := 0
		mk := func() { n++; pc := s.add(v4(r16b2Fresh4(n % pool))); pcs[pc.connID] = pc }
		for j := 0; j < 3; j++ {
			mk()
		}
		on := func(id uint64) {
			if pc := pcs[id]; pc != nil {
				s.drop(pc)
				mk()
			}
		}
		s.run(h, 5000, on)
		var gaps []int
		tot, reach := 0, -1
		// Run full pool warm-up plus 20 steady-state wraparound cycles per pool
		// (Round-18 §5.4: keeps pool={16,254,1024} and the exact worst-gap
		// assertion while avoiding 170+ redundant steady-state cycles under -race).
		iters := pool + 20
		for i := 0; i < iters && len(gaps) < iters; i++ {
			a, tk := s.run(h, 8000, on)
			gaps = append(gaps, a)
			tot += tk
			if reach < 0 && a > 8 {
				reach = tot
			}
		}
		if _, _, worst := r15Stats(gaps); worst > 2*(pool+1)+8 {
			t.Errorf("pool=%d: worst gap %d", pool, worst)
		}
		t.Logf("E pool=%d, 3 online: honest inter-ask gaps %s, last 5 %v (claimed bound 2*online=8); bound first exceeded after %.0fs", pool, r15q(gaps), gaps[len(gaps)-5:], float64(reach)*0.2)
	}
}

// F: never-asked honest vs fresh flood.
func TestAuditR17B2_FirstAskUnderFreshFlood(t *testing.T) {
	e := newR11IEnv(t, "r17b2-f", false)
	for _, m := range []int{3, 8, 32, 63} {
		var asks, ticks []int
		for tr := 0; tr < 60; tr++ {
			s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17f-%d-%d", m, tr))
			s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
			pcs := map[uint64]*peerConn{}
			n := 0
			mk := func() { n++; pc := s.add(v4(r16b2Fresh4(n))); pcs[pc.connID] = pc }
			for j := 0; j < m; j++ {
				mk()
			}
			h := s.add(v4("203.0.113.1"))
			a, tk := s.run(h, 5000, func(id uint64) { s.drop(pcs[id]); mk() })
			asks = append(asks, a)
			ticks = append(ticks, tk)
		}
		if _, _, worst := r15Stats(asks); worst > 512 {
			t.Errorf("fresh=%d: worst first ask %d", m, worst)
		}
		t.Logf("F m=%d fresh rotating: first ask of honest %s; ticks %s", m, r15q(asks), r15q(ticks))
	}
}

// G: attacker conns whose sends always fail, and parity alignment.
type r17Fail struct{ r15b1Sink }

func (c *r17Fail) Write(b []byte) (int, error) { return 0, net.ErrClosed }

func TestAuditR17B2_SendFailParity(t *testing.T) {
	e := newR11IEnv(t, "r17b2-g", false)
	for _, m := range []int{1, 8, 32} {
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17g-%d", m))
		s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
		h := s.add(v4("203.0.113.1"))
		s.run(h, 5, func(uint64) {})
		n := 0
		var att []*peerConn
		mk := func() {
			n++
			pc := s.add(v4(r16b2Fresh4(n)))
			pc.conn = &r17Fail{r15b1Sink{ra: pc.conn.RemoteAddr()}}
			att = append(att, pc)
		}
		for j := 0; j < m; j++ {
			mk()
		}
		for i := 0; i < 20; i++ { // let honest's first request time out
			s.p.requestPendingQuorumBlockIfNeeded(true, false)
			if s.p.bft.pendingFetchTargetConnID != h.connID {
				break
			}
		}
		tk := 0
		for ; tk < 5000; tk++ {
			s.p.requestPendingQuorumBlockIfNeeded(true, false)
			if s.p.bft.pendingFetchTargetConnID == h.connID {
				break
			}
			s.drop(att[0])
			att = att[1:]
			mk()
		}
		t.Logf("G send-fail m=%d rotating: honest re-asked after %d ticks", m, tk)
		if tk > 200 {
			t.Errorf("G m=%d: %d ticks", m, tk)
		}
	}
}

// H: requests (=bad bodies accepted) per minute from instant bad-body responders.
func TestAuditR17B2_BadBodyLoopRate(t *testing.T) {
	e := newR11IEnv(t, "r17b2-h", false)
	for _, k := range []int{1, 8, 64} {
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r17h-%d", k))
		s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
		pcs := map[uint64]*peerConn{}
		for i := 0; i < k; i++ {
			pc := s.add(v4(fmt.Sprintf("198.51.100.%d", i+1)))
			pcs[pc.connID] = pc
		}
		var perMin []int
		for mn := 0; mn < 5; mn++ {
			c := 0
			for tk := 0; tk < 300; tk++ {
				s.p.requestPendingQuorumBlockIfNeeded(true, false)
				for {
					pc := pcs[s.p.bft.pendingFetchTargetConnID]
					if pc == nil {
						break
					}
					c++
					if c > 100000 {
						t.Fatal("storm")
					}
					ip := pc.remoteIP
					delete(pcs, pc.connID)
					tgt := s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash)
					s.drop(pc)
					np := s.add(v4(ip))
					pcs[np.connID] = np
					if tgt {
						s.p.requestPendingQuorumBlockIfNeeded(false, true)
					}
				}
			}
			if c < k || c > 4*k {
				t.Errorf("k=%d minute=%d requests=%d", k, mn, c)
			}
			perMin = append(perMin, c)
		}
		t.Logf("H k=%d bad-body IPs: asks per minute %v", k, perMin)
	}
}

// I: honest reconnect keeps its revisit position.
func TestAuditR17B2_HonestReconnectKeepsPosition(t *testing.T) {
	e := newR11IEnv(t, "r17b2-i", false)
	s := newR15B1Sim(t, e.victim, "r17i")
	s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
	for i := 0; i < 8; i++ {
		s.add(v4(fmt.Sprintf("198.51.100.%d", i+1)))
	}
	h := s.add(v4("203.0.113.1"))
	s.run(h, 100, func(uint64) {})
	var gaps []int
	for i := 0; i < 6; i++ {
		// reconnect after every 2 attacker asks
		cnt := 0
		done := false
		for !done && cnt < 400 {
			s.drop(h)
			h = s.add(v4("203.0.113.1"))
			a, _ := s.run(h, 2, func(uint64) {})
			cnt += a
			done = s.p.bft.pendingFetchTargetConnID == h.connID
		}
		gaps = append(gaps, cnt)
	}
	if _, _, worst := r15Stats(gaps); worst > 20 {
		t.Errorf("reconnected group waited %d asks", worst)
	}
	t.Logf("I honest reconnecting every 2 asks with 8 online groups: gaps %v", gaps)
}
