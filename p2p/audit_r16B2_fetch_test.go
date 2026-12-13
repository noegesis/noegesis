package p2p

import (
	"fmt"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

func r16b2Fresh4(n int) string {
	return fmt.Sprintf("%d.%d.%d.%d", 11+n/(254*250*250), 1+(n/(250*250))%250, 1+(n/250)%250, 1+n%250)
}
func r16b2v6(a string) func(int) string {
	return func(p int) string { return fmt.Sprintf("[%s]:%d", a, p) }
}

// A: honest timed out once AT THIS HEIGHT (or a silent host sharing its group did);
// attacker redials from a fresh group after each ask. Cap 3000 asks (~1s each).
func TestAuditR16B2_SameHeightTimeoutRanksBehindFreshGroups(t *testing.T) {
	e := newR11IEnv(t, "r16b2-a", false)
	for _, mode := range []string{"honest-timed-out-once", "silent-neighbour-same-v6-/32"} {
		for _, m := range []int{1, 8} {
			var asks []int
			for tr := 0; tr < 5; tr++ {
				s := newR15B1Sim(t, e.victim, fmt.Sprintf("r16a-%s-%d-%d", mode, m, tr))
				var h *peerConn
				if mode == "honest-timed-out-once" {
					h = s.add(v4("203.0.113.1"))
					s.run(h, 5, func(uint64) {}) // honest asked, will time out
				} else {
					a := s.add(r16b2v6("2a01:4f8:aaaa::1"))
					s.run(a, 5, func(uint64) {}) // attacker asked, silent
					h = s.add(r16b2v6("2a01:4f8:bbbb::1"))
				}
				pcs := map[uint64]*peerConn{}
				n := 0
				mk := func() { n++; pc := s.add(v4(r16b2Fresh4(n))); pcs[pc.connID] = pc }
				for j := 0; j < m; j++ {
					mk()
				}
				a, _ := s.run(h, 3000, func(id uint64) {
					if pc := pcs[id]; pc != nil {
						s.drop(pc)
						mk()
					}
				})
				asks = append(asks, a)
			}
			t.Logf("A %s m=%d: asks before honest %s (cap 3000)", mode, m, r15q(asks))
			_, _, maxA := r15Stats(asks)
			if maxA > 6 {
				t.Errorf("A %s m=%d: honest starved behind fresh groups (max=%d, want <=6)", mode, m, maxA)
			}
		}
	}
}

// A2: attacker owns a finite pool (one /24); time until honest is asked.
func TestAuditR16B2_FiniteV4Pool(t *testing.T) {
	e := newR11IEnv(t, "r16b2-a2", false)
	for _, pool := range []int{16, 254, 1024} {
		s := newR15B1Sim(t, e.victim, fmt.Sprintf("r16a2-%d", pool))
		h := s.add(v4("203.0.113.1"))
		s.run(h, 5, func(uint64) {})
		pcs := map[uint64]*peerConn{}
		n := 0
		mk := func() { n++; pc := s.add(v4(r16b2Fresh4(n % pool))); pcs[pc.connID] = pc }
		for j := 0; j < 8; j++ {
			mk()
		}
		a, tk := s.run(h, 5000, func(id uint64) {
			if pc := pcs[id]; pc != nil {
				s.drop(pc)
				mk()
			}
		})
		t.Logf("A2 pool=%d IPv4 (one ISP range, single addrman /16): asks before honest=%d, sim time=%.0fs", pool, a, float64(tk)*0.2)
		if a > 20 {
			t.Errorf("A2 pool=%d: honest waited %d asks (want <=20 regardless of pool size)", pool, a)
		}
	}
}

// B: one bad body from honest's bad-key, then attacker keeps >=1 never-asked conn alive.
func TestAuditR16B2_BadListNeverClearsWithFreshConns(t *testing.T) {
	e := newR11IEnv(t, "r16b2-b", false)
	cases := []struct {
		name, bad, honest string
		fresh             bool
	}{
		{"same-v4-NAT,no-fresh", "203.0.113.1", "203.0.113.1", false},
		{"same-v4-NAT,fresh", "203.0.113.1", "203.0.113.1", true},
		{"v6-/32-neighbour,no-fresh", "2a01:4f8:aaaa::1", "2a01:4f8:bbbb::1", false},
		{"v6-/32-neighbour,fresh", "2a01:4f8:aaaa::1", "2a01:4f8:bbbb::1", true},
	}
	for _, c := range cases {
		mkAddr := func(a string) func(int) string {
			if c.name[:2] == "v6" {
				return r16b2v6(a)
			}
			return v4(a)
		}
		s := newR15B1Sim(t, e.victim, "r16b-"+c.name)
		pcs := map[uint64]*peerConn{}
		n := 0
		mk := func() { n++; pc := s.add(v4(r16b2Fresh4(n))); pcs[pc.connID] = pc }
		for j := 0; j < 4; j++ {
			mk()
		}
		// install the pending hash, then attacker pushes one bad body and leaves
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
		bad := s.add(mkAddr(c.bad))
		s.p.markPendingFetchPeerBad(bad, s.p.bft.pendingQuorumHash)
		s.drop(bad)
		h := s.add(mkAddr(c.honest))
		a, tk := s.run(h, 3000, func(id uint64) {
			if c.fresh {
				s.drop(pcs[id])
				mk()
			}
		})
		t.Logf("B %s: asks before honest=%d (cap 3000), sim time=%.0fs, badList=%d", c.name, a, float64(tk)*0.2, len(s.p.bft.pendingFetchBadPeers))
		if a > 30 {
			t.Errorf("B %s: bad-peer cooldown did not recover independently of fresh conns (asks=%d, want <=30)", c.name, a)
		}
	}
}

// C: same-key attacker re-marks bad on every clear (bad conn reconnects). How often is honest asked?
func TestAuditR16B2_RemarkLoop(t *testing.T) {
	e := newR11IEnv(t, "r16b2-c", false)
	for _, k := range []int{1, 7} { // attacker conns sharing honest's key
		var first []int
		remarks := 0
		for tr := 0; tr < 40; tr++ {
			s := newR15B1Sim(t, e.victim, fmt.Sprintf("r16c-%d-%d", k, tr))
			s.p.fetchSecretKey = s.p.bft.pendingQuorumHash // Reproducible test-only ring for this trial.
			h := s.add(v4("203.0.113.1"))
			atk := map[uint64]*peerConn{}
			for i := 0; i < k; i++ {
				pc := s.add(v4("203.0.113.1"))
				atk[pc.connID] = pc
			}
			s.p.requestPendingQuorumBlockIfNeeded(true, false)
			ticks := 0
			for ; ticks < 20000; ticks++ {
				s.p.bftMu.Lock()
				id := s.p.bft.pendingFetchTargetConnID
				nbad := len(s.p.bft.pendingFetchBadPeers)
				s.p.bftMu.Unlock()
				if id == h.connID {
					break
				}
				if nbad == 0 { // attacker pushes a bad body the instant the list is clear
					var pc *peerConn
					if pc = atk[id]; pc == nil {
						for _, pc = range atk {
							break
						}
					}
					if s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash) {
						s.p.requestPendingQuorumBlockIfNeeded(false, true)
					}
					s.drop(pc)
					delete(atk, pc.connID)
					np := s.add(v4("203.0.113.1"))
					atk[np.connID] = np
					remarks++
				}
				s.p.requestPendingQuorumBlockIfNeeded(true, false)
			}
			first = append(first, ticks)
		}
		t.Logf("C k=%d re-marking same-IP conns: ticks(0.2s) until honest asked %s; bad bodies/trial=%.1f", k, r15q(first), float64(remarks)/40)
		if _, _, worst := r15Stats(first); worst > 4000 {
			t.Errorf("C k=%d: honest starved in remark loop (max=%d ticks, limit=4000)", k, worst)
		}
	}
}

// D: grouping table for special ranges.
func TestAuditR16B2_GroupTable(t *testing.T) {
	for _, a := range []string{"::ffff:1.2.3.4", "2002:0102:0304::1", "2002:0102:ffff::1", "2001:0:1234::1", "2001:0:ffff::9", "64:ff9b::102:304", "64:ff9b::808:808", "2001:470:1::1", "2001:470:f000::1", "fe80::1%en0", "fe80::1%en1", "fc00:1::1", "::1", "::1%lo0", "::", "::1.2.3.4"} {
		pc := &peerConn{connID: 5, inbound: true, remoteIP: rateLimitIPKey(a)}
		t.Logf("%-22s rate=%-24s group=%-18s bad=%s", a, pc.remoteIP, fetchRemoteGroupKey(pc), fetchBadPeerKey(pc))
	}
}

// E: per-height map growth under connection churn while height is stalled.
func TestAuditR16B2_StateGrowth(t *testing.T) {
	e := newR11IEnv(t, "r16b2-e", false)
	s := newR15B1Sim(t, e.victim, "r16e")
	for i := 0; i < 20000; i++ {
		pc := s.add(v4("198.51.100.7"))
		s.p.bftMu.Lock()
		s.p.bft.pendingFetchInFlight = false // tick boundary reached
		s.p.bft.pendingFetchWaitTicks = 0
		s.p.bftMu.Unlock()
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
		s.drop(pc)
	}
	t.Logf("E after 20000 churned conns: connTimeouts=%d groupTimeouts=%d maxByGroup=%d global=%d", len(s.p.bft.pendingFetchConnTimeouts), len(s.p.bft.pendingFetchGroupTimeouts), len(s.p.bft.pendingFetchMaxConnByGroup), len(s.p.bft.pendingFetchGlobalTimeouts.items))
	if len(s.p.bft.pendingFetchConnTimeouts) > 128 {
		t.Errorf("E unbounded connTimeouts growth under churn: %d (want <=128)", len(s.p.bft.pendingFetchConnTimeouts))
	}
}

// F: real TCP, real gossip loop: one bad body from honest's NAT IP, attacker keeps fresh silent IPs.
func TestAuditR16B2_NetNATBadBodyWithFreshSilentConns(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		fresh := fresh
		t.Run(fmt.Sprintf("fresh=%v", fresh), func(t *testing.T) {
			t.Parallel()
			e := newR11IEnv(t, fmt.Sprintf("r16b2-net-%v", fresh), false)
			good, err := toWireBlock(e.cand)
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
			n := 0
			var mk func()
			asked := make(chan *r15b1Raw, 256)
			mk = func() {
				n++
				r15b1Attach(t, e.victim, r16b2Fresh4(n)+":4000", fmt.Sprintf("atk%d", n), func(r *r15b1Raw) { asked <- r })
			}
			tam, err := toWireBlock(e.tampered(t))
			if err != nil {
				t.Fatal(err)
			}
			// Round-18 Section 5.1: only a solicited bad reply cools down the shared NAT key.
			// Attach bad first so it is queried and replies with the tampered body.
			bad := r15b1Attach(t, e.victim, "203.0.113.1:5000", "bad", func(r *r15b1Raw) {
				_ = writeFrame(r.conn, MsgBlock, tam)
			})
			waitExamCond(t, 5*time.Second, func() bool {
				e.victim.bftMu.Lock()
				defer e.victim.bftMu.Unlock()
				return len(e.victim.bft.pendingFetchBadPeers) == 1
			}, "bad marked")
			_ = bad.conn.Close()
			for i := 0; i < 3; i++ {
				mk()
			}
			honest := r15b1Attach(t, e.victim, "203.0.113.1:6000", "honest", func(r *r15b1Raw) { _ = writeFrame(r.conn, MsgBlock, good) })
			start := time.Now()
			for time.Since(start) < 40*time.Second && r15b1Height(e.victim) == 0 {
				select {
				case r := <-asked:
					if fresh {
						_ = r.conn.Close()
						mk()
					}
				case <-time.After(50 * time.Millisecond):
				}
			}
			t.Logf("F fresh=%v: after %.1fs height=%d honestGets=%d attackerIPsUsed=%d", fresh, time.Since(start).Seconds(), r15b1Height(e.victim), honest.gets.Load(), n)
			if r15b1Height(e.victim) != 1 || honest.gets.Load() == 0 {
				t.Errorf("F fresh=%v: victim did not recover honest NAT peer within 40s (height=%d honestGets=%d)", fresh, r15b1Height(e.victim), honest.gets.Load())
			}
		})
	}
}

// G: mitigation check: honest (bad-keyed, never asked) pushes a height+1 block; does victim then fetch from it?
func TestAuditR16B2_NextHeightPushBypassesStarvation(t *testing.T) {
	e := newR11IEnv(t, "r16b2-g", false)
	good, err := toWireBlock(e.cand)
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
	honest := r15b1Attach(t, e.victim, "203.0.113.1:6000", "honest", func(r *r15b1Raw) { _ = writeFrame(r.conn, MsgBlock, good) })
	e.victim.bftMu.Lock()
	e.victim.bft.pendingFetchBadPeers = map[string]uint64{"203.0.113.1": 1 << 20}
	e.victim.bftMu.Unlock()
	time.Sleep(1500 * time.Millisecond)
	before := honest.gets.Load()
	next := *good
	next.Header.Height = 2
	if err := writeFrame(honest.conn, MsgBlock, &next); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	t.Logf("G gets before push=%d after=%d height=%d", before, honest.gets.Load(), r15b1Height(e.victim))
}
