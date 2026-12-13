package p2p

import (
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// Self-contained simulator so the same file runs on main, 49fffbf and the PR head.
type r18Addr string

func (a r18Addr) Network() string { return "tcp" }
func (a r18Addr) String() string  { return string(a) }

type r18Sink struct{ ra net.Addr }

func (c *r18Sink) Read(b []byte) (int, error)         { select {} }
func (c *r18Sink) Write(b []byte) (int, error)        { return len(b), nil }
func (c *r18Sink) Close() error                       { return nil }
func (c *r18Sink) LocalAddr() net.Addr                { return r18Addr("10.0.0.1:1") }
func (c *r18Sink) RemoteAddr() net.Addr               { return c.ra }
func (c *r18Sink) SetDeadline(t time.Time) error      { return nil }
func (c *r18Sink) SetReadDeadline(t time.Time) error  { return nil }
func (c *r18Sink) SetWriteDeadline(t time.Time) error { return nil }

type r18Sim struct {
	p    *PeerNode
	port int
}

func newR18Sim(base *PeerNode, seed string) *r18Sim {
	p := NewPeerNode(seed, base.Chain)
	p.bft.pendingQuorumHeight = 1
	p.bft.pendingQuorumHash = ncrypto.DomainHash("r18b2", []byte(seed))
	p.bft.pendingQuorumQC = &ledger.QuorumCertificate{Height: 1}
	return &r18Sim{p: p}
}
func (s *r18Sim) add(ip string) *peerConn {
	s.port++
	c := &r18Sink{ra: r18Addr(net.JoinHostPort(ip, fmt.Sprint(1024+s.port%60000)))}
	pc := &peerConn{conn: c, inbound: true, remoteIP: remoteIPFromConn(c), helloSeen: true, remoteID: fmt.Sprintf("x%d", s.port)}
	s.p.peersMu.Lock()
	s.p.nextConnID++
	pc.connID = s.p.nextConnID
	s.p.peers[pc] = struct{}{}
	s.p.peersMu.Unlock()
	return pc
}
func (s *r18Sim) drop(pc *peerConn) {
	s.p.peersMu.Lock()
	delete(s.p.peers, pc)
	s.p.peersMu.Unlock()
}
func (s *r18Sim) tick()       { s.p.requestPendingQuorumBlockIfNeeded(true, false) }
func (s *r18Sim) tgt() uint64 { return s.p.bft.pendingFetchTargetConnID }
func (s *r18Sim) bad(pc *peerConn) {
	if s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash) {
		s.p.requestPendingQuorumBlockIfNeeded(false, true)
	}
}
func r18q(xs []int) string {
	cp := append([]int(nil), xs...)
	sort.Ints(cp)
	return fmt.Sprintf("median=%d p90=%d max=%d", cp[len(cp)/2], cp[len(cp)*9/10], cp[len(cp)-1])
}

// A: attacker behind honest's NAT pushes one unsolicited bad body every `every`
// ticks from a new connection; q silent attacker IPs keep the request slot busy,
// so cooldown expiry and slot availability need not coincide.
func TestAuditR18B2_NATPushPlusSilentSlots(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r18b2-a", false)
	const cap = 18000 // 1h
	for _, q := range []int{0, 1, 3, 8} {
		for _, every := range []int{1, 5, 10, 25, 190} {
			var first []int
			never := 0
			for tr := 0; tr < 20; tr++ {
				s := newR18Sim(e.victim, fmt.Sprintf("r18a-%d-%d-%d", q, every, tr))
				for i := 0; i < q; i++ {
					s.add(fmt.Sprintf("198.51.100.%d", i+1))
				}
				s.tick() // initialise per-height state (a mark before the first tick is wiped)
				b := s.add("203.0.113.1")
				s.bad(b)
				s.drop(b)
				h := s.add("203.0.113.1")
				got := cap
				for tk := 1; tk <= cap; tk++ {
					s.tick()
					if s.tgt() == h.connID {
						got = tk
						break
					}
					if (tk+tr)%every == 0 {
						b := s.add("203.0.113.1")
						s.bad(b)
						s.drop(b)
					}
				}
				if got == cap {
					never++
				}
				first = append(first, got)
			}
			t.Logf("A silent=%d push every %.1fs: ticks to first honest ask %s; never in 1h: %d/20", q, float64(every)*0.2, r18q(first), never)
			if never > 0 {
				t.Errorf("A silent=%d push every %.1fs: honest peer starved in %d/20 trials", q, float64(every)*0.2, never)
			}
		}
	}
}

// C: honest shares /32 with m instant bad-body responders on rotating /64s.
// flood: additional stream of fresh silent groups, honest's group already timed out.
func TestAuditR18B2_SameSlash32(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r18b2-c", false)
	for _, flood := range []int{0, 1, 3} {
		for _, m := range []int{1, 8, 32} {
			flood, m := flood, m
			t.Run(fmt.Sprintf("flood=%d/m=%d", flood, m), func(t *testing.T) {
				t.Parallel()
				var asks []int
				for tr := 0; tr < 200; tr++ {
					s := newR18Sim(e.victim, fmt.Sprintf("r18c-%d-%d-%d", flood, m, tr))
					pcs := map[uint64]*peerConn{}
					fl := map[uint64]*peerConn{}
					n, f := 0, 0
					mk := func() {
						n++
						pc := s.add(fmt.Sprintf("2a01:4f8:aaaa:%x::1", n%65536))
						pcs[pc.connID] = pc
					}
					mkf := func() {
						f++
						pc := s.add(fmt.Sprintf("%d.%d.%d.7", 20+f/65536, f/256%256, f%256))
						fl[pc.connID] = pc
					}
					h := s.add("2a01:4f8:bbbb::1")
					if flood > 0 { // let honest time out once
						for i := 0; i < 8; i++ {
							s.tick()
						}
					}
					for j := 0; j < m; j++ {
						mk()
					}
					for j := 0; j < flood; j++ {
						mkf()
					}
					for i := 0; i < 60 && s.tgt() == h.connID; i++ {
						s.tick()
					}
					a, last := 0, uint64(0)
					for tk := 0; a < 3000 && tk < 60000; tk++ {
						id := s.tgt()
						if id == h.connID {
							break
						}
						if pc := pcs[id]; pc != nil {
							a++
							delete(pcs, id)
							s.p.markPendingFetchPeerBad(pc, s.p.bft.pendingQuorumHash)
							s.drop(pc)
							mk()
							s.p.requestPendingQuorumBlockIfNeeded(false, true)
							continue
						}
						s.tick()
						if pc := fl[last]; pc != nil && s.tgt() != last {
							delete(fl, last)
							s.drop(pc)
							mkf()
						}
						last = s.tgt()
					}
					asks = append(asks, a)
				}
				capn := 0
				for _, a := range asks {
					if a >= 3000 {
						capn++
					}
				}
				t.Logf("C flood=%d m=%d: bad bodies before honest %s; capped=%d/200", flood, m, r18q(asks), capn)
				if capn > 0 {
					t.Errorf("C flood=%d m=%d: honest peer capped at 3000 bad bodies in %d/200 trials", flood, m, capn)
				}
			})
		}
	}
}

// A2: the attacker knows when it struck, so it only pushes a short burst (one
// body per second for 6 s) around each expected expiry instead of continuously.
func TestAuditR18B2_NATBurstAtExpiry(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r18b2-a2", false)
	for _, q := range []int{1, 3, 8} {
		never, pushes := 0, 0
		for tr := 0; tr < 20; tr++ {
			s := newR18Sim(e.victim, fmt.Sprintf("r18a2-%d-%d", q, tr))
			for i := 0; i < q; i++ {
				s.add(fmt.Sprintf("198.51.100.%d", i+1))
			}
			for i := 0; i <= tr; i++ {
				s.tick()
			}
			push := func() {
				b := s.add("203.0.113.1")
				s.bad(b)
				s.drop(b)
				pushes++
			}
			push()
			h := s.add("203.0.113.1")
			cd := []int{25, 50, 100, 200}
			strike, next, asked := 0, cd[0], false
			for tk := 1; tk <= 18000 && !asked; tk++ {
				s.tick()
				asked = s.tgt() == h.connID
				if !asked && tk >= next && (tk-next)%2 == 0 {
					push()
					if strike < 3 {
						strike++
					}
					next = tk + cd[strike]
				}
			}
			if !asked {
				never++
			}
		}
		t.Logf("A2 silent=%d: honest never asked in 1h: %d/20; bad bodies per trial=%d", q, never, pushes/20)
		if never > 0 {
			t.Errorf("A2 silent=%d: honest peer starved by burst pushes in %d/20 trials", q, never)
		}
	}
}

// B: real TCP + real gossip loop. 3 silent attacker IPs, one honest server that
// shares its IP with an attacker pushing one unrequested bad body per second.
func TestAuditR18B2_NetNATPushPlusSilent(t *testing.T) {
	const trials = 6
	for _, attack := range []bool{false, true} {
		for tr := 0; tr < trials; tr++ {
			attack, tr := attack, tr
			t.Run(fmt.Sprintf("attack=%v/%d", attack, tr), func(t *testing.T) {
				t.Parallel()
				e := newR11IEnv(t, fmt.Sprintf("r18b2-net-%v-%d", attack, tr), false)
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
				for i := 0; i < 3; i++ {
					r15b1Attach(t, e.victim, fmt.Sprintf("198.51.100.%d:1", i+1), fmt.Sprintf("silent%d", i), nil)
				}
				time.Sleep(600 * time.Millisecond)
				pushes := 0
				push := func() {
					pushes++
					b := r15b1Attach(t, e.victim, fmt.Sprintf("203.0.113.1:%d", 5000+pushes), fmt.Sprintf("bad%d", pushes), nil)
					_ = writeFrame(b.conn, MsgBlock, tam)
					time.Sleep(100 * time.Millisecond)
					_ = b.conn.Close()
				}
				push()
				honest := r15b1Attach(t, e.victim, "203.0.113.1:6000", "honest", func(r *r15b1Raw) { _ = writeFrame(r.conn, MsgBlock, good) })
				start := time.Now()
				for time.Since(start) < 120*time.Second && r15b1Height(e.victim) == 0 {
					time.Sleep(900 * time.Millisecond)
					if attack {
						push()
					}
				}
				t.Logf("NET attack=%v: after %.1fs height=%d honestGets=%d badBodies=%d", attack, time.Since(start).Seconds(), r15b1Height(e.victim), honest.gets.Load(), pushes)
				if r15b1Height(e.victim) != 1 || honest.gets.Load() == 0 {
					t.Errorf("NET attack=%v/%d: honest NAT peer failed to commit within 120s (height=%d honestGets=%d badBodies=%d)", attack, tr, r15b1Height(e.victim), honest.gets.Load(), pushes)
				}
			})
		}
	}
}
