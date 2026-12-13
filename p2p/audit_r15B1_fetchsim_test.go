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

type r15b1Addr string

func (a r15b1Addr) Network() string { return "tcp" }
func (a r15b1Addr) String() string  { return string(a) }

// r15b1Sink is a net.Conn that accepts every write and never answers.
type r15b1Sink struct{ ra net.Addr }

func (c *r15b1Sink) Read(b []byte) (int, error)         { select {} }
func (c *r15b1Sink) Write(b []byte) (int, error)        { return len(b), nil }
func (c *r15b1Sink) Close() error                       { return nil }
func (c *r15b1Sink) LocalAddr() net.Addr                { return r15b1Addr("10.0.0.1:1") }
func (c *r15b1Sink) RemoteAddr() net.Addr               { return c.ra }
func (c *r15b1Sink) SetDeadline(t time.Time) error      { return nil }
func (c *r15b1Sink) SetReadDeadline(t time.Time) error  { return nil }
func (c *r15b1Sink) SetWriteDeadline(t time.Time) error { return nil }

type r15b1Sim struct {
	p     *PeerNode
	port  int
	fresh int
}

func newR15B1Sim(t *testing.T, base *PeerNode, seed string) *r15b1Sim {
	p := NewPeerNode(seed, base.Chain)
	p.bft.pendingQuorumHeight = 1
	p.bft.pendingQuorumHash = ncrypto.DomainHash("r15b1", []byte(seed))
	p.bft.pendingQuorumQC = &ledger.QuorumCertificate{Height: 1}
	return &r15b1Sim{p: p}
}

func (s *r15b1Sim) add(hostport func(port int) string) *peerConn {
	s.port++
	c := &r15b1Sink{ra: r15b1Addr(hostport(1024 + s.port%60000))}
	pc := &peerConn{conn: c, inbound: true, remoteIP: remoteIPFromConn(c), helloSeen: true, remoteID: fmt.Sprintf("x%d", s.port)}
	s.p.peersMu.Lock()
	s.p.nextConnID++
	pc.connID = s.p.nextConnID
	s.p.peers[pc] = struct{}{}
	s.p.peersMu.Unlock()
	return pc
}
func (s *r15b1Sim) drop(pc *peerConn) {
	s.p.peersMu.Lock()
	delete(s.p.peers, pc)
	s.p.peersMu.Unlock()
}

// run advances gossip ticks until honest is asked; returns #attacker asks before and ticks.
func (s *r15b1Sim) run(honest *peerConn, maxAsks int, onAsk func(id uint64)) (asks int, ticks int) {
	last := uint64(0)
	for asks < maxAsks {
		s.p.requestPendingQuorumBlockIfNeeded(true, false)
		ticks++
		s.p.bftMu.Lock()
		id := s.p.bft.pendingFetchTargetConnID
		fresh := id != 0 && s.p.bft.pendingFetchWaitTicks == s.p.bft.pendingFetchBackoffTicks && id != last
		s.p.bftMu.Unlock()
		if fresh {
			last = id
			if id == honest.connID {
				return
			}
			asks++
			onAsk(id)
		}
	}
	return
}

func r15q(xs []int) string {
	cp := append([]int(nil), xs...)
	sort.Ints(cp)
	return fmt.Sprintf("median=%d p90=%d max=%d", cp[len(cp)/2], cp[len(cp)*9/10], cp[len(cp)-1])
}

func r15Stats(xs []int) (median, p90, max int) {
	cp := append([]int(nil), xs...)
	sort.Ints(cp)
	return cp[len(cp)/2], cp[len(cp)*9/10], cp[len(cp)-1]
}

func v4(a string) func(int) string { return func(p int) string { return fmt.Sprintf("%s:%d", a, p) } }

func TestAuditR15B1_FetchSim(t *testing.T) {
	e := newR11IEnv(t, "r15b1-sim", false)
	const trials = 60
	// S1: k attacker IPv4s x m conns, each re-dials on ask (same IP). Honest has own IP.
	for _, c := range []struct{ k, m int }{{1, 1}, {1, 7}, {4, 8}, {8, 7}, {60, 1}} {
		var asks, ticks []int
		for tr := 0; tr < trials; tr++ {
			s := newR15B1Sim(t, e.victim, fmt.Sprintf("s1-%d-%d-%d", c.k, c.m, tr))
			byID := map[uint64]string{}
			pcs := map[uint64]*peerConn{}
			mk := func(ip string) { pc := s.add(v4(ip)); byID[pc.connID] = ip; pcs[pc.connID] = pc }
			for i := 0; i < c.k; i++ {
				for j := 0; j < c.m; j++ {
					mk(fmt.Sprintf("198.51.100.%d", i+1))
				}
			}
			h := s.add(v4("203.0.113.1"))
			a, tk := s.run(h, 2000, func(id uint64) { s.drop(pcs[id]); mk(byID[id]) })
			asks = append(asks, a)
			ticks = append(ticks, tk)
		}
		_, _, maxA := r15Stats(asks)
		t.Logf("S1 distinct honest IP: k=%d IPs m=%d conns/IP reconnecting: attacker asks before honest %s; ticks %s", c.k, c.m, r15q(asks), r15q(ticks))
		// Under Round-16 alternating slots (1 fresh : 1 oldest-asked, no back-to-back
		// repeat of the just-asked group), the exact worst-case bound for k fixed
		// attacker groups (independent of m reconnects/IP) is 2*k-1 (1 for k=1).
		bound := 2*c.k - 1
		if maxA > bound {
			t.Errorf("S1 bound 2*k-1=%d (k=%d m=%d) exceeded: %d", bound, c.k, c.m, maxA)
		}
	}
	// S3: honest shares NAT IP with m reconnecting silent attackers + k other attacker IPs.
	for _, c := range []struct{ k, m int }{{0, 1}, {0, 7}, {7, 7}} {
		var asks, ticks []int
		for tr := 0; tr < trials; tr++ {
			s := newR15B1Sim(t, e.victim, fmt.Sprintf("s3-%d-%d-%d", c.k, c.m, tr))
			byID := map[uint64]string{}
			pcs := map[uint64]*peerConn{}
			mk := func(ip string) { pc := s.add(v4(ip)); byID[pc.connID] = ip; pcs[pc.connID] = pc }
			for j := 0; j < c.m; j++ {
				mk("203.0.113.1")
				for i := 0; i < c.k; i++ {
					mk(fmt.Sprintf("198.51.100.%d", i+1))
				}
			}
			h := s.add(v4("203.0.113.1"))
			a, tk := s.run(h, 2000, func(id uint64) { s.drop(pcs[id]); mk(byID[id]) })
			asks = append(asks, a)
			ticks = append(ticks, tk)
		}
		_, _, maxA := r15Stats(asks)
		t.Logf("S3 honest shares IP with m=%d silent reconnecting attackers + %d other attacker IPs: asks before honest %s; ticks %s (x0.2s)", c.m, c.k, r15q(asks), r15q(ticks))
		if maxA >= 2000 {
			t.Errorf("S3 honest starved (hit cap 2000) for k=%d m=%d", c.k, c.m)
		}
	}
	// S2: each reconnect uses a FRESH IPv6 /64 (attacker owns a /48); honest with 0 or 1 prior timeout.
	// With addrman /32 IPv6 grouping, all /64s in 2001:db8:1::/48 collapse to ONE /32 group
	// ("2001:db8::/32"), so honest is strictly asked after at most 1 attacker ask even when glob=1.
	for _, glob := range []int{0, 1} {
		for _, m := range []int{1, 8, 32, 60} {
			var asks []int
			for tr := 0; tr < 15; tr++ {
				s := newR15B1Sim(t, e.victim, fmt.Sprintf("s2-%d-%d-%d", glob, m, tr))
				pcs := map[uint64]*peerConn{}
				n := 0
				mk := func() {
					n++
					nn := n
					pc := s.add(func(p int) string { return fmt.Sprintf("[2001:db8:1:%x::1]:%d", nn, p) })
					pcs[pc.connID] = pc
				}
				for j := 0; j < m; j++ {
					mk()
				}
				h := s.add(v4("203.0.113.1"))
				for g := 0; g < glob; g++ {
					s.p.bft.pendingFetchGlobalTimeouts.Record("203.0.113.1")
				}
				a, _ := s.run(h, 3000, func(id uint64) { s.drop(pcs[id]); mk() })
				asks = append(asks, a)
			}
			_, _, maxA := r15Stats(asks)
			t.Logf("S2 fresh-/64-per-reconnect (/48 collapsed to /32): honest prior global timeouts=%d, attacker conns=%d: asks(~1s each) before honest %s (cap 3000)", glob, m, r15q(asks))
			if maxA > 1 {
				t.Errorf("S2 (/48 -> /32) glob=%d m=%d exceeded bound 1: max=%d", glob, m, maxA)
			}
		}
	}
	// S2b: each reconnect uses a BRAND-NEW distinct IPv6 /32 (cannot be collapsed by /32 grouping),
	// with honest having 1 prior global timeout. Global demotion must affect strictly ONE pass
	// and never permanently rank honest behind fresh subnets (previously median ~1027 at m=8).
	for _, m := range []int{1, 8, 32} {
		var asks []int
		for tr := 0; tr < 25; tr++ {
			s := newR15B1Sim(t, e.victim, fmt.Sprintf("s2b-fresh32-%d-%d", m, tr))
			pcs := map[uint64]*peerConn{}
			n := 0
			mk := func() {
				n++
				hi := 0x2001 + (n / 60000)
				lo := 0x0db8 + (n % 60000)
				pc := s.add(func(p int) string { return fmt.Sprintf("[%x:%x:1:1::1]:%d", hi, lo, p) })
				pcs[pc.connID] = pc
			}
			for j := 0; j < m; j++ {
				mk()
			}
			h := s.add(v4("203.0.113.1"))
			s.p.bft.pendingFetchGlobalTimeouts.Record("203.0.113.1")
			a, _ := s.run(h, 3000, func(id uint64) { s.drop(pcs[id]); mk() })
			asks = append(asks, a)
		}
		med, _, maxA := r15Stats(asks)
		t.Logf("S2b fresh-distinct-/32-per-reconnect: honest prior global timeouts=1, attacker conns=%d: asks before honest %s (cap 3000)", m, r15q(asks))
		// With one-pass demotion, expected asks is ~1.5*m..2.5*m (linear in m, zero exponential 2^m blowup).
		if med > 4*m+4 || maxA >= 3000 {
			t.Errorf("S2b one-pass demotion violated for m=%d: median=%d (want <=%d), max=%d", m, med, 4*m+4, maxA)
		}
	}
}

// Key derivation on the REAL remoteIP produced by attachConnStatus (remoteIPFromConn).
func TestAuditR15B1_Keys(t *testing.T) {
	cases := []struct {
		addr      string
		wantIP    string
		wantGroup string
		wantBad   string
	}{
		{"203.0.113.9:1", "203.0.113.9", "203.0.113.9", "203.0.113.9"},
		{"[::ffff:203.0.113.9]:2", "203.0.113.9", "203.0.113.9", "203.0.113.9"},
		{"[2001:db8:1:2::9]:3", "2001:db8:1:2::/64", "2001:db8::/32", "2001:db8:1:2::/64"},
		{"[2001:db8:1:2:ffff::1]:4", "2001:db8:1:2::/64", "2001:db8::/32", "2001:db8:1:2::/64"},
		{"[2001:db8:1:3::1]:5", "2001:db8:1:3::/64", "2001:db8::/32", "2001:db8:1:3::/64"},
		{"[::1]:6", "::1", "::1", "loopback:in:77"},
		{"127.0.0.1:7", "127.0.0.1", "127.0.0.1", "loopback:in:77"},
		{"[fe80::1%en0]:8", "fe80::/64", "fe80::/32", "fe80::/64"},
	}
	for _, tc := range cases {
		pc := &peerConn{connID: 77, inbound: true, conn: &r15b1Sink{ra: r15b1Addr(tc.addr)}}
		pc.remoteIP = remoteIPFromConn(pc.conn)
		gotGroup := fetchRemoteGroupKey(pc)
		gotBad := fetchBadPeerKey(pc)
		t.Logf("%-28s remoteIP=%-22q group=%-22q bad=%q", tc.addr, pc.remoteIP, gotGroup, gotBad)
		if pc.remoteIP != tc.wantIP || gotGroup != tc.wantGroup || gotBad != tc.wantBad {
			t.Errorf("%s: got (remoteIP=%q group=%q bad=%q), want (%q %q %q)",
				tc.addr, pc.remoteIP, gotGroup, gotBad, tc.wantIP, tc.wantGroup, tc.wantBad)
		}
	}
}
