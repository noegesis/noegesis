package p2p

import (
	"net"
	"sort"
	"time"
)

// AddPersistentPeers registers static or DNS-resolved seed addresses that the
// background reconnect loop will continuously maintain connections to.
func (p *PeerNode) AddPersistentPeers(addrs []string) {
	selfAddr := p.advertiseAddr()
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	if p.persistentPeers == nil {
		p.persistentPeers = make(map[string]struct{})
	}
	for _, raw := range addrs {
		norm, ok := ValidateDialAddr(raw)
		if !ok || norm == selfAddr {
			continue
		}
		p.persistentPeers[norm] = struct{}{}
		// Only IP-literal addresses enter the eclipse-resistant PEX addrman.
		if ipNorm, ok := ValidatePeerAddr(norm); ok {
			p.addrBook.Add(ipNorm, "local-persistent:"+pexNetGroup(ipNorm))
		}
	}
}

// isOutboundConnectedToLocked reports whether this node already holds an
// outbound connection it initiated to addr. Unauthenticated inbound connections
// claiming addr in HelloMsg.ListenAddr NEVER satisfy this check (Round-8 P0 #4).
func (p *PeerNode) isOutboundConnectedToLocked(addr string) bool {
	for pc := range p.peers {
		if !pc.inbound && pc.dialedAddr == addr {
			return true
		}
	}
	return false
}

func (p *PeerNode) isConnectedToLocked(addr string) bool {
	return p.isOutboundConnectedToLocked(addr)
}

// StartReconnectLoop launches a background self-healing reconnect loop that dials
// any disconnected persistent peers (and falls back to PEX knownAddrs if this
// node becomes completely isolated) with per-peer exponential backoff.
// Stops cleanly when Close() closes p.closed.
func (p *PeerNode) StartReconnectLoop(baseInterval, maxBackoff time.Duration) {
	if baseInterval <= 0 {
		baseInterval = 1 * time.Second
	}
	if maxBackoff < baseInterval {
		maxBackoff = 30 * time.Second
	}

	p.peersMu.Lock()
	if p.reconnectStarted {
		p.peersMu.Unlock()
		return
	}
	p.reconnectStarted = true
	p.peersMu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()

		type retryState struct {
			backoff time.Duration
			nextTry time.Time
		}
		retries := make(map[string]*retryState)

		tickDur := baseInterval / 2
		if tickDur < 50*time.Millisecond {
			tickDur = 50 * time.Millisecond
		}
		if tickDur > 1*time.Second {
			tickDur = 1 * time.Second
		}
		ticker := time.NewTicker(tickDur)
		defer ticker.Stop()

		dialOnce := func(addr string) bool {
			select {
			case <-p.closed:
				return false
			default:
			}
			dialTimeout := 2 * time.Second
			if baseInterval < 500*time.Millisecond {
				dialTimeout = 500 * time.Millisecond
			}
			conn, err := net.DialTimeout("tcp", addr, dialTimeout)
			if err != nil {
				return false
			}
			select {
			case <-p.closed:
				_ = conn.Close()
				return false
			default:
			}
			if !p.attachConn(conn, addr, false) {
				_ = conn.Close()
				return false
			}
			return true
		}

		sweep := func() {
			now := time.Now()
			selfAddr := p.advertiseAddr()
			p.peersMu.Lock()
			var candidates []string
			seen := make(map[string]bool)
			for addr := range p.persistentPeers {
				if addr == selfAddr {
					continue
				}
				if _, bad := p.incompatiblePeers[addr]; bad {
					continue
				}
				if p.isConnectedToLocked(addr) {
					delete(retries, addr)
					continue
				}
				if p.dialingAddrs[addr] {
					continue
				}
				seen[addr] = true
				candidates = append(candidates, addr)
			}
			sort.Strings(candidates)
			// If completely isolated (0 active peers), draw randomized 50/50
			// tried/new candidates via addrman.SelectMany() (NEVER lexicographic All()).
			if len(p.peers) == 0 {
				exclude := make(map[string]bool, len(seen)+len(p.incompatiblePeers)+len(p.dialingAddrs)+1)
				if selfAddr != "" {
					exclude[selfAddr] = true
				}
				for a := range seen {
					exclude[a] = true
				}
				for a := range p.incompatiblePeers {
					exclude[a] = true
				}
				for a := range p.dialingAddrs {
					exclude[a] = true
				}
				for _, addr := range p.addrBook.SelectMany(MaxAutoDialPeers, exclude) {
					seen[addr] = true
					candidates = append(candidates, addr)
				}
			}

			var toDial []string
			for _, addr := range candidates {
				st := retries[addr]
				if st != nil && now.Before(st.nextTry) {
					continue
				}
				p.dialingAddrs[addr] = true
				toDial = append(toDial, addr)
			}
			p.peersMu.Unlock()

			for _, addr := range toDial {
				ok := dialOnce(addr)
				p.peersMu.Lock()
				delete(p.dialingAddrs, addr)
				if ok {
					delete(retries, addr)
				} else {
					st := retries[addr]
					if st == nil {
						st = &retryState{backoff: baseInterval}
						retries[addr] = st
					} else {
						st.backoff *= 2
						if st.backoff > maxBackoff {
							st.backoff = maxBackoff
						}
					}
					st.nextTry = time.Now().Add(st.backoff)
				}
				p.peersMu.Unlock()
			}
			p.resolveOneTriedCollision(baseInterval)
		}

		// Run an immediate sweep right after startup for out-of-order boot resilience
		sweep()
		for {
			select {
			case <-p.closed:
				return
			case <-ticker.C:
				sweep()
			}
		}
	}()
}

// resolveOneTriedCollision implements Bitcoin Core's asynchronous feeler probe
// for tried-table slot collisions: before an existing tried occupant can ever
// be evicted, the node verifies whether the occupant is still connected or
// TCP-reachable. Online occupants are refreshed and retained; only unreachable
// occupants are demoted to make room for the colliding candidate.
func (p *PeerNode) resolveOneTriedCollision(baseInterval time.Duration) {
	p.peersMu.Lock()
	cand, occ, ok := p.addrBook.PopTriedCollision()
	if !ok {
		p.peersMu.Unlock()
		return
	}
	alreadyConnected := p.isConnectedToLocked(occ)
	p.peersMu.Unlock()

	alive := alreadyConnected
	if !alive {
		dialTimeout := 1 * time.Second
		if baseInterval > 0 && baseInterval < 500*time.Millisecond {
			dialTimeout = 300 * time.Millisecond
		}
		if conn, err := net.DialTimeout("tcp", occ, dialTimeout); err == nil {
			_ = conn.Close()
			alive = true
		}
	}

	p.peersMu.Lock()
	p.addrBook.ResolveTriedCollision(cand, alive)
	p.peersMu.Unlock()
}
