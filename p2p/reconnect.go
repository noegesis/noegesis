package p2p

import (
	"bytes"
	"encoding/gob"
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
		// Only routable IP-literal addresses enter the eclipse-resistant PEX addrman.
		if ipNorm, ok := ValidatePeerAddr(norm); ok && p.isPEXAddrRoutable(ipNorm) {
			p.addrBook.Add(ipNorm, "local-persistent:"+pexNetGroup(ipNorm))
		}
	}
}

// isOutboundConnectedToLocked reports whether this node already holds an
// outbound connection it initiated to addr. Unauthenticated inbound connections
// claiming addr in HelloMsg.ListenAddr NEVER satisfy this check (Round-8 P0 #4).
func (p *PeerNode) isOutboundConnectedToLocked(addr string) bool {
	if p.transport.dialPending(addr) {
		return true
	}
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

// connectedPeerAddrsLocked returns the set of peer addresses currently
// connected: always includes our own outbound dialedAddr, plus an inbound
// peer's remoteListen ONLY when its IP matches the socket's observed remoteIP
// (so off-host spoofers cannot suppress PEX dials to honest nodes).
func (p *PeerNode) connectedPeerAddrsLocked() map[string]bool {
	connected := make(map[string]bool, len(p.peers)*2)
	for existing := range p.peers {
		if existing.dialedAddr != "" {
			connected[existing.dialedAddr] = true
		}
		if existing.remoteListen != "" {
			if !existing.inbound {
				connected[existing.remoteListen] = true
			} else if host, _, err := net.SplitHostPort(existing.remoteListen); err == nil && rateLimitIPKey(host) == existing.remoteIP {
				connected[existing.remoteListen] = true
			}
		}
	}
	return connected
}

// StartReconnectLoop launches a background self-healing reconnect & outbound
// PEX dialer loop that:
//  1. Maintains connections to configured persistentPeers with per-peer backoff.
//  2. Draws outbound PEX candidates EXCLUSIVELY via addrman.SelectMany() (50/50
//     tried/new randomized selection, IsRoutable-filtered, NEVER directly from
//     MsgPeers) up to MaxAutoDialPeers.
//  3. Resolves pending tried-table test-before-evict collisions with a full P2P
//     MsgHello handshake probe (enforcing Bitcoin Core's 4h ADDRMAN_REPLACEMENT,
//     60s grace, and 40m TEST_WINDOW).
//  4. Periodically persists peers.dat (SHA256d-checksummed) without swallowing
//     save errors.
//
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
	saveInterval := p.PeersSaveInterval
	p.peersMu.Unlock()

	if saveInterval <= 0 {
		saveInterval = DefaultPeersSaveInterval
	}

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()

		type retryState struct {
			backoff time.Duration
			nextTry time.Time
		}
		retries := make(map[string]*retryState)
		lastPeersSave := time.Now()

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
				if addr == selfAddr || p.transport.isSelf(addr) {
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

			// Draw outbound PEX candidates exclusively via addrman.SelectMany()
			// (50/50 tried/new, never lexicographic All() and never direct from MsgPeers)
			// whenever active+in-flight peers are below MaxAutoDialPeers.
			need := MaxAutoDialPeers - (len(p.peers) + len(p.dialingAddrs) + len(candidates))
			if need > 0 {
				connected := p.connectedPeerAddrsLocked()
				exclude := make(map[string]bool, len(seen)+len(connected)+len(p.incompatiblePeers)+len(p.dialingAddrs)+len(retries)+1)
				if selfAddr != "" {
					exclude[selfAddr] = true
				}
				p.transport.excludeDials(exclude)
				for a := range connected {
					exclude[a] = true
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
				for a, st := range retries {
					if st != nil && now.Before(st.nextTry) {
						exclude[a] = true
					}
				}
				for _, addr := range p.addrBook.SelectMany(need, exclude) {
					if !p.isPEXAddrRoutable(addr) {
						continue
					}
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
					p.addrBook.MarkAttempt(addr)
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

			// Periodically persist peers.dat (SHA256d checksummed); NEVER swallow errors.
			if time.Since(lastPeersSave) >= saveInterval {
				p.peersMu.RLock()
				hasPeersFile := p.peersFilePath != ""
				p.peersMu.RUnlock()
				if hasPeersFile {
					if err := p.SavePeers(); err != nil {
						p.reportPeersSaveError(err)
					}
				}
				lastPeersSave = time.Now()
			}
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

// probePeerHandshake performs a full P2P MsgHello handshake probe against addr
// (matching Bitcoin Core's feeler handshake rather than bare TCP connect).
// Returns true ONLY when addr completes a compatible MsgHello exchange matching
// NetworkID, MinPeerVersion, PolicyHash, and GenesisHash within timeout.
func (p *PeerNode) probePeerHandshake(addr string, timeout time.Duration) bool {
	select {
	case <-p.closed:
		return false
	default:
	}
	if timeout <= 0 {
		timeout = 1 * time.Second
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()

	p.peersMu.RLock()
	if p.transport != nil {
		p.peersMu.RUnlock()
		_, err := p.shortSession(conn, timeout)
		return err == nil
	}
	netID := p.NetworkID
	protoVer := p.ProtocolVersion
	minVer := p.MinPeerVersion
	clientVer := p.ClientVersion
	selfAddr := p.advertiseAddr()
	p.peersMu.RUnlock()

	p.chainMu.RLock()
	myPolicyHash := p.Chain.Policy().PolicyHash()
	myGenesis := p.Chain.GenesisHash()
	myHeight := p.Chain.Height()
	p.chainMu.RUnlock()

	hello := HelloMsg{
		PeerID:          p.ID,
		NetworkID:       netID,
		ProtocolVersion: protoVer,
		MinPeerVersion:  minVer,
		ClientVersion:   clientVer,
		ListenAddr:      selfAddr,
		PolicyHash:      myPolicyHash,
		GenesisHash:     myGenesis,
		Height:          myHeight,
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		return false
	}
	msgType, payload, err := readFrameWithTimeout(conn, timeout, timeout)
	if err != nil || msgType != MsgHello {
		return false
	}
	var remote HelloMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&remote); err != nil {
		return false
	}
	if remote.PeerID == "" || remote.PeerID == p.ID {
		return false
	}
	if remote.NetworkID != "" && netID != "" && remote.NetworkID != netID {
		return false
	}
	if remote.ProtocolVersion < minVer {
		return false
	}
	if remote.PolicyHash != myPolicyHash {
		return false
	}
	if remote.GenesisHash != myGenesis {
		return false
	}
	return true
}

// resolveOneTriedCollision implements Bitcoin Core's asynchronous feeler probe
// for tried-table slot collisions:
//  1. Finalizes any failed probes past the 60s grace window via ResolveExpiredTriedCollisions.
//  2. Pops one eligible collision (occupant last_success >= 4h, not tried in last 40m TEST_WINDOW).
//  3. Verifies liveness via active outbound connection OR full P2P MsgHello handshake
//     probe (never bare TCP connect, and rejects stateless echo servers).
//  4. Applies ResolveTriedCollision enforcing 4h ADDRMAN_REPLACEMENT, 60s grace,
//     and 40m TEST_WINDOW.
func (p *PeerNode) resolveOneTriedCollision(baseInterval time.Duration) {
	p.peersMu.Lock()
	cand, occ, ok := p.addrBook.PopTriedCollision()
	if !ok {
		p.peersMu.Unlock()
		return
	}
	alreadyConnected := p.isConnectedToLocked(occ) || p.transport.isSelf(occ)
	p.peersMu.Unlock()

	alive := alreadyConnected
	if !alive {
		probeTimeout := 1 * time.Second
		if baseInterval > 0 && baseInterval < 500*time.Millisecond {
			probeTimeout = 300 * time.Millisecond
		}
		alive = p.probePeerHandshake(occ, probeTimeout)
	}

	p.peersMu.Lock()
	p.addrBook.ResolveTriedCollision(cand, alive)
	p.peersMu.Unlock()
}
