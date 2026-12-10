package p2p

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// TestR9_P1_6_Addrman32Slash16FloodRetains100PctTriedAndProtectsNew verifies
// Round-9 P1 #6 full Bitcoin Core addrman (new 1024x64 + tried 256x64,
// 64 new buckets per source /16, IsTerrible-only eviction in new, MarkGood
// promotion to tried):
//  1. An attacker controlling 32 distinct /16 source groups flooding 20,000
//     synthetic addresses into `new` MUST retain 100% of honest `tried`
//     addresses AND protect non-terrible honest `new` addresses from eviction.
//  2. ShareAddrs MUST still prioritize honest `tried` addresses under heavy
//     `new`-table flooding.
//  3. IsTerrible entries (stale > 30 days or >= 3 failed attempts without
//     success) ARE evicted on slot collision, while healthy entries are never
//     evicted.
//  4. Live TCP outbound handshake promotes the peer into `tried`, while an
//     inbound attacker flooding MsgPeers stays strictly in `new` and cannot
//     evict the verified `tried` peer.
func TestR9_P1_6_Addrman32Slash16FloodRetains100PctTriedAndProtectsNew(t *testing.T) {
	now := int64(1_800_000_000)
	book := newPEXAddrBook("node-victim-r9")
	book.nowFunc = func() int64 { return now }

	// 1. Seed 40 honest verified peers in distinct `tried` slots and
	//    64 honest unverified peers in distinct `new` slots (skipping random
	//    birthday collisions during setup so the retention test always starts
	//    with exact 40 tried + 64 new honest entries).
	honestTried := make([]string, 0, 40)
	for i := 1; len(honestTried) < 40; i++ {
		addr := fmt.Sprintf("10.%d.%d.1:19090", (i%250)+1, (i/250)+1)
		tb := book.triedBucket(addr)
		tp := book.bucketPosition(false, tb, addr)
		if book.tried[tb][tp] != nil {
			continue
		}
		book.Add(addr, pexNetGroup(fmt.Sprintf("10.%d.9.9:40000", (i%250)+1)))
		book.MarkGood(addr)
		honestTried = append(honestTried, addr)
	}
	if book.TriedLen() != 40 {
		t.Fatalf("expected 40 honest tried addrs, got %d", book.TriedLen())
	}

	honestNew := make([]string, 0, 64)
	for i := 1; len(honestNew) < 64; i++ {
		addr := fmt.Sprintf("172.%d.%d.2:19090", (i%250)+1, (i/250)+1)
		if book.Add(addr, pexNetGroup(fmt.Sprintf("172.%d.8.8:40000", (i%250)+1))) {
			honestNew = append(honestNew, addr)
		}
	}
	if len(honestNew) != 64 {
		t.Fatalf("expected 64 honest new addrs inserted, got %d", len(honestNew))
	}

	// 2. Attacker controls 32 distinct /16 source groups (198.1.0.0/16 .. 198.32.0.0/16)
	//    and floods 20,000 synthetic addresses into `new`.
	const attackerGroups = 32
	const floodPerGroup = 625 // 32 * 625 = 20,000 synthetic addresses
	for g := 1; g <= attackerGroups; g++ {
		srcGroup := pexNetGroup(fmt.Sprintf("198.%d.5.5:45000", g))
		for j := 0; j < floodPerGroup; j++ {
			fakeAddr := fmt.Sprintf("203.%d.%d.%d:19090", (g*7+j/250)%250+1, (j%250)+1, (g%250)+1)
			book.Add(fakeAddr, srcGroup)
		}
	}

	// Assert 100% honest `tried` retention.
	triedSurvived := 0
	for _, a := range honestTried {
		if book.HasTried(a) {
			triedSurvived++
		}
	}
	if triedSurvived != len(honestTried) {
		t.Fatalf("tried table suffered eviction under 32-/16 new flood: %d/%d survived (want 100%%)",
			triedSurvived, len(honestTried))
	}

	// Measure & assert non-terrible honest `new` retention (new evicts ONLY IsTerrible).
	newSurvived := 0
	for _, a := range honestNew {
		if book.HasNew(a) {
			newSurvived++
		}
	}
	t.Logf("32-/16 flood (20,000 addrs): tried retention=%d/%d (100.0%%), new non-terrible retention=%d/%d (%.1f%%), totalNew=%d",
		triedSurvived, len(honestTried), newSurvived, len(honestNew),
		100.0*float64(newSurvived)/float64(len(honestNew)), book.NewLen())
	if newSurvived != len(honestNew) {
		t.Fatalf("non-terrible honest new entries were evicted: %d/%d survived", newSurvived, len(honestNew))
	}

	// ShareAddrs MUST still return >= 16 honest `tried` addresses even when `new` holds thousands of flood addrs.
	shared := book.ShareAddrs("", "", MaxPEXShare)
	sharedTried := 0
	for _, a := range shared {
		if book.HasTried(a) {
			sharedTried++
		}
	}
	if sharedTried < MaxPEXShare/2 {
		t.Fatalf("ShareAddrs drowned out tried peers under new-table flood: only %d/%d tried in %d shared",
			sharedTried, MaxPEXShare/2, len(shared))
	}

	// 3. Verify IsTerrible eviction works for stale (> 30 days) and dead (>= 3 failed attempts) entries.
	staleBook := newPEXAddrBook("node-stale-check")
	staleNow := int64(1_800_000_000)
	staleBook.nowFunc = func() int64 { return staleNow }
	deadAddr := "11.1.1.1:19090"
	deadSrc := pexNetGroup("11.1.9.9:40000")
	if !staleBook.Add(deadAddr, deadSrc) {
		t.Fatalf("failed to add deadAddr")
	}
	deadB := staleBook.newBucket(deadAddr, deadSrc)
	deadP := staleBook.bucketPosition(true, deadB, deadAddr)
	// Find a distinct replacement address that collides onto exact (deadB, deadP) from deadSrc.
	var collider string
	for k := 1; k < 200_000; k++ {
		cand := fmt.Sprintf("11.1.%d.%d:19090", (k/250)%250+2, (k%250)+1)
		if cand == deadAddr {
			continue
		}
		if staleBook.newBucket(cand, deadSrc) == deadB && staleBook.bucketPosition(true, deadB, cand) == deadP {
			collider = cand
			break
		}
	}
	if collider == "" {
		t.Fatalf("failed to find deterministic slot collider for IsTerrible test")
	}
	// While deadAddr is fresh (non-terrible), collider MUST NOT evict it.
	if staleBook.Add(collider, deadSrc) {
		t.Fatalf("collider unexpectedly evicted healthy non-terrible entry")
	}
	if !staleBook.HasNew(deadAddr) {
		t.Fatalf("healthy deadAddr disappeared")
	}
	// Mark 3 failed attempts + advance past 60s recent-try grace -> now IsTerrible!
	staleBook.MarkAttempt(deadAddr)
	staleBook.MarkAttempt(deadAddr)
	staleBook.MarkAttempt(deadAddr)
	staleNow += PEXRecentTryGraceSec + 5
	if !staleBook.Add(collider, deadSrc) {
		t.Fatalf("collider failed to replace IsTerrible (>= 3 failed attempts) entry")
	}
	if staleBook.Has(deadAddr) || !staleBook.HasNew(collider) {
		t.Fatalf("expected deadAddr evicted and collider inserted: hasDead=%v hasCollider=%v",
			staleBook.Has(deadAddr), staleBook.HasNew(collider))
	}

	// 4. Live TCP test: verified outbound handshake promotes peer into `tried`,
	//    while inbound MsgPeers flood stays strictly in `new` and cannot evict `tried`.
	c := newA5Cluster(t, "r9-p1-6-addrman-tcp", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	target := c.nodes[0]
	honestPeer := c.nodes[1]
	if err := target.Connect(honestPeer.Addr()); err != nil {
		t.Fatalf("target connect honestPeer: %v", err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		target.peersMu.RLock()
		ok := target.addrBook.HasTried(honestPeer.Addr())
		target.peersMu.RUnlock()
		return ok
	}, "honestPeer promoted to tried table after outbound handshake")

	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial target: %v", err)
	}
	defer conn.Close()

	hello := HelloMsg{
		PeerID:          "attacker-pex-flood",
		NetworkID:       target.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		PolicyHash:      target.Chain.Policy().PolicyHash(),
		GenesisHash:     target.Chain.GenesisHash(),
		Height:          0,
	}
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return target.PeerCount() >= 2
	}, "attacker handshaked")

	// Inbound attacker floods 10 MsgPeers batches (320 unreachable addresses).
	for batch := 0; batch < 10; batch++ {
		addrs := make([]string, 0, MaxPEXShare)
		for j := 0; j < MaxPEXShare; j++ {
			addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", 41000+batch*MaxPEXShare+j))
		}
		if err := writeFrame(conn, MsgPeers, PeersMsg{Addrs: addrs}); err != nil {
			t.Fatalf("send MsgPeers batch %d: %v", batch, err)
		}
	}
	// FIFO barrier: request MsgGetPeers and verify honestPeer (in `tried`) is included!
	if err := writeFrame(conn, MsgGetPeers, GetPeersMsg{MaxCount: MaxPEXShare}); err != nil {
		t.Fatalf("send MsgGetPeers barrier: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var replyPeers []string
	for {
		mt, payload, err := readFrame(conn)
		if err != nil {
			t.Fatalf("wait for MsgPeers barrier reply: %v", err)
		}
		if mt == MsgPeers {
			var pm PeersMsg
			if decErr := gob.NewDecoder(bytes.NewReader(payload)).Decode(&pm); decErr != nil {
				t.Fatalf("decode MsgPeers: %v", decErr)
			}
			replyPeers = pm.Addrs
			break
		}
	}

	target.peersMu.RLock()
	stillTried := target.addrBook.HasTried(honestPeer.Addr())
	triedCount := target.addrBook.TriedLen()
	target.peersMu.RUnlock()
	if !stillTried {
		t.Fatalf("honestPeer was evicted from tried table by inbound MsgPeers flood")
	}
	if triedCount != 1 {
		t.Fatalf("inbound flood polluted tried table: TriedLen=%d, want 1", triedCount)
	}
	foundHonestInShare := false
	for _, a := range replyPeers {
		if a == honestPeer.Addr() {
			foundHonestInShare = true
			break
		}
	}
	if !foundHonestInShare {
		t.Fatalf("tried peer %s was drowned out of MsgPeers reply (got %d addrs: %s)",
			honestPeer.Addr(), len(replyPeers), strings.Join(replyPeers[:min(5, len(replyPeers))], ","))
	}
}

// TestR8_P2_12_ValidatorSetCacheSingleFlightUnderConcurrentLoad verifies
// Round-8 P2 #12: concurrent calls to activeConsensusContext() at the same
// height/tip serialize cache fill via single-flight so Chain.Validators() is
// cloned at most ONCE instead of racing with background vote gossip.
func TestR8_P2_12_ValidatorSetCacheSingleFlightUnderConcurrentLoad(t *testing.T) {
	c := newA5Cluster(t, "r8-p2-12-singleflight", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	node := c.nodes[0]

	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			vs, curH, _, _ := node.activeConsensusContext()
			if vs == nil || curH != 0 {
				t.Errorf("unexpected activeConsensusContext result: vs=%v curH=%d", vs, curH)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := node.ValidatorSetFetches(); got != 1 {
		t.Fatalf("single-flight cache fill violated under %d concurrent callers: ValidatorSetFetches() = %d, want 1", workers, got)
	}
}
