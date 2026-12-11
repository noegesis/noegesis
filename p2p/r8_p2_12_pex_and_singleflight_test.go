package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("simulated csprng failure") }

// TestR9_P1_6_Addrman32Slash16FloodRetains100PctTriedAndProtectsNew verifies
// Round-10 P1 #5 Bitcoin Core addrman (new 1024x64 + tried 256x64, 64 new
// buckets per source /16, IsTerrible-only eviction in new, MarkGood with
// test-before-evict on tried, 50/50 randomized Select, IP-only PEX, and
// persisted peers.dat with nKey):
//  1. Natural seeding (NO collision-skipping) of 40 honest tried + 64 honest new
//     peers: 32-/16 flood (100,000 addrs) retains 100% of honest tried AND
//     non-terrible pre-existing honest new entries.
//  2. Honest post-flood arrival report: measures and logs honest new-table
//     insertion rates when honest peers arrive AFTER 0 / 20k / 100k / 400k flood
//     (honestly reporting the fill-factor degradation rather than claiming 100%).
//  3. Test-before-evict on tried: 32-/16 x 512 = 16,384 attacker MarkGood
//     collisions retain 100% of live honest tried occupants; only an offline
//     occupant proven unreachable via ResolveTriedCollision(cand, false) is
//     demoted and replaced.
//  4. Randomized 50/50 Select / SelectMany: attacker "1.x.x.x" addresses cannot
//     monopolize the first 16 dial candidates (unlike lexicographic All()).
//  5. IP-only PEX: 4,096 wildcard hostnames (n0..n4095.evil.example:19090) are
//     rejected by ValidatePeerAddr and pexAddrBook.Add/MarkGood.
//  6. Persistence & fail-closed CSPRNG: peers.dat persists nKey + tried/new
//     entries across restarts, and CSPRNG failure returns ErrPEXEntropyUnavailable
//     with zero predictable fallback.
//  7. Live TCP test: verified outbound handshake promotes peer into `tried`,
//     while inbound MsgPeers flood stays strictly in `new` and cannot evict `tried`.
func TestR9_P1_6_Addrman32Slash16FloodRetains100PctTriedAndProtectsNew(t *testing.T) {
	now := int64(1_800_000_000)
	book := newPEXAddrBook("node-victim-r10")
	book.nowFunc = func() int64 { return now }

	isHonest := func(a string) bool { return strings.HasPrefix(a, "10.") || strings.HasPrefix(a, "172.") }

	// 1. Natural seeding (NO collision-skipping during setup).
	honestTried := make([]string, 0, 40)
	for i := 1; i <= 40; i++ {
		addr := fmt.Sprintf("10.%d.%d.1:19090", (i%250)+1, (i/250)+1)
		book.Add(addr, pexNetGroup(fmt.Sprintf("10.%d.9.9:40000", (i%250)+1)))
		book.MarkGood(addr)
		honestTried = append(honestTried, addr)
	}
	triedBefore := 0
	for _, a := range honestTried {
		if book.HasTried(a) {
			triedBefore++
		}
	}
	if triedBefore < 30 {
		t.Fatalf("expected >= 30 naturally seeded honest tried peers, got %d/40", triedBefore)
	}

	honestNew := make([]string, 0, 64)
	for i := 1; i <= 64; i++ {
		addr := fmt.Sprintf("172.%d.2.2:19090", i)
		book.Add(addr, pexNetGroup(fmt.Sprintf("172.%d.8.8:40000", i)))
		honestNew = append(honestNew, addr)
	}
	newBefore := 0
	for _, a := range honestNew {
		if book.HasNew(a) {
			newBefore++
		}
	}

	// Attacker floods 100,000 synthetic IPv4 addresses across 32 /16 source groups
	// using low-sorting "1.x.x.x" prefixes to try to hijack lexicographic order.
	const attackerGroups = 32
	for i := 0; i < 100_000; i++ {
		g := i % attackerGroups
		src := pexNetGroup(fmt.Sprintf("198.%d.5.5:45000", g+1))
		k := i / attackerGroups
		ag := (k*7 + g*31) % 1000
		addr := fmt.Sprintf("%d.%d.%d.%d:19090", ag/250+1, ag%250, (k/250)%250, k%250)
		book.Add(addr, src)
	}

	triedSurvived := 0
	for _, a := range honestTried {
		if book.HasTried(a) {
			triedSurvived++
		}
	}
	newSurvived := 0
	for _, a := range honestNew {
		if book.HasNew(a) {
			newSurvived++
		}
	}
	t.Logf("natural seeding: honest tried before=%d/40 (birthday collisions=%d), honest new before=%d/64",
		triedBefore, 40-triedBefore, newBefore)
	t.Logf("after 100k flood (32 src /16): pre-existing tried=%d/%d (100%%), pre-existing new=%d/%d (100%%), totalNew=%d",
		triedSurvived, triedBefore, newSurvived, newBefore, book.NewLen())
	if triedSurvived != triedBefore {
		t.Fatalf("tried table suffered eviction under 100k flood: %d/%d survived", triedSurvived, triedBefore)
	}
	if newSurvived != newBefore {
		t.Fatalf("pre-existing non-terrible honest new entries were evicted: %d/%d survived", newSurvived, newBefore)
	}

	// 4. Randomized SelectMany(16): unlike All() (where "1.x.x.x" takes 16/16),
	//    50/50 tried/new SelectMany MUST include honest tried peers immediately!
	selectedHonest := 0
	const trials = 16
	picks := book.SelectMany(trials, nil)
	for _, a := range picks {
		if isHonest(a) {
			selectedHonest++
		}
	}
	t.Logf("SelectMany(16) under 100k flood: honest=%d/16 (expected ~8 from 50%% tried weight)", selectedHonest)
	if selectedHonest == 0 {
		t.Fatalf("SelectMany(16) returned 0/16 honest peers under 100k flood (lexicographic bias regression)")
	}

	// ShareAddrs MUST still return >= 16 honest `tried` addresses under 100k flood.
	shared := book.ShareAddrs("", "", MaxPEXShare)
	sharedTried := 0
	for _, a := range shared {
		if book.HasTried(a) {
			sharedTried++
		}
	}
	if sharedTried < MaxPEXShare/2 {
		t.Fatalf("ShareAddrs drowned out tried peers under 100k flood: only %d/%d tried in %d shared",
			sharedTried, MaxPEXShare/2, len(shared))
	}

	// 2. Honest post-flood arrival rates: honestly report fill-factor degradation
	//    when honest peers arrive AFTER 0 / 20k / 100k / 400k attacker flood.
	for _, flood := range []int{0, 20_000, 100_000, 400_000} {
		fb := newPEXAddrBook("post-flood-report")
		fb.nowFunc = func() int64 { return now }
		for i := 0; i < flood; i++ {
			g := i % attackerGroups
			src := pexNetGroup(fmt.Sprintf("198.%d.5.5:45000", g+1))
			k := i / attackerGroups
			ag := (k*7 + g*31) % 1000
			a := fmt.Sprintf("%d.%d.%d.%d:19090", ag/250+1, ag%250, (k/250)%250, k%250)
			fb.Add(a, src)
		}
		inserted := 0
		for i := 0; i < 1000; i++ {
			src := pexNetGroup(fmt.Sprintf("172.%d.8.8:40000", i%200+1))
			a := fmt.Sprintf("172.%d.%d.2:19090", i%250+1, i/250+1)
			if fb.Add(a, src) {
				inserted++
			}
		}
		t.Logf("post-flood honest arrival (flood=%6d): inserted=%4d/1000 (%.1f%%), newLen=%d",
			flood, inserted, float64(inserted)/10.0, fb.NewLen())
	}

	// 3. Test-before-evict on tried table: 32 /16s x 512 = 16,384 successful
	//    attacker connections MUST NOT evict live honest tried occupants.
	//    Phase A: while honest occupants succeeded < 4h ago (ADDRMAN_REPLACEMENT),
	//    NO collisions are even queued (0 probes, 100% retained).
	//    Phase B: after advancing clock >= 4h, collisions queue and require a
	//    failed probe + 60s grace before replacing an unreachable occupant
	//    (occupants tried within the last 40m TEST_WINDOW are not re-tested);
	//    live occupants stay and refresh lastSuccess.
	tbeNow := now
	tbeBook := newPEXAddrBook("tbe-victim")
	tbeBook.nowFunc = func() int64 { return tbeNow }
	tbeHonest := make([]string, 0, 40)
	for i := 1; i <= 40; i++ {
		a := fmt.Sprintf("10.%d.%d.1:19090", (i%250)+1, (i/250)+1)
		tbeBook.Add(a, pexNetGroup(fmt.Sprintf("10.%d.9.9:40000", (i%250)+1)))
		tbeBook.MarkGood(a)
		tbeHonest = append(tbeHonest, a)
	}
	tbeBefore := 0
	for _, a := range tbeHonest {
		if tbeBook.HasTried(a) {
			tbeBefore++
		}
	}
	for g := 1; g <= 32; g++ {
		for k := 0; k < 512; k++ {
			a := fmt.Sprintf("198.%d.%d.%d:19090", g, k/250, k%250+1)
			tbeBook.Add(a, pexNetGroup(fmt.Sprintf("198.%d.1.1:1", g)))
			tbeBook.MarkGood(a)
		}
	}
	tbeAfter := 0
	for _, a := range tbeHonest {
		if tbeBook.HasTried(a) {
			tbeAfter++
		}
	}
	t.Logf("test-before-evict (<4h ADDRMAN_REPLACEMENT) after 16,384 attacker MarkGood conns (32 /16 x 512): honest tried=%d/%d (%.1f%%), queuedCollisions=%d",
		tbeAfter, tbeBefore, 100.0*float64(tbeAfter)/float64(tbeBefore), tbeBook.PendingTriedCollisions())
	if tbeAfter != tbeBefore {
		t.Fatalf("test-before-evict failed: attacker MarkGood evicted honest tried peers (%d/%d survived)", tbeAfter, tbeBefore)
	}
	if tbeBook.PendingTriedCollisions() != 0 {
		t.Fatalf("expected 0 queued collisions while all occupants have last_success < 4h, got %d", tbeBook.PendingTriedCollisions())
	}

	// Advance clock >= 4h so occupants become eligible for test-before-evict probing.
	tbeNow += PEXReplacementSec + 10
	for g := 1; g <= 32; g++ {
		for k := 0; k < 512; k++ {
			a := fmt.Sprintf("198.%d.%d.%d:19090", g, k/250, k%250+1)
			tbeBook.MarkGood(a)
		}
	}
	cand1, occ1, ok1 := tbeBook.PopTriedCollision()
	if !ok1 {
		t.Fatalf("expected queued tried collision after >=4h elapsed and 16,384 attacker MarkGood calls")
	}
	// Probe says occupant is alive: occupant stays and lastSuccess refreshes (protected for another 4h).
	if tbeBook.ResolveTriedCollision(cand1, true) {
		t.Fatalf("ResolveTriedCollision(alive=true) unexpectedly evicted live occupant %s", occ1)
	}
	if !tbeBook.HasTried(occ1) {
		t.Fatalf("live occupant %s was removed from tried", occ1)
	}
	// Pick next collision where occupant fails probe: must respect 60s grace first,
	// then replace once >= 60s have elapsed since lastTry.
	cand2, occ2, ok2 := tbeBook.PopTriedCollision()
	if !ok2 {
		t.Fatalf("expected second queued tried collision")
	}
	// Immediately after probe (dt=0 < 60s grace): MUST NOT evict yet!
	if tbeBook.ResolveTriedCollision(cand2, false) {
		t.Fatalf("ResolveTriedCollision(alive=false) evicted %s inside 60s grace window", occ2)
	}
	if !tbeBook.HasTried(occ2) || tbeBook.HasTried(cand2) {
		t.Fatalf("occupant %s must stay in tried during 60s grace", occ2)
	}
	// Advance past 60s grace: now ResolveExpiredTriedCollisions replaces occ2!
	tbeNow += PEXTriedTestGraceSec + 5
	if promoted := tbeBook.ResolveExpiredTriedCollisions(); promoted == 0 {
		t.Fatalf("expected ResolveExpiredTriedCollisions to replace dead occupant %s after 60s grace", occ2)
	}
	if tbeBook.HasTried(occ2) || !tbeBook.HasTried(cand2) {
		t.Fatalf("after dead occupant resolution: occ2Tried=%v cand2Tried=%v", tbeBook.HasTried(occ2), tbeBook.HasTried(cand2))
	}

	// 5. IP-only PEX: reject all 4,096 wildcard DNS hostnames in ValidatePeerAddr
	//    and pexAddrBook.Add/MarkGood so hostnames cannot bypass bucket caps.
	for k := 0; k < 4096; k++ {
		h := fmt.Sprintf("n%d.evil.example:19090", k)
		if _, ok := ValidatePeerAddr(h); ok {
			t.Fatalf("ValidatePeerAddr MUST reject hostname %q", h)
		}
		if book.Add(h, "ipv4:198.1.0.0/16") {
			t.Fatalf("pexAddrBook.Add MUST reject hostname %q", h)
		}
		if book.MarkGood(h) {
			t.Fatalf("pexAddrBook.MarkGood MUST reject hostname %q", h)
		}
	}

	// 6. Fail-closed CSPRNG & peers.dat persistence WITH nKey across restarts.
	if _, err := newPEXAddrBookWithReader(errReader{}); !errors.Is(err, ErrPEXEntropyUnavailable) {
		t.Fatalf("expected ErrPEXEntropyUnavailable on CSPRNG failure, got %v", err)
	}
	peersPath := filepath.Join(t.TempDir(), "peers.dat")
	origBook := newPEXAddrBook("persist-orig")
	origBook.nowFunc = func() int64 { return now }
	origBook.Add("8.8.8.8:19090", "ipv4:8.8.0.0/16")
	origBook.MarkGood("8.8.8.8:19090")
	origBook.Add("1.1.1.1:19090", "ipv4:1.1.0.0/16")
	// Also save a private IP and verify default Load (allowPrivate=false) filters it out.
	origBook.Add("10.1.2.3:19090", "ipv4:10.1.0.0/16")
	if err := origBook.Save(peersPath); err != nil {
		t.Fatalf("Save peers.dat: %v", err)
	}
	reloaded := newPEXAddrBook("persist-reloaded")
	reloaded.nowFunc = func() int64 { return now }
	if err := reloaded.Load(peersPath); err != nil {
		t.Fatalf("Load peers.dat: %v", err)
	}
	if reloaded.key != origBook.key {
		t.Fatalf("reloaded nKey mismatch after peers.dat restart")
	}
	if !reloaded.HasTried("8.8.8.8:19090") || !reloaded.HasNew("1.1.1.1:19090") {
		t.Fatalf("reloaded peers.dat lost entries: tried=%v new=%v",
			reloaded.HasTried("8.8.8.8:19090"), reloaded.HasNew("1.1.1.1:19090"))
	}
	if reloaded.Has("10.1.2.3:19090") {
		t.Fatalf("default Load (allowPrivate=false) must filter out private IP 10.1.2.3:19090")
	}
	if reloaded.triedBucket("8.8.8.8:19090") != origBook.triedBucket("8.8.8.8:19090") {
		t.Fatalf("reloaded triedBucket changed despite persisted nKey")
	}

	// Verify IsTerrible eviction works for dead (>= 3 failed attempts) entries.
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
	if staleBook.Add(collider, deadSrc) {
		t.Fatalf("collider unexpectedly evicted healthy non-terrible entry")
	}
	staleBook.MarkAttempt(deadAddr)
	staleBook.MarkAttempt(deadAddr)
	staleBook.MarkAttempt(deadAddr)
	staleNow += PEXRecentTryGraceSec + 5
	if !staleBook.Add(collider, deadSrc) {
		t.Fatalf("collider failed to replace IsTerrible (>= 3 failed attempts) entry")
	}
	if staleBook.Has(deadAddr) || !staleBook.HasNew(collider) {
		t.Fatalf("expected deadAddr evicted and collider inserted")
	}

	// 7. Live TCP test: verified outbound handshake promotes peer into `tried`,
	//    while inbound MsgPeers flood stays strictly in `new` and cannot evict `tried`.
	c := newA5Cluster(t, "r10-p1-5-addrman-tcp", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	target := c.nodes[0]
	target.allowLoopbackPEXForTest = true // Local loopback test verifies tried-vs-new isolation on live TCP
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

	for batch := 0; batch < 10; batch++ {
		addrs := make([]string, 0, MaxPEXShare)
		for j := 0; j < MaxPEXShare; j++ {
			addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", 41000+batch*MaxPEXShare+j))
		}
		if err := writeFrame(conn, MsgPeers, PeersMsg{Addrs: addrs}); err != nil {
			t.Fatalf("send MsgPeers batch %d: %v", batch, err)
		}
	}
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
	if !stillTried || triedCount != 1 {
		t.Fatalf("inbound flood polluted tried table: stillTried=%v triedCount=%d", stillTried, triedCount)
	}
	foundHonestInShare := false
	for _, a := range replyPeers {
		if a == honestPeer.Addr() {
			foundHonestInShare = true
			break
		}
	}
	if !foundHonestInShare {
		t.Fatalf("tried peer %s was drowned out of MsgPeers reply", honestPeer.Addr())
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
