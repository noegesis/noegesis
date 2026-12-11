package p2p

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestR11_P1_6_PEXNeverDirectlyDialsMsgPeersAndEnforcesIsRoutable verifies
// Round-11 P1 #6:
//  1. Default PeerNode rejects all non-routable PEX addresses (127/8, 169.254/16,
//     224/4 multicast, 240/4 + 255.255.255.255 broadcast, ::1, fe80::/10, and
//     RFC1918/CGNAT/ULA private space unless operator-enabled via AllowPrivateAddrs).
//  2. Attacker pushing 8 loopback listeners via MsgPeers triggers 0 outbound dials
//     (fixing TestAuditR11G_PEXAutoDialBypassesSelect).
//  3. Even with allowLoopbackPEXForTest enabled, MsgPeers ONLY populates addrman
//     and NEVER directly dials addresses (0 dials until reconnect loop Select runs).
func TestR11_P1_6_PEXNeverDirectlyDialsMsgPeersAndEnforcesIsRoutable(t *testing.T) {
	// 1. Unit check of IsRoutableAddr across non-routable, private, and public ranges.
	alwaysBlocked := []string{
		"0.0.0.1:19090",
		"127.0.0.1:22",
		"127.255.255.254:19090",
		"169.254.169.254:80",
		"224.0.0.1:19090",
		"240.0.0.1:19090",
		"255.255.255.255:19090",
		"[::1]:19090",
		"[fe80::1]:19090",
		"[ff02::1]:19090",
		// Bitcoin Core CNetAddr::IsRoutable non-routable documentation/benchmark/ORCHID/embedded-v4 ranges:
		"198.18.0.1:19090",
		"198.19.255.1:19090",
		"192.0.2.1:19090",
		"198.51.100.10:19090",
		"203.0.113.42:19090",
		"[2001:db8::1]:19090",
		"[2001:10::1]:19090",
		"[2001:20::1]:19090",
		"[fec0::1]:19090",
		"[::7f00:1]:19090",
		"[2002:7f00:1::1]:19090",
		"[64:ff9b::7f00:1]:19090",
	}
	for _, a := range alwaysBlocked {
		if IsRoutableAddr(a, false) || IsRoutableAddr(a, true) {
			t.Fatalf("IsRoutableAddr(%q) MUST be false even with allowPrivate=true", a)
		}
	}
	privateAddrs := []string{
		"10.0.0.1:6379",
		"172.16.0.1:19090",
		"192.168.1.10:19090",
		"100.64.0.1:19090",
		"[fc00::1]:19090",
		"[fd12:3456::1]:19090",
	}
	for _, a := range privateAddrs {
		if IsRoutableAddr(a, false) {
			t.Fatalf("IsRoutableAddr(%q, allowPrivate=false) MUST be false", a)
		}
		if !IsRoutableAddr(a, true) {
			t.Fatalf("IsRoutableAddr(%q, allowPrivate=true) MUST be true", a)
		}
	}
	publicAddrs := []string{
		"1.1.1.1:19090",
		"8.8.8.8:19090",
		"93.184.216.34:19090",
		"[2a00:1450::1]:19090",
	}
	for _, a := range publicAddrs {
		if !IsRoutableAddr(a, false) {
			t.Fatalf("IsRoutableAddr(%q, allowPrivate=false) MUST be true", a)
		}
	}

	// 2. Live reproduction of TestAuditR11G_PEXAutoDialBypassesSelect:
	//    attacker pushes 8 loopback listeners via MsgPeers to a default PeerNode.
	//    Must result in 0 dials AND 0 loopback entries admitted to addrBook.
	runPEXPushProbe := func(allowLoopback bool) (accepts int64, admitted int) {
		chain := newUpgradeTestChain(t)
		victim := NewPeerNode("victim", chain)
		victim.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
		victim.allowLoopbackPEXForTest = allowLoopback
		if err := victim.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer victim.Close()

		var acc int64
		addrs := make([]string, 0, 8)
		for i := 0; i < 8; i++ {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			addrs = append(addrs, l.Addr().String())
			go func(l net.Listener) {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					atomic.AddInt64(&acc, 1)
					_ = c.Close()
				}
			}(l)
		}

		conn, err := net.DialTimeout("tcp", victim.Addr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		hello := HelloMsg{
			PeerID:          "attacker",
			NetworkID:       victim.NetworkID,
			ProtocolVersion: CurrentProtocolVersion,
			MinPeerVersion:  DefaultMinPeerVersion,
			ClientVersion:   CurrentClientVersion,
			PolicyHash:      chain.Policy().PolicyHash(),
			GenesisHash:     chain.GenesisHash(),
		}
		if err := writeFrame(conn, MsgHello, hello); err != nil {
			t.Fatal(err)
		}
		waitExamCond(t, 2*time.Second, func() bool { return victim.PeerCount() == 1 }, "attacker handshaked")

		push := append(append([]string{}, addrs...), alwaysBlocked...)
		push = append(push, privateAddrs...)
		if err := writeFrame(conn, MsgPeers, PeersMsg{Addrs: push}); err != nil {
			t.Fatal(err)
		}
		// Barrier: wait for victim to finish processing MsgPeers by issuing MsgGetPeers.
		if err := writeFrame(conn, MsgGetPeers, GetPeersMsg{MaxCount: MaxPEXShare}); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, _, err := readFrame(conn)
			if err != nil {
				t.Fatalf("read barrier MsgPeers: %v", err)
			}
			if mt == MsgPeers {
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
		victim.peersMu.RLock()
		for _, a := range addrs {
			if victim.addrBook.Has(a) {
				admitted++
			}
		}
		victim.peersMu.RUnlock()
		return atomic.LoadInt64(&acc), admitted
	}

	// Default production mode: 0 dials AND 0 loopback addresses admitted.
	if acc, adm := runPEXPushProbe(false); acc != 0 || adm != 0 {
		t.Fatalf("default PeerNode dialed or admitted non-routable MsgPeers addrs: accepts=%d admitted=%d (want 0, 0)", acc, adm)
	}
	// Even when loopback admission is explicitly enabled for tests, MsgPeers MUST NOT directly dial.
	if acc, adm := runPEXPushProbe(true); acc != 0 || adm == 0 {
		t.Fatalf("MsgPeers bypassed addrman.Select and dialed directly: accepts=%d admitted=%d (want 0, >0)", acc, adm)
	}
}

// TestR11_P1_6_LoopbackGroupedToSingleGroupCappedAt8TriedBuckets verifies that
// loopback addresses are NEVER grouped per ip:port: 4,096 distinct ports on
// 127.0.0.1 all collapse to the single "loopback" group and reach at most
// PEXTriedBucketsPerGroup (8) tried buckets out of 256.
func TestR11_P1_6_LoopbackGroupedToSingleGroupCappedAt8TriedBuckets(t *testing.T) {
	book := newPEXAddrBook("victim-loopback-group")
	buckets := make(map[int]bool)
	for k := 0; k < 4096; k++ {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+k)
		if g := pexNetGroup(addr); g != "loopback" {
			t.Fatalf("pexNetGroup(%q) = %q, want %q", addr, g, "loopback")
		}
		buckets[book.triedBucket(addr)] = true
	}
	if len(buckets) > PEXTriedBucketsPerGroup {
		t.Fatalf("4096 loopback ports reached %d tried buckets, exceeds PEXTriedBucketsPerGroup=%d",
			len(buckets), PEXTriedBucketsPerGroup)
	}
	if g := pexNetGroup("[::1]:19090"); g != "loopback" {
		t.Fatalf("pexNetGroup([::1]:19090) = %q, want loopback", g)
	}
}

// TestR11_P1_6_TestBeforeEvict4hReplacement60sGrace40mWindowAndFullHandshakeProbe
// verifies Bitcoin Core test-before-evict semantics:
//  1. ADDRMAN_REPLACEMENT (4h): occupants with last_success < 4h are retained
//     WITHOUT probing (0 probes, 100% honest retention even at 20% offline churn).
//  2. 60s grace & 40m TEST_WINDOW: after >= 4h, a failed probe does NOT evict
//     during [0, 60s), DOES evict in [60s, 40m), and does NOT evict on a stale
//     probe >= 40m (requiring a fresh probe instead).
//  3. Full P2P MsgHello handshake probe: bare TCP listeners and wrong-genesis
//     peers FAIL probePeerHandshake; only a compatible Noegesis peer passes.
func TestR11_P1_6_TestBeforeEvict4hReplacement60sGrace40mWindowAndFullHandshakeProbe(t *testing.T) {
	// 1. 4h ADDRMAN_REPLACEMENT under 16,384 attacker MarkGood + 20% offline churn.
	now := int64(1_800_000_000)
	rng := rand.New(rand.NewSource(7))
	book := newPEXAddrBook("victim-4h")
	book.nowFunc = func() int64 { return now }
	honest := make([]string, 0, 40)
	for i := 1; i <= 40; i++ {
		a := fmt.Sprintf("192.0.%d.1:19090", i)
		book.Add(a, pexNetGroup(fmt.Sprintf("192.0.%d.9:40000", i)))
		book.MarkGood(a)
		honest = append(honest, a)
	}
	before := 0
	for _, a := range honest {
		if book.HasTried(a) {
			before++
		}
	}
	probes := 0
	for g := 1; g <= 32; g++ {
		for k := 0; k < 512; k++ {
			a := fmt.Sprintf("198.%d.%d.%d:19090", g, k/250, k%250+1)
			book.Add(a, pexNetGroup(fmt.Sprintf("198.%d.1.1:1", g)))
			book.MarkGood(a)
			for {
				cand, _, ok := book.PopTriedCollision()
				if !ok {
					break
				}
				probes++
				book.ResolveTriedCollision(cand, rng.Float64() >= 0.2)
			}
		}
	}
	after := 0
	for _, a := range honest {
		if book.HasTried(a) {
			after++
		}
	}
	if probes != 0 || after != before {
		t.Fatalf("4h ADDRMAN_REPLACEMENT violated: probes=%d (want 0), honest tried=%d/%d", probes, after, before)
	}

	// 2. 60s grace and 40m TEST_WINDOW transitions.
	// Search inside occ's own /16 group (198.51.0.0/16) so candidates share occ's
	// 8 tried buckets (1/512 per candidate -> deterministic <1ms search).
	findCollider := func(b *pexAddrBook, occ string, seed int) string {
		tb := b.triedBucket(occ)
		tp := b.bucketPosition(false, tb, occ)
		for k := seed; k < seed+100_000; k++ {
			c := fmt.Sprintf("198.51.%d.%d:19090", (k/250)%250+1, (k%250)+1)
			if c == occ {
				continue
			}
			if b.triedBucket(c) == tb && b.bucketPosition(false, tb, c) == tp {
				return c
			}
		}
		return ""
	}

	winNow := int64(1_800_000_000)
	wb := newPEXAddrBook("victim-window")
	wb.nowFunc = func() int64 { return winNow }
	occGrace := "198.51.100.10:19090"
	occStale := "198.51.100.11:19090"
	wb.Add(occGrace, pexNetGroup(occGrace))
	wb.MarkGood(occGrace)
	wb.Add(occStale, pexNetGroup(occStale))
	wb.MarkGood(occStale)
	cGrace := findCollider(wb, occGrace, 1)
	cStale := findCollider(wb, occStale, 2)
	if cGrace == "" || cStale == "" {
		t.Fatal("failed to find tried-slot colliders")
	}
	wb.Add(cGrace, pexNetGroup(cGrace))
	wb.Add(cStale, pexNetGroup(cStale))

	// Advance >= 4h so both occupants leave ADDRMAN_REPLACEMENT protection.
	winNow += PEXReplacementSec + 10
	wb.MarkGood(cGrace)
	cand, occ, ok := wb.PopTriedCollision()
	if !ok || cand != cGrace || occ != occGrace {
		t.Fatalf("expected collision (%s, %s), got (%s, %s, %v)", cGrace, occGrace, cand, occ, ok)
	}
	// Probe fails at dt=0 (< 60s grace): must NOT evict, must stay queued.
	if wb.ResolveTriedCollision(cand, false) {
		t.Fatalf("evicted occupant inside 60s grace (dt=0)")
	}
	// At dt=30s (< 60s): still in grace, must NOT evict and must NOT re-probe.
	winNow += 30
	if promoted := wb.ResolveExpiredTriedCollisions(); promoted != 0 {
		t.Fatalf("evicted occupant inside 60s grace (dt=30s)")
	}
	if _, _, popped := wb.PopTriedCollision(); popped {
		t.Fatalf("re-probed occupant inside 60s grace (dt=30s)")
	}
	if !wb.HasTried(occGrace) || wb.HasTried(cGrace) {
		t.Fatalf("occupant prematurely replaced at dt=30s")
	}
	// At dt=61s (>= 60s grace): failed probe confirmed -> evict & promote!
	winNow += 31
	if promoted := wb.ResolveExpiredTriedCollisions(); promoted != 1 {
		t.Fatalf("expected 1 promotion at dt=61s, got %d", promoted)
	}
	if wb.HasTried(occGrace) || !wb.HasTried(cGrace) {
		t.Fatalf("failed to replace unreachable occupant after 60s grace")
	}

	// Failed probe remains evictable even if > 40m elapse before the next sweep
	// (no bogus upper cutoff canceling confirmed failed-probe eviction).
	wb.MarkGood(cStale)
	cand, occ, ok = wb.PopTriedCollision()
	if !ok || cand != cStale || occ != occStale {
		t.Fatalf("expected stale collision (%s, %s), got (%s, %s, %v)", cStale, occStale, cand, occ, ok)
	}
	if wb.ResolveTriedCollision(cand, false) {
		t.Fatalf("evicted occupant immediately at dt=0")
	}
	winNow += PEXTriedTestWindowSec + 60
	if promoted := wb.ResolveExpiredTriedCollisions(); promoted != 1 {
		t.Fatalf("expected confirmed failed probe past 60s grace (dt=%ds) to evict, got promoted=%d", PEXTriedTestWindowSec+60, promoted)
	}
	if wb.HasTried(occStale) || !wb.HasTried(cStale) {
		t.Fatalf("occupant not evicted after confirmed failed probe past 60s grace")
	}

	// Bitcoin Core TEST_WINDOW (40m) semantics: an occupant tried within the last
	// 40 minutes MUST NOT be re-tested by PopTriedCollision; only once >= 40m
	// have elapsed since lastTryUnix does PopTriedCollision schedule a probe.
	occWin := "93.184.216.10:19090"
	wb.Add(occWin, pexNetGroup(occWin))
	wb.MarkGood(occWin)
	findWinCollider := func(b *pexAddrBook, target string) string {
		tb := b.triedBucket(target)
		tp := b.bucketPosition(false, tb, target)
		for k := 1; k < 200_000; k++ {
			c := fmt.Sprintf("93.184.%d.%d:19090", (k/250)%250+1, (k%250)+1)
			if c == target {
				continue
			}
			if b.triedBucket(c) == tb && b.bucketPosition(false, tb, c) == tp {
				return c
			}
		}
		return ""
	}
	cWin := findWinCollider(wb, occWin)
	if cWin == "" {
		t.Fatal("failed to find collider for TEST_WINDOW check")
	}
	wb.Add(cWin, pexNetGroup(cWin))
	// Advance >= 4h so occWin leaves ADDRMAN_REPLACEMENT, then record a recent try.
	winNow += PEXReplacementSec + 10
	wb.MarkAttempt(occWin)
	// Advance 10m (past 60s grace, still inside 40m TEST_WINDOW): queue collision.
	winNow += 10 * 60
	wb.MarkGood(cWin)
	if wb.PendingTriedCollisions() != 1 {
		t.Fatalf("expected 1 queued collision for occWin, got %d", wb.PendingTriedCollisions())
	}
	if gotC, gotO, popped := wb.PopTriedCollision(); popped {
		t.Fatalf("TEST_WINDOW violated: re-tested occupant tried 10m ago (< 40m): (%s, %s)", gotC, gotO)
	}
	if !wb.HasTried(occWin) || wb.HasTried(cWin) {
		t.Fatalf("occWin was prematurely evicted without a collision probe")
	}
	// Advance to dt=39m59s (still < 40m): STILL must NOT re-test.
	winNow += PEXTriedTestWindowSec - 10*60 - 1
	if gotC, gotO, popped := wb.PopTriedCollision(); popped {
		t.Fatalf("TEST_WINDOW violated at dt=39m59s: (%s, %s)", gotC, gotO)
	}
	// Advance 2s to dt=40m01s (>= 40m): now eligible for a fresh probe.
	winNow += 2
	cand2, occ2, ok2 := wb.PopTriedCollision()
	if !ok2 || cand2 != cWin || occ2 != occWin {
		t.Fatalf("expected fresh probe once >= 40m elapsed since lastTry, got (%s, %s, %v)", cand2, occ2, ok2)
	}

	// 3. Full P2P MsgHello handshake probe vs bare TCP vs wrong-genesis peer.
	chainGood := newUpgradeTestChain(t)
	victim := NewPeerNode("victim-probe", chainGood)
	victim.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	if err := victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer victim.Close()

	// (a) Bare TCP listener that accepts and immediately closes (no MsgHello).
	bareTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bareTCP.Close()
	go func() {
		for {
			c, err := bareTCP.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if victim.probePeerHandshake(bareTCP.Addr().String(), 500*time.Millisecond) {
		t.Fatalf("bare TCP listener without MsgHello MUST fail full handshake probe")
	}

	// (b) Peer on a different genesis/network MUST fail full handshake probe.
	wrongChain, _ := makeSeedChainWithProposer(t, "wrong-genesis-probe")
	wrongPeer := NewPeerNode("wrong-peer", wrongChain)
	wrongPeer.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	if err := wrongPeer.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer wrongPeer.Close()
	if victim.probePeerHandshake(wrongPeer.Addr(), 500*time.Millisecond) {
		t.Fatalf("wrong-genesis peer MUST fail full handshake probe")
	}

	// (c) Compatible Noegesis peer MUST pass full handshake probe.
	goodChain := newUpgradeTestChain(t)
	goodPeer := NewPeerNode("good-peer", goodChain)
	goodPeer.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	if err := goodPeer.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer goodPeer.Close()
	if !victim.probePeerHandshake(goodPeer.Addr(), 1*time.Second) {
		t.Fatalf("compatible Noegesis peer MUST pass full MsgHello handshake probe")
	}
}

// TestR11_P1_6_PeersDatSHA256dChecksumPermsSizeCapPeriodicSaveAndNoSwallowedErrors
// verifies Round-11 P1 #6 peers.dat hardening:
//  1. Bitcoin-style SHA256d checksum detects single-bit flips inside nkey_hex and truncation.
//  2. Unix file permissions check rejects group/world-readable (0644) peers.dat.
//  3. Size cap (MaxPeersFileBytes) rejects oversized files before reading into RAM.
//  4. Periodic save in StartReconnectLoop persists new entries automatically.
//  5. Save errors in periodic flush AND Close() are NEVER swallowed.
func TestR11_P1_6_PeersDatSHA256dChecksumPermsSizeCapPeriodicSaveAndNoSwallowedErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "peers.dat")

	b := newPEXAddrBook("peers-dat-orig")
	b.Add("8.8.8.8:19090", "ipv4:8.8.0.0/16")
	b.MarkGood("8.8.8.8:19090")
	if err := b.Save(path); err != nil {
		t.Fatalf("Save peers.dat: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("peers.dat mode = %04o, want 0600", st.Mode().Perm())
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Single-bit flip inside binary nKey (bytes [8:40], keeping mode 0600) MUST fail SHA256d check!
	if len(raw) < int(peersFileHeaderBytes+peersFileChecksumBytes) {
		t.Fatalf("saved peers.dat unexpectedly short: %d bytes", len(raw))
	}
	flipped := append([]byte(nil), raw...)
	flipped[8] ^= 0x01
	if err := os.WriteFile(path, flipped, 0o600); err != nil {
		t.Fatal(err)
	}
	bFlip := newPEXAddrBook("peers-dat-flip")
	origKey := bFlip.key
	if err := bFlip.Load(path); !errors.Is(err, ErrPeersFileChecksum) {
		t.Fatalf("expected ErrPeersFileChecksum on nkey bit-flip, got %v", err)
	}
	if bFlip.key != origKey {
		t.Fatalf("corrupted peers.dat mutated bFlip.key despite Load error")
	}

	// 2. Valid content + checksum with insecure 0644 permissions MUST fail on Unix.
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o644)
	if runtime.GOOS != "windows" {
		bPerm := newPEXAddrBook("peers-dat-perm")
		if err := bPerm.Load(path); !errors.Is(err, ErrPeersFileInsecurePerms) {
			t.Fatalf("expected ErrPeersFileInsecurePerms on 0644 peers.dat, got %v", err)
		}
	}

	// 3. Truncated file (mode 0600) MUST fail SHA256d check.
	if err := os.WriteFile(path, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
	if err := newPEXAddrBook("peers-dat-trunc").Load(path); !errors.Is(err, ErrPeersFileChecksum) {
		t.Fatalf("expected ErrPeersFileChecksum on truncated peers.dat, got %v", err)
	}

	// 4. Oversized file (> MaxPeersFileBytes) MUST fail immediately via fstat before reading.
	bigPath := filepath.Join(dir, "big-peers.dat")
	bf, err := os.OpenFile(bigPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := bf.Truncate(MaxPeersFileBytes + 4096); err != nil {
		_ = bf.Close()
		t.Fatal(err)
	}
	_ = bf.Close()
	t0 := time.Now()
	if err := newPEXAddrBook("peers-dat-big").Load(bigPath); !errors.Is(err, ErrPeersFileTooLarge) {
		t.Fatalf("expected ErrPeersFileTooLarge, got %v", err)
	}
	if dt := time.Since(t0); dt > 500*time.Millisecond {
		t.Fatalf("oversized peers.dat rejection took %v (expected immediate fstat reject)", dt)
	}

	// 5. Periodic save in StartReconnectLoop persists new entries automatically.
	chain := newUpgradeTestChain(t)
	node := NewPeerNode("periodic-save", chain)
	node.PeersSaveInterval = 80 * time.Millisecond
	livePath := filepath.Join(dir, "live-peers.dat")
	if err := node.SetPeersFilePath(livePath); err != nil {
		t.Fatalf("SetPeersFilePath: %v", err)
	}
	if err := node.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	node.StartReconnectLoop(50*time.Millisecond, 200*time.Millisecond)
	node.peersMu.Lock()
	node.addrBook.Add("93.184.216.34:19090", "ipv4:93.184.0.0/16")
	node.peersMu.Unlock()

	waitExamCond(t, 3*time.Second, func() bool {
		chk := newPEXAddrBook("check-periodic")
		return chk.Load(livePath) == nil && chk.Has("93.184.216.34:19090")
	}, "periodic reconnect loop saved new peers.dat entry")

	// 6. Save errors MUST NOT be swallowed in either periodic flush or Close().
	// Point peersFilePath under a regular file so MkdirAll/CreateTemp fails deterministically on all OSes.
	blockerFile := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blockerFile, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	var saveErrCalls int64
	node.peersMu.Lock()
	node.OnPeersSaveError = func(error) { atomic.AddInt64(&saveErrCalls, 1) }
	node.peersFilePath = filepath.Join(blockerFile, "sub", "peers.dat")
	node.peersMu.Unlock()

	waitExamCond(t, 3*time.Second, func() bool {
		return atomic.LoadInt64(&saveErrCalls) >= 1 && node.LastPeersSaveError() != nil
	}, "periodic save error reported via OnPeersSaveError & LastPeersSaveError")

	if closeErr := node.Close(); closeErr == nil {
		t.Fatalf("PeerNode.Close() silently swallowed peers.dat save error")
	}
}

// TestR12_P1_4_Full81920EntriesBinaryPeersDatSaveLoadRoundTrip fills EVERY slot
// in addrman (all 65,536 `new` slots + all 16,384 `tried` slots = 81,920 entries,
// mixing IPv4 and worst-case full-width IPv6 addresses), persists to compact
// binary peers.dat, verifies exact file size == MaxPeersFileBytes (4,259,916 B),
// reloads into a fresh addrman, and asserts all 81,920 entries and nKey survive.
func TestR12_P1_4_Full81920EntriesBinaryPeersDatSaveLoadRoundTrip(t *testing.T) {
	now := int64(1_800_000_000)
	full := newPEXAddrBook("full-81920")
	full.nowFunc = func() int64 { return now }

	// Fill all 16,384 tried slots (256 buckets x 64 slots) with genuinely routable
	// canonical RFC 5952 IPv6 addresses:
	//  - Pass 1 discovers one unique /32 prefix mapping into each of the 256 tried buckets.
	//  - Pass 2 fills all 64 slots of each bucket in parallel (sharded by bucket index).
	var triedPrefix [PEXTriedBucketCount][4]byte
	var triedReady [PEXTriedBucketCount]bool
	usedTriedPref := make(map[[4]byte]bool, PEXTriedBucketCount)
	foundTB := 0
	for seq := 0; foundTB < PEXTriedBucketCount; seq++ {
		pref := [4]byte{0x2a, byte((seq >> 16) & 0xff), byte((seq >> 8) & 0xff), byte(seq & 0xff)}
		if usedTriedPref[pref] {
			continue
		}
		for probe := 1; probe <= 16 && foundTB < PEXTriedBucketCount; probe++ {
			ip := net.IP{pref[0], pref[1], pref[2], pref[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(probe)}
			a := net.JoinHostPort(ip.String(), "19090")
			b := full.triedBucket(a)
			if !triedReady[b] {
				triedPrefix[b] = pref
				triedReady[b] = true
				usedTriedPref[pref] = true
				foundTB++
				break
			}
		}
	}

	type slotItem struct {
		b, p int
		addr string
		sg   string
	}
	workers := runtime.GOMAXPROCS(0)
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}

	triedParts := make([][]slotItem, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			local := make([]slotItem, 0, (PEXTriedBucketCount*PEXBucketSize)/workers+64)
			for tb := w; tb < PEXTriedBucketCount; tb += workers {
				var filled [PEXBucketSize]bool
				rem := PEXBucketSize
				pref := triedPrefix[tb]
				for seq := 1; rem > 0; seq++ {
					tail := uint16(seq*31 + tb)
					ip := net.IP{
						pref[0], pref[1], pref[2], pref[3],
						byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq),
						0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, byte(tail >> 8), byte(tail),
					}
					a := net.JoinHostPort(ip.String(), "19090")
					if full.triedBucket(a) != tb {
						continue
					}
					p := full.bucketPosition(false, tb, a)
					if filled[p] {
						continue
					}
					filled[p] = true
					rem--
					local = append(local, slotItem{b: tb, p: p, addr: a, sg: pexNetGroup(a)})
				}
			}
			triedParts[w] = local
		}(w)
	}
	wg.Wait()
	for _, part := range triedParts {
		for _, it := range part {
			e := &pexAddrEntry{
				addr:            it.addr,
				sourceGroup:     it.sg,
				inTried:         true,
				bucket:          it.b,
				pos:             it.p,
				lastSeenUnix:    now - 10,
				lastTryUnix:     now - 20,
				lastSuccessUnix: now - 5,
				attempts:        1,
			}
			full.tried[it.b][it.p] = e
			full.entries[it.addr] = e
			full.addToTriedList(it.addr)
			full.triedCount++
		}
	}

	// Fill all 65,536 new slots (1024 buckets x 64 slots) with genuinely routable
	// canonical mixed IPv4 (even buckets) and IPv6 (odd buckets):
	//  - Pass 1 discovers one unique (addrPrefix, sourceGroup) pair per new bucket (all 1,024).
	//  - Pass 2 fills all 64 slots of each bucket in parallel (sharded by bucket index).
	type newBucketSeed struct {
		isV4   bool
		o1, o2 int
		v6Pref [4]byte
		sg     string
		ready  bool
	}
	var newSeeds [PEXNewBucketCount]newBucketSeed
	usedNewPref := make(map[string]bool, PEXNewBucketCount)
	foundNB := 0
	for seq := 0; foundNB < PEXNewBucketCount; seq++ {
		if seq%2 == 0 {
			o1 := 11 + (seq % 89)
			o2 := (seq / 89) % 256
			pk := fmt.Sprintf("v4:%d.%d", o1, o2)
			if usedNewPref[pk] {
				continue
			}
			sg := fmt.Sprintf("ipv4:%d.%d.0.0/16", 11+((seq*7)%89), (seq*13)%256)
			sample := fmt.Sprintf("%d.%d.1.1:19090", o1, o2)
			nb := full.newBucket(sample, sg)
			if !newSeeds[nb].ready {
				newSeeds[nb] = newBucketSeed{isV4: true, o1: o1, o2: o2, sg: sg, ready: true}
				usedNewPref[pk] = true
				foundNB++
			}
		} else {
			pref := [4]byte{0x2c, byte((seq >> 16) & 0xff), byte((seq >> 8) & 0xff), byte(seq & 0xff)}
			pk := fmt.Sprintf("v6:%02x%02x:%02x%02x", pref[0], pref[1], pref[2], pref[3])
			if usedNewPref[pk] {
				continue
			}
			sg := fmt.Sprintf("ipv6:2d%02x:%04x::/32", (seq>>16)&0xff, (seq*17)&0xffff)
			ip := net.IP{pref[0], pref[1], pref[2], pref[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
			sample := net.JoinHostPort(ip.String(), "19090")
			nb := full.newBucket(sample, sg)
			if !newSeeds[nb].ready {
				newSeeds[nb] = newBucketSeed{isV4: false, v6Pref: pref, sg: sg, ready: true}
				usedNewPref[pk] = true
				foundNB++
			}
		}
	}

	newParts := make([][]slotItem, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			local := make([]slotItem, 0, (PEXNewBucketCount*PEXBucketSize)/workers+64)
			for nb := w; nb < PEXNewBucketCount; nb += workers {
				seed := newSeeds[nb]
				var filled [PEXBucketSize]bool
				rem := PEXBucketSize
				for seq := 1; rem > 0; seq++ {
					var a string
					if seed.isV4 {
						o3 := (seq / 254) % 256
						o4 := 1 + (seq % 254)
						a = fmt.Sprintf("%d.%d.%d.%d:19090", seed.o1, seed.o2, o3, o4)
					} else {
						tail := uint16(seq*29 + nb)
						ip := net.IP{
							seed.v6Pref[0], seed.v6Pref[1], seed.v6Pref[2], seed.v6Pref[3],
							byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq),
							0xaa, 0xaa, 0xbb, 0xbb, 0xcc, 0xcc, byte(tail >> 8), byte(tail),
						}
						a = net.JoinHostPort(ip.String(), "19090")
					}
					p := full.bucketPosition(true, nb, a)
					if filled[p] {
						continue
					}
					filled[p] = true
					rem--
					local = append(local, slotItem{b: nb, p: p, addr: a, sg: seed.sg})
				}
			}
			newParts[w] = local
		}(w)
	}
	wg.Wait()
	for _, part := range newParts {
		for _, it := range part {
			e := &pexAddrEntry{
				addr:         it.addr,
				sourceGroup:  it.sg,
				inTried:      false,
				bucket:       it.b,
				pos:          it.p,
				lastSeenUnix: now - 30,
				lastTryUnix:  now - 40,
				attempts:     2,
			}
			full.newTbl[it.b][it.p] = e
			full.entries[it.addr] = e
			full.addToNewList(it.addr)
			full.newCount++
		}
	}

	if full.TriedLen() != PEXTriedBucketCount*PEXBucketSize || full.NewLen() != PEXNewBucketCount*PEXBucketSize || full.Len() != MaxPeersFileEntries {
		t.Fatalf("failed to fill addrman to 81920: tried=%d new=%d total=%d", full.TriedLen(), full.NewLen(), full.Len())
	}

	path := filepath.Join(t.TempDir(), "full-81920-peers.dat")
	if err := full.Save(path); err != nil {
		t.Fatalf("Save full 81,920-entry addrman failed: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat full peers.dat: %v", err)
	}
	if st.Size() != MaxPeersFileBytes {
		t.Fatalf("full 81,920-entry peers.dat size = %d, want exact MaxPeersFileBytes = %d", st.Size(), MaxPeersFileBytes)
	}

	reloaded := newPEXAddrBook("reloaded-81920")
	reloaded.nowFunc = func() int64 { return now }
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Load full 81,920-entry peers.dat failed: %v", err)
	}
	if reloaded.key != full.key {
		t.Fatalf("nKey mismatch after full 81,920-entry round-trip")
	}
	if reloaded.TriedLen() != full.TriedLen() || reloaded.NewLen() != full.NewLen() || reloaded.Len() != MaxPeersFileEntries {
		t.Fatalf("reloaded counts mismatch: got tried=%d new=%d total=%d, want tried=%d new=%d total=%d",
			reloaded.TriedLen(), reloaded.NewLen(), reloaded.Len(),
			full.TriedLen(), full.NewLen(), MaxPeersFileEntries)
	}
	for addr, want := range full.entries {
		got, ok := reloaded.entries[addr]
		if !ok {
			t.Fatalf("missing entry %s after 81,920 round-trip", addr)
		}
		if got.inTried != want.inTried || got.bucket != want.bucket || got.pos != want.pos ||
			got.sourceGroup != want.sourceGroup || got.lastSeenUnix != want.lastSeenUnix ||
			got.lastTryUnix != want.lastTryUnix || got.lastSuccessUnix != want.lastSuccessUnix ||
			got.attempts != want.attempts {
			t.Fatalf("entry %s metadata mismatch after round-trip: got %+v want %+v", addr, got, want)
		}
	}
}

// TestR12_P1_4_PeersDatLoadFiltersNonRoutableRefusesSymlinkAndSaveReleasesPeersMu
// verifies Round-12 P1 #4 hardening:
//  1. Load filters out every non-routable address (loopback, RFC1918, RFC5737, 6to4-private, NAT64-loopback).
//  2. Load refuses symlinks via O_NOFOLLOW / Lstat even when target is 0600 valid peers.dat.
//  3. PeerNode.SavePeers does not hold peersMu write lock (concurrent RLock succeeds while SavePeers runs).
func TestR12_P1_4_PeersDatLoadFiltersNonRoutableRefusesSymlinkAndSaveReleasesPeersMu(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mixed-peers.dat")

	orig := newPEXAddrBook("mixed-orig")
	orig.Add("8.8.8.8:19090", "ipv4:8.8.0.0/16")
	orig.MarkGood("8.8.8.8:19090")
	orig.Add("[2a00:1450::1]:19090", "ipv6:2a00:1450::/32")
	// Inject non-routable / private entries directly into addrBook and persist them.
	nonRoutable := []string{
		"127.0.0.1:19090",
		"10.0.0.1:19090",
		"192.168.1.5:19090",
		"198.51.100.10:19090",
		"[2001:db8::1]:19090",
		"[2002:7f00:1::1]:19090",
		"[64:ff9b::7f00:1]:19090",
	}
	for _, a := range nonRoutable {
		orig.Add(a, pexNetGroup(a))
	}
	if err := orig.Save(path); err != nil {
		t.Fatalf("Save mixed peers.dat: %v", err)
	}

	// Default Load (allowPrivate=false) MUST drop all non-routable & private entries.
	loaded := newPEXAddrBook("mixed-loaded")
	if err := loaded.Load(path); err != nil {
		t.Fatalf("Load mixed peers.dat: %v", err)
	}
	if !loaded.HasTried("8.8.8.8:19090") || !loaded.HasNew("[2a00:1450::1]:19090") {
		t.Fatalf("valid public entries missing after Load")
	}
	for _, a := range nonRoutable {
		if loaded.Has(a) {
			t.Fatalf("Load(allowPrivate=false) MUST filter out non-routable address %s", a)
		}
	}

	// LoadWithOptions(allowPrivate=true) admits RFC1918 (10.0.0.1, 192.168.1.5)
	// while still filtering loopback, RFC5737, RFC3849, 6to4-loopback, NAT64-loopback.
	loadedPriv := newPEXAddrBook("mixed-loaded-priv")
	if err := loadedPriv.LoadWithOptions(path, true); err != nil {
		t.Fatalf("LoadWithOptions(allowPrivate=true): %v", err)
	}
	if !loadedPriv.Has("10.0.0.1:19090") || !loadedPriv.Has("192.168.1.5:19090") {
		t.Fatalf("LoadWithOptions(allowPrivate=true) must admit RFC1918 addresses")
	}
	for _, a := range []string{"127.0.0.1:19090", "198.51.100.10:19090", "[2001:db8::1]:19090", "[2002:7f00:1::1]:19090", "[64:ff9b::7f00:1]:19090"} {
		if loadedPriv.Has(a) {
			t.Fatalf("LoadWithOptions(allowPrivate=true) must still reject %s", a)
		}
	}

	// Symlink refusal: even symlink -> valid 0600 peers.dat MUST be rejected!
	linkPath := filepath.Join(dir, "symlink-peers.dat")
	if err := os.Symlink(path, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink assertion on Windows without privilege: %v", err)
		} else {
			t.Fatalf("os.Symlink: %v", err)
		}
	} else {
		if err := newPEXAddrBook("symlink-check").Load(linkPath); !errors.Is(err, ErrPeersFileCorrupt) {
			t.Fatalf("Load on symlink MUST fail with ErrPeersFileCorrupt, got %v", err)
		}
	}

	// SavePeers uses RLock only for snapshotting (never holds peersMu write lock or
	// holds peersMu across disk I/O): verify concurrent SavePeers while another
	// goroutine holds peersMu.RLock completes without deadlock.
	chain := newUpgradeTestChain(t)
	node := NewPeerNode("save-rlock-check", chain)
	savePath := filepath.Join(dir, "node-save-peers.dat")
	if err := node.SetPeersFilePath(savePath); err != nil {
		t.Fatalf("SetPeersFilePath: %v", err)
	}
	node.peersMu.RLock()
	done := make(chan error, 1)
	go func() {
		done <- node.SavePeers()
	}()
	select {
	case err := <-done:
		node.peersMu.RUnlock()
		if err != nil {
			t.Fatalf("SavePeers under concurrent RLock failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		node.peersMu.RUnlock()
		t.Fatalf("SavePeers blocked on peersMu write lock (must snapshot under RLock and write outside lock)")
	}
}
