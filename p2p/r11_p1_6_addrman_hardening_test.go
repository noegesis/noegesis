package p2p

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
		"198.51.100.10:19090",
		"203.0.113.42:19090",
		"1.1.1.1:19090",
		"[2001:db8::1]:19090",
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
	// At dt=61s ([60s, 40m) TEST_WINDOW): failed probe confirmed -> evict & promote!
	winNow += 31
	if promoted := wb.ResolveExpiredTriedCollisions(); promoted != 1 {
		t.Fatalf("expected 1 promotion at dt=61s, got %d", promoted)
	}
	if wb.HasTried(occGrace) || !wb.HasTried(cGrace) {
		t.Fatalf("failed to replace unreachable occupant after 60s grace")
	}

	// Test 40m TEST_WINDOW expiration: stale probe (>= 40m) MUST NOT evict!
	wb.MarkGood(cStale)
	cand, occ, ok = wb.PopTriedCollision()
	if !ok || cand != cStale || occ != occStale {
		t.Fatalf("expected stale collision (%s, %s), got (%s, %s, %v)", cStale, occStale, cand, occ, ok)
	}
	if wb.ResolveTriedCollision(cand, false) {
		t.Fatalf("evicted occupant immediately at dt=0")
	}
	// Jump past 40m TEST_WINDOW without resolving: stale probe must NOT evict!
	winNow += PEXTriedTestWindowSec + 60
	if promoted := wb.ResolveExpiredTriedCollisions(); promoted != 0 {
		t.Fatalf("evicted occupant using stale probe outside 40m TEST_WINDOW: promoted=%d", promoted)
	}
	if !wb.HasTried(occStale) || wb.HasTried(cStale) {
		t.Fatalf("occupant evicted after 40m TEST_WINDOW expired")
	}
	// Instead, PopTriedCollision must schedule a fresh probe.
	cand2, occ2, ok2 := wb.PopTriedCollision()
	if !ok2 || cand2 != cStale || occ2 != occStale {
		t.Fatalf("expected fresh re-probe after 40m TEST_WINDOW expiry, got (%s, %s, %v)", cand2, occ2, ok2)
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
	b.Add("198.51.100.10:19090", "ipv4:198.51.0.0/16")
	b.MarkGood("198.51.100.10:19090")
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

	// 1. Single-bit flip inside nkey_hex (keeping valid hex & mode 0600) MUST fail SHA256d check!
	s := string(raw)
	idx := strings.Index(s, `"nkey_hex": "`)
	if idx < 0 {
		t.Fatalf("nkey_hex not found in saved peers.dat")
	}
	pos := idx + len(`"nkey_hex": "`)
	flipped := append([]byte(nil), raw...)
	if flipped[pos] == '0' {
		flipped[pos] = '1'
	} else {
		flipped[pos] = '0'
	}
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
	node.addrBook.Add("203.0.113.55:19090", "ipv4:203.0.0.0/16")
	node.peersMu.Unlock()

	waitExamCond(t, 3*time.Second, func() bool {
		chk := newPEXAddrBook("check-periodic")
		return chk.Load(livePath) == nil && chk.Has("203.0.113.55:19090")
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
