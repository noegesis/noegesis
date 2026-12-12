package p2p

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

// Round-12 auditor G: IsRoutable table. "must" rows are the r11 P1 #6 mandate
// (Fatal on mismatch); "bitcoin" rows are Bitcoin Core CNetAddr::IsRoutable
// (Errorf-logged as deviations so every row is reported in one run).
func TestAuditR12G_IsRoutableTable(t *testing.T) {
	type row struct {
		ip    string
		want  bool // with allowPrivate=false
		class string
	}
	rows := []row{
		{"8.8.8.8", true, "must"},
		{"2a00:1450::1", true, "must"},
		{"127.0.0.1", false, "must"},
		{"127.255.255.254", false, "must"},
		{"169.254.169.254", false, "must"},
		{"224.0.0.1", false, "must"},
		{"239.255.255.250", false, "must"},
		{"255.255.255.255", false, "must"},
		{"fe80::1", false, "must"},
		{"febf::1", false, "must"},
		{"10.0.0.1", false, "must"},
		{"172.16.0.1", false, "must"},
		{"172.31.255.255", false, "must"},
		{"192.168.1.1", false, "must"},
		{"0.0.0.0", false, "must"},
		{"0.1.2.3", false, "must"},
		{"100.64.0.1", false, "must"},
		{"100.127.255.255", false, "must"},
		{"240.0.0.1", false, "must"},
		{"::1", false, "must"},
		{"::", false, "must"},
		{"fc00::1", false, "must"},
		{"fd12:3456::1", false, "must"},
		{"ff02::1", false, "must"},
		{"::ffff:127.0.0.1", false, "must"},
		{"::ffff:10.0.0.1", false, "must"},
		{"::ffff:169.254.1.1", false, "must"},
		{"198.18.0.1", false, "bitcoin"},                       // RFC2544 benchmark
		{"198.19.255.1", false, "bitcoin"},                     // RFC2544 benchmark
		{"192.0.2.1", false, "bitcoin"},                        // RFC5737 TEST-NET-1
		{"198.51.100.1", false, "bitcoin"},                     // RFC5737 TEST-NET-2
		{"203.0.113.1", false, "bitcoin"},                      // RFC5737 TEST-NET-3
		{"2001:db8::1", false, "bitcoin"},                      // RFC3849 documentation
		{"2001:10::1", false, "bitcoin"},                       // RFC4843 ORCHID
		{"2001:20::1", false, "bitcoin"},                       // RFC7343 ORCHIDv2
		{"fec0::1", false, "extra"},                            // deprecated site-local
		{"::7f00:1", false, "extra"},                           // IPv4-compatible ::127.0.0.1
		{"2002:7f00:1::1", false, "extra"},                     // 6to4 embedding 127.0.0.1
		{"2002:a00:1::1", false, "extra"},                      // 6to4 embedding 10.0.0.1
		{"2002:c0a8:101::1", false, "extra"},                   // 6to4 embedding 192.168.1.1
		{"64:ff9b::a00:1", false, "extra"},                     // NAT64 embedding 10.0.0.1
		{"64:ff9b::7f00:1", false, "extra"},                    // NAT64 embedding 127.0.0.1
		{"2001:0:4136:e378:8000:63bf:f5ff:fffe", true, "info"}, // Teredo (server 65.54.227.120, client 10.0.0.1 obfuscated)
	}
	var mustFail, btcDev, extraDev int
	for _, r := range rows {
		ip := net.ParseIP(r.ip)
		if ip == nil {
			t.Fatalf("parse %s", r.ip)
		}
		got := IsRoutableIP(ip, false)
		addrGot := IsRoutableAddr(net.JoinHostPort(r.ip, "19090"), false)
		if got != addrGot {
			t.Errorf("%s: IsRoutableIP=%v but IsRoutableAddr=%v", r.ip, got, addrGot)
		}
		status := "ok"
		if got != r.want {
			status = "MISMATCH"
			switch r.class {
			case "must":
				mustFail++
				t.Errorf("[must] %s: IsRoutable=%v want %v", r.ip, got, r.want)
			case "bitcoin":
				btcDev++
			case "extra":
				extraDev++
			}
		}
		t.Logf("%-8s %-40s routable=%-5v want=%-5v %s", r.class, r.ip, got, r.want, status)
	}
	// allowPrivate switch only opens RFC1918/CGNAT/ULA, never loopback/link-local.
	for _, ip := range []string{"10.0.0.1", "192.168.1.1", "172.20.0.1", "fd00::1"} {
		if !IsRoutableIP(net.ParseIP(ip), true) {
			t.Errorf("allowPrivate=true must admit %s", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "169.254.1.1", "::1", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1"} {
		if IsRoutableIP(net.ParseIP(ip), true) {
			t.Errorf("allowPrivate=true must NOT admit %s", ip)
		}
	}
	// zone ids must not survive ValidatePeerAddr
	for _, a := range []string{"[fe80::1%en0]:19090", "[fe80::1%25en0]:19090", "[2a00:1450::1%eth0]:19090"} {
		if n, ok := ValidatePeerAddr(a); ok {
			t.Errorf("zone-id addr %s accepted as %s", a, n)
		}
	}
	t.Logf("SUMMARY: mandated mismatches=%d, Bitcoin-IsRoutable deviations=%d, extra (embedded-v4/compat) deviations=%d", mustFail, btcDev, extraDev)
}

// MsgPeers must not trigger any dial on its own: with loopback admitted to
// addrman via the package test switch, pushed addresses land in addrman (so a
// zero-accept result is not just the IsRoutable filter) but nothing is dialed
// until the reconnect loop draws them through SelectMany.
func TestAuditR12G_MsgPeersOnlyAddrmanThenSelect(t *testing.T) {
	chain := newUpgradeTestChain(t)
	victim := NewPeerNode("victim", chain)
	victim.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	victim.allowLoopbackPEXForTest = true
	if err := victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	var accepts int64
	var addrs []string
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
				atomic.AddInt64(&accepts, 1)
				_ = c.Close()
			}
		}(l)
	}
	conn, err := net.DialTimeout("tcp", victim.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello := HelloMsg{PeerID: "attacker", NetworkID: victim.NetworkID, ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion: DefaultMinPeerVersion, ClientVersion: CurrentClientVersion,
		PolicyHash: chain.Policy().PolicyHash(), GenesisHash: chain.GenesisHash()}
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := writeFrame(conn, MsgPeers, PeersMsg{Addrs: addrs}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	victim.peersMu.RLock()
	inBook := 0
	for _, a := range addrs {
		if victim.addrBook.Has(a) {
			inBook++
		}
	}
	victim.peersMu.RUnlock()
	before := atomic.LoadInt64(&accepts)
	t.Logf("no reconnect loop: pushed=8 inAddrman=%d accepts=%d", inBook, before)
	if inBook == 0 {
		t.Fatalf("pushed addrs never reached addrman -> zero accepts proves nothing")
	}
	if before != 0 {
		t.Fatalf("MsgPeers dialed %d pushed addresses directly", before)
	}
	victim.StartReconnectLoop(100*time.Millisecond, time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt64(&accepts) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("after StartReconnectLoop: accepts=%d (dials via SelectMany)", atomic.LoadInt64(&accepts))
	if atomic.LoadInt64(&accepts) == 0 {
		t.Fatalf("reconnect loop never dialed addrman entries: Select path dead")
	}
}

// Probe must be a real handshake: silent TCP, garbage, wrong genesis -> false;
// real same-chain node -> true. Also: a pure echo server (reflects our own
// Hello) — does it pass as "alive"?
func TestAuditR12G_ProbeHandshakeReal(t *testing.T) {
	chain := newUpgradeTestChain(t)
	prober := NewPeerNode("prober", chain)
	prober.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	defer prober.Close()

	serve := func(h func(net.Conn)) (string, func()) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go h(c)
			}
		}()
		return l.Addr().String(), func() { _ = l.Close() }
	}
	silent, c1 := serve(func(c net.Conn) { time.Sleep(3 * time.Second); _ = c.Close() })
	defer c1()
	garbage, c2 := serve(func(c net.Conn) {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\nhello"))
		time.Sleep(time.Second)
		_ = c.Close()
	})
	defer c2()
	echo, c3 := serve(func(c net.Conn) {
		defer c.Close()
		mt, payload, err := readFrameWithTimeout(c, 2*time.Second, 2*time.Second)
		if err != nil {
			return
		}
		var h HelloMsg
		if mt != MsgHello || gob.NewDecoder(bytes.NewReader(payload)).Decode(&h) != nil {
			return
		}
		_ = writeFrame(c, MsgHello, h)
	})
	defer c3()

	real := NewPeerNode("real", chain)
	real.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	if err := real.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer real.Close()

	op := protocol.InterimDevnetDesktopPolicy()
	op.SignificanceMinBatches = 8
	other, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), op, p2pKey(t, "r12g-other-proposer"), map[ncrypto.Address]uint64{}, miner.NewByteUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	wrong := NewPeerNode("wronggen", other)
	wrong.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, 1, CurrentClientVersion)
	if err := wrong.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()

	res := map[string]bool{
		"silent-tcp":  prober.probePeerHandshake(silent, 500*time.Millisecond),
		"garbage":     prober.probePeerHandshake(garbage, 500*time.Millisecond),
		"real-node":   prober.probePeerHandshake(real.Addr(), time.Second),
		"wrong-gen":   prober.probePeerHandshake(wrong.Addr(), time.Second),
		"echo-server": prober.probePeerHandshake(echo, time.Second),
	}
	t.Logf("probe results: %v (genesis equal for wrong-gen? %v)", res, other.GenesisHash() == chain.GenesisHash())
	if res["silent-tcp"] || res["garbage"] {
		t.Fatalf("probe accepted non-protocol TCP listener")
	}
	if !res["real-node"] {
		t.Fatalf("probe rejected a real same-chain node")
	}
	if other.GenesisHash() != chain.GenesisHash() && res["wrong-gen"] {
		t.Fatalf("probe accepted wrong-genesis node")
	}
	if res["echo-server"] {
		t.Logf("FINDING: a stateless echo server passes the probe (Hello has no nonce/PeerID check)")
	}
}

// peers.dat: 0644 / oversized / truncated / bit-flip / trailing garbage, and
// whether a FULL addrman still fits under MaxPeersFileBytes (if not, Save
// fails forever once the table fills).
func TestAuditR12G_PeersDatEdgeCases(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/peers.dat"
	b := newPEXAddrBook("x")
	b.Add("8.8.8.8:19090", "ipv4:8.8.0.0/16")
	b.MarkGood("1.1.1.1:19090")
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	check := func(name string, data []byte, mode os.FileMode) error {
		p := dir + "/" + name
		_ = os.WriteFile(p, data, mode)
		_ = os.Chmod(p, mode)
		return newPEXAddrBook("y").Load(p)
	}
	ok := check("ok.dat", raw, 0o600)
	perm := check("perm.dat", raw, 0o644)
	perm640 := check("perm640.dat", raw, 0o640)
	trunc := check("trunc.dat", raw[:len(raw)-1], 0o600)
	trunc2 := check("trunc2.dat", raw[:10], 0o600)
	flip := append([]byte(nil), raw...)
	flip[20] ^= 1
	flipErr := check("flip.dat", flip, 0o600)
	trail := append(append([]byte(nil), raw...), 'x')
	trailErr := check("trail.dat", trail, 0o600)
	big := make([]byte, MaxPeersFileBytes+1)
	bigErr := check("big.dat", big, 0o600)
	empty := check("empty.dat", nil, 0o600)
	_ = os.Symlink(dir+"/ok.dat", dir+"/link.dat")
	linkErr := newPEXAddrBook("z").Load(dir + "/link.dat")
	t.Logf("ok=%v\n perm0644=%v\n perm0640=%v\n trunc-1=%v\n trunc10=%v\n bitflip=%v\n trailing=%v\n oversize=%v\n empty=%v\n symlink->0600=%v",
		ok, perm, perm640, trunc, trunc2, flipErr, trailErr, bigErr, empty, linkErr)
	// Note: Windows does not implement POSIX 0644/0640 group/other mode bits
	// (os.Chmod only toggles FILE_ATTRIBUTE_READONLY), so perm/perm640 assertions
	// apply strictly on Unix (matching LoadWithOptions & r11_p1_6).
	if ok != nil || (runtime.GOOS != "windows" && (perm == nil || perm640 == nil)) || trunc == nil || trunc2 == nil || flipErr == nil || trailErr == nil || bigErr == nil || empty == nil {
		t.Fatalf("peers.dat edge case accepted/rejected wrongly")
	}

	// Full addrman size: fill new + tried with IPv6 (worst-case string length).
	full := newPEXAddrBook("full")
	k := 0
	for src := 0; src < 64 && full.NewLen() < MaxPeersFileEntries; src++ {
		sg := fmt.Sprintf("ipv4:%d.%d.0.0/16", 11+src, 7)
		for i := 0; i < 8000; i++ {
			k++
			a := fmt.Sprintf("[2a%02x:%04x:%04x:%04x:%04x:%04x:%04x:%04x]:19090", k%256, k&0xffff, (k>>16)&0xffff, 0xabcd, 0xef01, 0x2345, 0x6789, 0xabcd)
			full.Add(a, sg)
		}
	}
	for i := 0; i < 60000; i++ {
		a := fmt.Sprintf("[2b%02x:%04x:%04x:%04x:%04x:%04x:%04x:%04x]:19090", i%256, i&0xffff, (i>>8)&0xffff, 0xabcd, 0xef01, 0x2345, 0x6789, 0xabcd)
		full.MarkGood(a)
	}
	err := full.Save(dir + "/full.dat")
	st, _ := os.Stat(dir + "/full.dat")
	sz := int64(-1)
	if st != nil {
		sz = st.Size()
	}
	t.Logf("filled addrman: new=%d/%d tried=%d/%d total=%d; Save err=%v size=%d (cap %d)",
		full.NewLen(), PEXNewBucketCount*PEXBucketSize, full.TriedLen(), PEXTriedBucketCount*PEXBucketSize, full.Len(), err, sz, MaxPeersFileBytes)
	if err != nil && strings.Contains(err.Error(), "exceeds") {
		t.Errorf("FINDING: a filled (attacker-reachable) addrman cannot be persisted: %v", err)
	}
}

func TestAuditR12G_PeersDatFullIPv4Size(t *testing.T) {
	full := newPEXAddrBook("full4")
	k := 0
	for src := 0; src < 64; src++ {
		sg := fmt.Sprintf("ipv4:%d.%d.0.0/16", 11+src, 7)
		for i := 0; i < 8000; i++ {
			k++
			full.Add(fmt.Sprintf("%d.%d.%d.%d:19090", 100+k%100, (k/100)%250, (k/25000)%250, 1+k%250), sg)
		}
	}
	for i := 0; i < 200000; i++ {
		full.MarkGood(fmt.Sprintf("%d.%d.%d.%d:19090", 1+i%90, (i/90)%250, (i/22500)%250, 1+(i*7)%250))
	}
	path := t.TempDir() + "/p.dat"
	err := full.Save(path)
	st, _ := os.Stat(path)
	var sz int64 = -1
	if st != nil {
		sz = st.Size()
	}
	t.Logf("IPv4 filled: new=%d tried=%d total=%d Save err=%v size=%d cap=%d", full.NewLen(), full.TriedLen(), full.Len(), err, sz, MaxPeersFileBytes)
}
