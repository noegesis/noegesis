package p2p

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// Bitcoin Core addrman two-table eclipse-resistance parameters
	// (Heilman et al. 2015, "Eclipse Attacks on Bitcoin's Peer-to-Peer Network"):
	//   - new table:   1024 buckets x 64 slots; each source /16 (IPv4) or /32 (IPv6)
	//                  maps into at most 64 buckets; evicts ONLY IsTerrible entries.
	//   - tried table: 256 buckets x 64 slots; each address /16 (IPv4) or /32 (IPv6)
	//                  maps into at most 8 buckets; populated ONLY after a real
	//                  outbound handshake succeeds (MarkGood), completely isolated
	//                  from new-table floods.
	PEXNewBucketCount           = 1024
	PEXTriedBucketCount         = 256
	PEXBucketSize               = 64
	PEXNewBucketsPerSourceGroup = 64
	PEXTriedBucketsPerGroup     = 8

	// Bitcoin Core CAddrInfo::IsTerrible staleness and failure thresholds.
	PEXMaxHorizonSec     int64 = 30 * 24 * 3600 // 30 days since last seen
	PEXMaxRetries              = 3              // never succeeded and >= 3 failed attempts
	PEXMinFailSec        int64 = 7 * 24 * 3600  // 7 days since last success
	PEXMaxFailures             = 10             // >= 10 failed attempts over >= 7 days
	PEXRecentTryGraceSec int64 = 60             // never evict an address tried in the last 60s
)

type pexAddrEntry struct {
	addr            string
	sourceGroup     string
	inTried         bool
	bucket          int
	pos             int
	lastSeenUnix    int64
	lastTryUnix     int64
	lastSuccessUnix int64
	attempts        int
}

// pexAddrBook implements Bitcoin Core's two-table (new + tried) addrman.
// Unverified addresses learned from PEX or inbound Hello enter the `new` table
// (1024 x 64, 64 buckets per source group) where healthy non-terrible entries
// are never evicted by incoming floods. Successfully connected outbound peers
// promote via MarkGood into the completely separate `tried` table (256 x 64,
// 8 buckets per address group), immune to new-table flooding even by attackers
// controlling dozens of /16 source subnets.
type pexAddrBook struct {
	key        [32]byte
	tried      [PEXTriedBucketCount][PEXBucketSize]*pexAddrEntry
	newTbl     [PEXNewBucketCount][PEXBucketSize]*pexAddrEntry
	entries    map[string]*pexAddrEntry
	triedCount int
	newCount   int
	nowFunc    func() int64
}

func newPEXAddrBook(nodeID string) *pexAddrBook {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		key = ncrypto.DomainHash("noegesis/v0/pex-key-fallback", []byte(nodeID))
	}
	return &pexAddrBook{
		key:     key,
		entries: make(map[string]*pexAddrEntry, MaxKnownPeers),
		nowFunc: func() int64 { return time.Now().Unix() },
	}
}

func (b *pexAddrBook) nowUnix() int64 {
	if b != nil && b.nowFunc != nil {
		return b.nowFunc()
	}
	return time.Now().Unix()
}

// pexNetGroup normalizes a host:port or IP string into a Bitcoin addrman-style
// network group:
//   - IPv4 (non-loopback): /16 prefix ("ipv4:A.B.0.0/16")
//   - IPv6 (non-loopback): /32 prefix ("ipv6:AAAA:BBBB::/32")
//   - Loopback IP: exact host:port so distinct local test peers remain distinct sources
//     while each individual local peer is still strictly capped to PEXNewBucketsPerSourceGroup.
//   - Hostname: lowercased host string.
func pexNetGroup(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "unknown"
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "host:" + strings.ToLower(host)
	}
	if ip.IsLoopback() {
		return "loopback:" + raw
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("ipv4:%d.%d.0.0/16", ip4[0], ip4[1])
	}
	ip16 := ip.To16()
	return fmt.Sprintf("ipv6:%02x%02x:%02x%02x::/32", ip16[0], ip16[1], ip16[2], ip16[3])
}

func (b *pexAddrBook) newBucket(addr, sourceGroup string) int {
	addrGroup := pexNetGroup(addr)
	h1 := ncrypto.DomainHashFields("noegesis/v0/addrman/new-group", b.key[:], []byte(addrGroup), []byte(sourceGroup))
	subBucket := binary.BigEndian.Uint64(h1[:8]) % PEXNewBucketsPerSourceGroup
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], subBucket)
	h2 := ncrypto.DomainHashFields("noegesis/v0/addrman/new-bucket", b.key[:], []byte(sourceGroup), sb[:])
	return int(binary.BigEndian.Uint64(h2[:8]) % PEXNewBucketCount)
}

func (b *pexAddrBook) triedBucket(addr string) int {
	addrGroup := pexNetGroup(addr)
	h1 := ncrypto.DomainHashFields("noegesis/v0/addrman/tried-group", b.key[:], []byte(addr))
	subBucket := binary.BigEndian.Uint64(h1[:8]) % PEXTriedBucketsPerGroup
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], subBucket)
	h2 := ncrypto.DomainHashFields("noegesis/v0/addrman/tried-bucket", b.key[:], []byte(addrGroup), sb[:])
	return int(binary.BigEndian.Uint64(h2[:8]) % PEXTriedBucketCount)
}

func (b *pexAddrBook) bucketPosition(isNew bool, bucket int, addr string) int {
	tag := byte(0)
	if isNew {
		tag = 1
	}
	var bb [4]byte
	binary.BigEndian.PutUint32(bb[:], uint32(bucket))
	h := ncrypto.DomainHashFields("noegesis/v0/addrman/pos", b.key[:], []byte{tag}, bb[:], []byte(addr))
	return int(binary.BigEndian.Uint64(h[:8]) % PEXBucketSize)
}

func isTerribleEntry(e *pexAddrEntry, now int64) bool {
	if e == nil {
		return true
	}
	// Never evict an entry tried in the last minute.
	if e.lastTryUnix > 0 && now-e.lastTryUnix < PEXRecentTryGraceSec {
		return false
	}
	// Too old (> 30 days since last seen).
	if e.lastSeenUnix == 0 || now-e.lastSeenUnix > PEXMaxHorizonSec {
		return true
	}
	// Never succeeded and failed >= 3 times.
	if e.lastSuccessUnix == 0 && e.attempts >= PEXMaxRetries {
		return true
	}
	// Failed >= 10 times over >= 7 days since last success.
	if e.lastSuccessUnix > 0 && now-e.lastSuccessUnix > PEXMinFailSec && e.attempts >= PEXMaxFailures {
		return true
	}
	return false
}

// Add inserts an unverified address learned from sourceGroup into the `new`
// table ONLY (never touching `tried`). If the deterministic (bucket, pos) slot
// is already occupied by a non-terrible entry, Add refuses to evict it and
// returns false. Only IsTerrible entries may be evicted in the `new` table.
func (b *pexAddrBook) Add(addr, sourceGroup string) bool {
	if b == nil || addr == "" {
		return false
	}
	if b.entries == nil {
		b.entries = make(map[string]*pexAddrEntry, MaxKnownPeers)
	}
	now := b.nowUnix()
	if existing, ok := b.entries[addr]; ok {
		if now > existing.lastSeenUnix {
			existing.lastSeenUnix = now
		}
		return false
	}
	if sourceGroup == "" {
		sourceGroup = "unknown"
	}
	bucket := b.newBucket(addr, sourceGroup)
	pos := b.bucketPosition(true, bucket, addr)
	if occupant := b.newTbl[bucket][pos]; occupant != nil {
		if !isTerribleEntry(occupant, now) {
			return false
		}
		delete(b.entries, occupant.addr)
		b.newTbl[bucket][pos] = nil
		b.newCount--
	}
	e := &pexAddrEntry{
		addr:         addr,
		sourceGroup:  sourceGroup,
		inTried:      false,
		bucket:       bucket,
		pos:          pos,
		lastSeenUnix: now,
	}
	b.newTbl[bucket][pos] = e
	b.entries[addr] = e
	b.newCount++
	return true
}

// MarkAttempt records an outbound dial attempt against addr so persistently
// unreachable entries eventually satisfy IsTerrible and become eligible for
// replacement in the `new` table.
func (b *pexAddrBook) MarkAttempt(addr string) {
	if b == nil || addr == "" || b.entries == nil {
		return
	}
	e, ok := b.entries[addr]
	if !ok {
		return
	}
	e.attempts++
	e.lastTryUnix = b.nowUnix()
}

// MarkGood promotes a peer address that completed a verified outbound handshake
// into the `tried` table (256 x 64, 8 buckets per /16 group). Addresses in
// `tried` are completely isolated from `new`-table floods.
func (b *pexAddrBook) MarkGood(addr string) bool {
	if b == nil || addr == "" {
		return false
	}
	if b.entries == nil {
		b.entries = make(map[string]*pexAddrEntry, MaxKnownPeers)
	}
	now := b.nowUnix()
	e, ok := b.entries[addr]
	if !ok {
		e = &pexAddrEntry{
			addr:         addr,
			sourceGroup:  pexNetGroup(addr),
			inTried:      false,
			bucket:       -1,
			pos:          -1,
			lastSeenUnix: now,
		}
		b.entries[addr] = e
	}
	e.lastSuccessUnix = now
	if now > e.lastSeenUnix {
		e.lastSeenUnix = now
	}
	e.attempts = 0
	if e.inTried {
		return false
	}

	// Remove from `new` table if currently stored there.
	if e.bucket >= 0 && e.pos >= 0 && b.newTbl[e.bucket][e.pos] == e {
		b.newTbl[e.bucket][e.pos] = nil
		b.newCount--
	}

	tb := b.triedBucket(addr)
	tp := b.bucketPosition(false, tb, addr)
	if evicted := b.tried[tb][tp]; evicted != nil && evicted != e {
		// Bitcoin Core MakeTried: demote collided tried occupant back to `new`
		// if its `new` slot is free or terrible; otherwise drop it cleanly.
		b.tried[tb][tp] = nil
		b.triedCount--
		evicted.inTried = false
		nb := b.newBucket(evicted.addr, evicted.sourceGroup)
		np := b.bucketPosition(true, nb, evicted.addr)
		occ := b.newTbl[nb][np]
		if occ == nil || isTerribleEntry(occ, now) {
			if occ != nil {
				delete(b.entries, occ.addr)
				b.newCount--
			}
			evicted.bucket = nb
			evicted.pos = np
			b.newTbl[nb][np] = evicted
			b.newCount++
		} else {
			delete(b.entries, evicted.addr)
		}
	}

	e.inTried = true
	e.bucket = tb
	e.pos = tp
	b.tried[tb][tp] = e
	b.triedCount++
	return true
}

// Has reports whether addr is currently present in either `tried` or `new`.
func (b *pexAddrBook) Has(addr string) bool {
	if b == nil {
		return false
	}
	_, ok := b.entries[addr]
	return ok
}

// HasTried reports whether addr is stored in the verified `tried` table.
func (b *pexAddrBook) HasTried(addr string) bool {
	if b == nil {
		return false
	}
	e, ok := b.entries[addr]
	return ok && e.inTried
}

// HasNew reports whether addr is stored in the unverified `new` table.
func (b *pexAddrBook) HasNew(addr string) bool {
	if b == nil {
		return false
	}
	e, ok := b.entries[addr]
	return ok && !e.inTried
}

// Len returns the total number of addresses across `tried` and `new`.
func (b *pexAddrBook) Len() int {
	if b == nil {
		return 0
	}
	return len(b.entries)
}

// TriedLen returns the number of verified addresses in the `tried` table.
func (b *pexAddrBook) TriedLen() int {
	if b == nil {
		return 0
	}
	return b.triedCount
}

// NewLen returns the number of unverified addresses in the `new` table.
func (b *pexAddrBook) NewLen() int {
	if b == nil {
		return 0
	}
	return b.newCount
}

// Reset clears both `tried` and `new` tables.
func (b *pexAddrBook) Reset() {
	if b == nil {
		return
	}
	b.tried = [PEXTriedBucketCount][PEXBucketSize]*pexAddrEntry{}
	b.newTbl = [PEXNewBucketCount][PEXBucketSize]*pexAddrEntry{}
	b.entries = make(map[string]*pexAddrEntry, MaxKnownPeers)
	b.triedCount = 0
	b.newCount = 0
}

// All returns all stored addresses (`tried` + `new`) in sorted canonical order.
func (b *pexAddrBook) All() []string {
	if b == nil || len(b.entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(b.entries))
	for a := range b.entries {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// ShareAddrs selects up to limit addresses for a MsgPeers response, reserving
// priority for `tried` addresses (round-robin across tried buckets) so new-table
// flooding can never drown out verified honest peers in PEX gossip.
func (b *pexAddrBook) ShareAddrs(excludeSelf, excludeRequester string, limit int) []string {
	if b == nil || limit <= 0 || len(b.entries) == 0 {
		return nil
	}
	out := make([]string, 0, limit)
	seen := make(map[string]bool, limit)

	// Phase 1: round-robin across `tried` buckets (up to half of limit first,
	// or up to full limit if `new` is empty).
	triedQuota := (limit + 1) / 2
	if b.newCount == 0 {
		triedQuota = limit
	}
	for pos := 0; pos < PEXBucketSize && len(out) < triedQuota; pos++ {
		for bi := 0; bi < PEXTriedBucketCount && len(out) < triedQuota; bi++ {
			e := b.tried[bi][pos]
			if e == nil || e.addr == excludeSelf || e.addr == excludeRequester || seen[e.addr] {
				continue
			}
			seen[e.addr] = true
			out = append(out, e.addr)
		}
	}

	// Phase 2: round-robin across `new` buckets to fill remaining slots.
	for pos := 0; pos < PEXBucketSize && len(out) < limit; pos++ {
		for bi := 0; bi < PEXNewBucketCount && len(out) < limit; bi++ {
			e := b.newTbl[bi][pos]
			if e == nil || e.addr == excludeSelf || e.addr == excludeRequester || seen[e.addr] {
				continue
			}
			seen[e.addr] = true
			out = append(out, e.addr)
		}
	}

	// Phase 3: if still below limit (e.g. sparse `new`), top up from remaining `tried`.
	for pos := 0; pos < PEXBucketSize && len(out) < limit; pos++ {
		for bi := 0; bi < PEXTriedBucketCount && len(out) < limit; bi++ {
			e := b.tried[bi][pos]
			if e == nil || e.addr == excludeSelf || e.addr == excludeRequester || seen[e.addr] {
				continue
			}
			seen[e.addr] = true
			out = append(out, e.addr)
		}
	}

	sort.Strings(out)
	return out
}
