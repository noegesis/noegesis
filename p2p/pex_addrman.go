package p2p

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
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
	//                  outbound handshake succeeds (MarkGood), using test-before-evict
	//                  on slot collision so live honest tried peers are never evicted.
	PEXNewBucketCount           = 1024
	PEXTriedBucketCount         = 256
	PEXBucketSize               = 64
	PEXNewBucketsPerSourceGroup = 64
	PEXTriedBucketsPerGroup     = 8

	// PEXMaxTriedCollisions caps pending test-before-evict collision candidates
	// (matching Bitcoin Core ADDRMAN_SET_TRIED_COLLISION_SIZE).
	PEXMaxTriedCollisions = 64

	// Bitcoin Core CAddrInfo::IsTerrible staleness and failure thresholds.
	PEXMaxHorizonSec     int64 = 30 * 24 * 3600 // 30 days since last seen
	PEXMaxRetries              = 3              // never succeeded and >= 3 failed attempts
	PEXMinFailSec        int64 = 7 * 24 * 3600  // 7 days since last success
	PEXMaxFailures             = 10             // >= 10 failed attempts over >= 7 days
	PEXRecentTryGraceSec int64 = 60             // never evict an address tried in the last 60s

	peersFileFormatVersion uint32 = 1
)

var (
	// ErrPEXEntropyUnavailable is returned when OS CSPRNG fails to generate nKey.
	ErrPEXEntropyUnavailable = errors.New("p2p: failed to read CSPRNG entropy for addrman nKey")
	// ErrPeersFileCorrupt is returned when peers.dat has an invalid format, nKey, or entry.
	ErrPeersFileCorrupt = errors.New("p2p: corrupt peers.dat addrman file")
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

// pexAddrBook implements Bitcoin Core's two-table (new + tried) addrman with
// CSPRNG secret key nKey (persisted in peers.dat), IP-only PEX admission,
// test-before-evict on tried slot collisions, and 50/50 randomized Select().
type pexAddrBook struct {
	key             [32]byte
	tried           [PEXTriedBucketCount][PEXBucketSize]*pexAddrEntry
	newTbl          [PEXNewBucketCount][PEXBucketSize]*pexAddrEntry
	entries         map[string]*pexAddrEntry
	triedList       []string
	newList         []string
	triedIdx        map[string]int
	newIdx          map[string]int
	triedCollisions []string
	triedCollSet    map[string]bool
	triedCount      int
	newCount        int
	nowFunc         func() int64
	randReader      io.Reader
}

func newPEXAddrBookWithReader(r io.Reader) (*pexAddrBook, error) {
	if r == nil {
		return nil, ErrPEXEntropyUnavailable
	}
	var key [32]byte
	if _, err := io.ReadFull(r, key[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPEXEntropyUnavailable, err)
	}
	return &pexAddrBook{
		key:          key,
		entries:      make(map[string]*pexAddrEntry, MaxKnownPeers),
		triedIdx:     make(map[string]int, MaxKnownPeers),
		newIdx:       make(map[string]int, MaxKnownPeers),
		triedCollSet: make(map[string]bool, PEXMaxTriedCollisions),
		nowFunc:      func() int64 { return time.Now().Unix() },
		randReader:   rand.Reader,
	}, nil
}

func newPEXAddrBook(_ string) *pexAddrBook {
	book, err := newPEXAddrBookWithReader(rand.Reader)
	if err != nil {
		panic(err)
	}
	return book
}

func (b *pexAddrBook) nowUnix() int64 {
	if b != nil && b.nowFunc != nil {
		return b.nowFunc()
	}
	return time.Now().Unix()
}

func (b *pexAddrBook) randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	r := b.randReader
	if r == nil {
		r = rand.Reader
	}
	v, err := rand.Int(r, big.NewInt(int64(n)))
	if err != nil {
		panic(fmt.Errorf("%w: %v", ErrPEXEntropyUnavailable, err))
	}
	return int(v.Int64())
}

// pexNetGroup normalizes an IP:port or IP string into a Bitcoin addrman-style
// network group:
//   - IPv4 (non-loopback): /16 prefix ("ipv4:A.B.0.0/16")
//   - IPv6 (non-loopback): /32 prefix ("ipv6:AAAA:BBBB::/32")
//   - Loopback IP: exact ip:port so distinct local test peers remain distinct sources
//     while each individual local peer is still strictly capped to PEXNewBucketsPerSourceGroup.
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
		return "invalid-non-ip"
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

func (b *pexAddrBook) addToNewList(addr string) {
	if _, ok := b.newIdx[addr]; ok {
		return
	}
	b.newIdx[addr] = len(b.newList)
	b.newList = append(b.newList, addr)
}

func (b *pexAddrBook) removeFromNewList(addr string) {
	idx, ok := b.newIdx[addr]
	if !ok {
		return
	}
	last := len(b.newList) - 1
	if idx != last {
		moved := b.newList[last]
		b.newList[idx] = moved
		b.newIdx[moved] = idx
	}
	b.newList = b.newList[:last]
	delete(b.newIdx, addr)
}

func (b *pexAddrBook) addToTriedList(addr string) {
	if _, ok := b.triedIdx[addr]; ok {
		return
	}
	b.triedIdx[addr] = len(b.triedList)
	b.triedList = append(b.triedList, addr)
}

func (b *pexAddrBook) removeFromTriedList(addr string) {
	idx, ok := b.triedIdx[addr]
	if !ok {
		return
	}
	last := len(b.triedList) - 1
	if idx != last {
		moved := b.triedList[last]
		b.triedList[idx] = moved
		b.triedIdx[moved] = idx
	}
	b.triedList = b.triedList[:last]
	delete(b.triedIdx, addr)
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

// Add inserts an unverified IP-literal address learned from sourceGroup into
// the `new` table ONLY (never touching `tried`). Hostnames are strictly
// rejected. If the deterministic (bucket, pos) slot is already occupied by a
// non-terrible entry, Add refuses to evict it and returns false.
func (b *pexAddrBook) Add(addr, sourceGroup string) bool {
	if b == nil {
		return false
	}
	norm, ok := ValidatePeerAddr(addr)
	if !ok {
		return false
	}
	addr = norm
	if b.entries == nil {
		b.entries = make(map[string]*pexAddrEntry, MaxKnownPeers)
		b.triedIdx = make(map[string]int, MaxKnownPeers)
		b.newIdx = make(map[string]int, MaxKnownPeers)
		b.triedCollSet = make(map[string]bool, PEXMaxTriedCollisions)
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
		b.removeFromNewList(occupant.addr)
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
	b.addToNewList(addr)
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
	norm, ok := ValidatePeerAddr(addr)
	if !ok {
		return
	}
	e, ok := b.entries[norm]
	if !ok {
		return
	}
	e.attempts++
	e.lastTryUnix = b.nowUnix()
}

// MarkGood promotes a verified IP-literal outbound peer into the `tried` table
// (256 x 64, 8 buckets per /16 group). Following Bitcoin Core test-before-evict
// (CAddrMan::Good / m_tried_collisions), if the target tried slot is already
// occupied by a different address, MarkGood does NOT unconditionally evict the
// occupant; instead it queues the candidate for a reachability probe against
// the current occupant via PopTriedCollision / ResolveTriedCollision.
func (b *pexAddrBook) MarkGood(addr string) bool {
	if b == nil {
		return false
	}
	norm, ok := ValidatePeerAddr(addr)
	if !ok {
		return false
	}
	addr = norm
	if b.entries == nil {
		b.entries = make(map[string]*pexAddrEntry, MaxKnownPeers)
		b.triedIdx = make(map[string]int, MaxKnownPeers)
		b.newIdx = make(map[string]int, MaxKnownPeers)
		b.triedCollSet = make(map[string]bool, PEXMaxTriedCollisions)
	}
	now := b.nowUnix()
	e, ok := b.entries[addr]
	if !ok {
		b.Add(addr, pexNetGroup(addr))
		e, ok = b.entries[addr]
		if !ok {
			// New slot was occupied by a non-terrible entry; still allow
			// direct promotion into an empty tried slot.
			e = &pexAddrEntry{
				addr:         addr,
				sourceGroup:  pexNetGroup(addr),
				inTried:      false,
				bucket:       -1,
				pos:          -1,
				lastSeenUnix: now,
			}
		}
	}
	e.lastSuccessUnix = now
	if now > e.lastSeenUnix {
		e.lastSeenUnix = now
	}
	e.attempts = 0
	if e.inTried {
		return false
	}

	tb := b.triedBucket(addr)
	tp := b.bucketPosition(false, tb, addr)
	if occupant := b.tried[tb][tp]; occupant != nil && occupant != e {
		// Bitcoin Core test-before-evict: NEVER evict an existing tried peer
		// without probing it first. Record candidate for collision resolution.
		if !b.triedCollSet[addr] && len(b.triedCollisions) < PEXMaxTriedCollisions {
			if _, inMap := b.entries[addr]; inMap {
				b.triedCollSet[addr] = true
				b.triedCollisions = append(b.triedCollisions, addr)
			}
		}
		return false
	}

	// Target tried slot is empty: remove from `new` (if present) and insert into `tried`.
	if e.bucket >= 0 && e.pos >= 0 && b.newTbl[e.bucket][e.pos] == e {
		b.newTbl[e.bucket][e.pos] = nil
		b.removeFromNewList(e.addr)
		b.newCount--
	}
	b.entries[addr] = e
	e.inTried = true
	e.bucket = tb
	e.pos = tp
	b.tried[tb][tp] = e
	b.addToTriedList(addr)
	b.triedCount++
	return true
}

// PopTriedCollision pops one pending tried-table collision (candidate, occupant)
// for asynchronous test-before-evict probing.
func (b *pexAddrBook) PopTriedCollision() (candidate string, occupant string, ok bool) {
	if b == nil {
		return "", "", false
	}
	for len(b.triedCollisions) > 0 {
		cand := b.triedCollisions[0]
		b.triedCollisions = b.triedCollisions[1:]
		delete(b.triedCollSet, cand)
		e, exists := b.entries[cand]
		if !exists || e.inTried {
			continue
		}
		tb := b.triedBucket(cand)
		tp := b.bucketPosition(false, tb, cand)
		occ := b.tried[tb][tp]
		if occ == nil {
			// Slot became free in the meantime: promote immediately.
			b.MarkGood(cand)
			continue
		}
		return cand, occ.addr, true
	}
	return "", "", false
}

// ResolveTriedCollision applies the outcome of probing the current tried
// occupant in a test-before-evict collision:
//   - If occupantAlive == true: refresh occupant's lastSuccessUnix and KEEP it
//     in `tried` (candidate stays in `new`, returns false).
//   - If occupantAlive == false: demote the unreachable occupant to `new` (if
//     its `new` slot is free or terrible; otherwise drop) and promote candidate
//     into `tried` (returns true).
func (b *pexAddrBook) ResolveTriedCollision(candidate string, occupantAlive bool) bool {
	if b == nil {
		return false
	}
	norm, ok := ValidatePeerAddr(candidate)
	if !ok {
		return false
	}
	e, exists := b.entries[norm]
	if !exists || e.inTried {
		return false
	}
	now := b.nowUnix()
	tb := b.triedBucket(norm)
	tp := b.bucketPosition(false, tb, norm)
	occ := b.tried[tb][tp]
	if occ == nil {
		return b.MarkGood(norm)
	}
	if occupantAlive {
		occ.lastSuccessUnix = now
		occ.lastSeenUnix = now
		occ.attempts = 0
		return false
	}

	// Occupant failed liveness probe: demote occupant from tried -> new (or drop).
	b.tried[tb][tp] = nil
	b.removeFromTriedList(occ.addr)
	b.triedCount--
	occ.inTried = false
	nb := b.newBucket(occ.addr, occ.sourceGroup)
	np := b.bucketPosition(true, nb, occ.addr)
	newOcc := b.newTbl[nb][np]
	if newOcc == nil || isTerribleEntry(newOcc, now) {
		if newOcc != nil {
			delete(b.entries, newOcc.addr)
			b.removeFromNewList(newOcc.addr)
			b.newCount--
		}
		occ.bucket = nb
		occ.pos = np
		b.newTbl[nb][np] = occ
		b.addToNewList(occ.addr)
		b.newCount++
	} else {
		delete(b.entries, occ.addr)
	}

	// Promote candidate into the now-vacant tried slot.
	if e.bucket >= 0 && e.pos >= 0 && b.newTbl[e.bucket][e.pos] == e {
		b.newTbl[e.bucket][e.pos] = nil
		b.removeFromNewList(e.addr)
		b.newCount--
	}
	e.inTried = true
	e.bucket = tb
	e.pos = tp
	e.lastSuccessUnix = now
	b.tried[tb][tp] = e
	b.addToTriedList(e.addr)
	b.triedCount++
	return true
}

// PendingTriedCollisions returns the number of queued test-before-evict collisions.
func (b *pexAddrBook) PendingTriedCollisions() int {
	if b == nil {
		return 0
	}
	return len(b.triedCollisions)
}

func (b *pexAddrBook) selectFromList(list []string, exclude map[string]bool) (string, bool) {
	n := len(list)
	if n == 0 {
		return "", false
	}
	// Fast random probe attempts first, then randomized linear fallback.
	for attempt := 0; attempt < 8; attempt++ {
		cand := list[b.randIntn(n)]
		if exclude == nil || !exclude[cand] {
			return cand, true
		}
	}
	start := b.randIntn(n)
	for i := 0; i < n; i++ {
		cand := list[(start+i)%n]
		if exclude == nil || !exclude[cand] {
			return cand, true
		}
	}
	return "", false
}

// Select chooses a random peer address following Bitcoin Core addrman's 50/50
// tried/new selection probability (falling back to the other table when the
// chosen table has no unexcluded entries). Never uses lexicographic order.
func (b *pexAddrBook) Select(exclude map[string]bool) (string, bool) {
	if b == nil || len(b.entries) == 0 {
		return "", false
	}
	pickTried := b.randIntn(2) == 0
	if pickTried {
		if a, ok := b.selectFromList(b.triedList, exclude); ok {
			return a, true
		}
		return b.selectFromList(b.newList, exclude)
	}
	if a, ok := b.selectFromList(b.newList, exclude); ok {
		return a, true
	}
	return b.selectFromList(b.triedList, exclude)
}

// SelectMany draws up to limit distinct addresses using randomized 50/50
// tried/new Select() (preserving random order without lexicographic sorting).
func (b *pexAddrBook) SelectMany(limit int, exclude map[string]bool) []string {
	if b == nil || limit <= 0 || len(b.entries) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(exclude)+limit)
	for k, v := range exclude {
		if v {
			seen[k] = true
		}
	}
	out := make([]string, 0, limit)
	for len(out) < limit {
		a, ok := b.Select(seen)
		if !ok {
			break
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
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

// Reset clears both `tried` and `new` tables (retaining nKey).
func (b *pexAddrBook) Reset() {
	if b == nil {
		return
	}
	b.tried = [PEXTriedBucketCount][PEXBucketSize]*pexAddrEntry{}
	b.newTbl = [PEXNewBucketCount][PEXBucketSize]*pexAddrEntry{}
	b.entries = make(map[string]*pexAddrEntry, MaxKnownPeers)
	b.triedList = nil
	b.newList = nil
	b.triedIdx = make(map[string]int, MaxKnownPeers)
	b.newIdx = make(map[string]int, MaxKnownPeers)
	b.triedCollisions = nil
	b.triedCollSet = make(map[string]bool, PEXMaxTriedCollisions)
	b.triedCount = 0
	b.newCount = 0
}

// All returns all stored addresses (`tried` + `new`) in sorted order for
// diagnostic / API status display only (NEVER for dial candidate ordering).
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

// ShareAddrs selects up to limit addresses for a MsgPeers response using
// randomized selection while reserving >= 50% quota for `tried` addresses so
// new-table flooding can never drown out verified honest peers in PEX gossip.
func (b *pexAddrBook) ShareAddrs(excludeSelf, excludeRequester string, limit int) []string {
	if b == nil || limit <= 0 || len(b.entries) == 0 {
		return nil
	}
	exclude := make(map[string]bool, limit+2)
	if excludeSelf != "" {
		exclude[excludeSelf] = true
	}
	if excludeRequester != "" {
		exclude[excludeRequester] = true
	}
	out := make([]string, 0, limit)

	triedQuota := (limit + 1) / 2
	if b.newCount == 0 {
		triedQuota = limit
	}
	for len(out) < triedQuota {
		a, ok := b.selectFromList(b.triedList, exclude)
		if !ok {
			break
		}
		exclude[a] = true
		out = append(out, a)
	}
	for len(out) < limit {
		a, ok := b.selectFromList(b.newList, exclude)
		if !ok {
			break
		}
		exclude[a] = true
		out = append(out, a)
	}
	for len(out) < limit {
		a, ok := b.selectFromList(b.triedList, exclude)
		if !ok {
			break
		}
		exclude[a] = true
		out = append(out, a)
	}
	return out
}

type persistedAddrEntry struct {
	Addr            string `json:"addr"`
	SourceGroup     string `json:"source_group"`
	InTried         bool   `json:"in_tried"`
	LastSeenUnix    int64  `json:"last_seen_unix"`
	LastTryUnix     int64  `json:"last_try_unix"`
	LastSuccessUnix int64  `json:"last_success_unix"`
	Attempts        int    `json:"attempts"`
}

type persistedAddrBook struct {
	Version uint32               `json:"version"`
	KeyHex  string               `json:"nkey_hex"`
	Entries []persistedAddrEntry `json:"entries"`
}

// Save atomically persists the addrman table AND its secret 32-byte nKey to
// path (e.g. <DataDir>/peers.dat) using temp + fsync + rename + dir fsync
// with mode 0600 so nKey stays constant across restarts (preventing restart
// bucket-reshuffling eclipse attacks).
func (b *pexAddrBook) Save(path string) error {
	if b == nil || path == "" {
		return nil
	}
	addrs := b.All()
	entries := make([]persistedAddrEntry, 0, len(addrs))
	for _, a := range addrs {
		e := b.entries[a]
		entries = append(entries, persistedAddrEntry{
			Addr:            e.addr,
			SourceGroup:     e.sourceGroup,
			InTried:         e.inTried,
			LastSeenUnix:    e.lastSeenUnix,
			LastTryUnix:     e.lastTryUnix,
			LastSuccessUnix: e.lastSuccessUnix,
			Attempts:        e.attempts,
		})
	}
	doc := persistedAddrBook{
		Version: peersFileFormatVersion,
		KeyHex:  hex.EncodeToString(b.key[:]),
		Entries: entries,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("p2p: marshal peers.dat: %w", err)
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("p2p: mkdir peers.dat dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".peers.dat.*.tmp")
	if err != nil {
		return fmt.Errorf("p2p: create temp peers.dat: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("p2p: chmod temp peers.dat: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("p2p: write temp peers.dat: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("p2p: fsync temp peers.dat: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("p2p: close temp peers.dat: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("p2p: rename peers.dat: %w", err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Load restores nKey and all tried/new entries from path (peers.dat).
func (b *pexAddrBook) Load(path string) error {
	if b == nil || path == "" {
		return ErrPeersFileCorrupt
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc persistedAddrBook
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%w: %v", ErrPeersFileCorrupt, err)
	}
	if doc.Version != peersFileFormatVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrPeersFileCorrupt, doc.Version)
	}
	keyBytes, err := hex.DecodeString(doc.KeyHex)
	if err != nil || len(keyBytes) != 32 {
		return fmt.Errorf("%w: invalid nkey_hex", ErrPeersFileCorrupt)
	}

	b.Reset()
	copy(b.key[:], keyBytes)

	for _, pe := range doc.Entries {
		norm, ok := ValidatePeerAddr(pe.Addr)
		if !ok {
			continue // skip invalid or hostname entries
		}
		if _, dup := b.entries[norm]; dup {
			continue
		}
		srcGroup := pe.SourceGroup
		if srcGroup == "" {
			srcGroup = pexNetGroup(norm)
		}
		e := &pexAddrEntry{
			addr:            norm,
			sourceGroup:     srcGroup,
			inTried:         pe.InTried,
			lastSeenUnix:    pe.LastSeenUnix,
			lastTryUnix:     pe.LastTryUnix,
			lastSuccessUnix: pe.LastSuccessUnix,
			attempts:        pe.Attempts,
		}
		if pe.InTried {
			tb := b.triedBucket(norm)
			tp := b.bucketPosition(false, tb, norm)
			if b.tried[tb][tp] != nil {
				continue
			}
			e.bucket = tb
			e.pos = tp
			b.tried[tb][tp] = e
			b.entries[norm] = e
			b.addToTriedList(norm)
			b.triedCount++
		} else {
			nb := b.newBucket(norm, srcGroup)
			np := b.bucketPosition(true, nb, norm)
			if b.newTbl[nb][np] != nil {
				continue
			}
			e.bucket = nb
			e.pos = np
			b.newTbl[nb][np] = e
			b.entries[norm] = e
			b.addToNewList(norm)
			b.newCount++
		}
	}
	return nil
}

// SetPeersFilePath configures persistent addrman storage (e.g. <DataDir>/peers.dat),
// loading both the secret 32-byte nKey and tried/new entries if the file exists,
// or creating it immediately with the node's CSPRNG nKey so bucket assignments
// remain stable across restarts.
func (p *PeerNode) SetPeersFilePath(path string) error {
	if p == nil || path == "" {
		return nil
	}
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	p.peersFilePath = path
	if err := p.addrBook.Load(path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return p.addrBook.Save(path)
	}
	return nil
}

// SavePeers persists the current addrman (including nKey) to peersFilePath if configured.
func (p *PeerNode) SavePeers() error {
	if p == nil {
		return nil
	}
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	if p.peersFilePath == "" {
		return nil
	}
	return p.addrBook.Save(p.peersFilePath)
}
