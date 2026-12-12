package p2p

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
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

	// Bitcoin Core test-before-evict protection & probe window constants
	// (src/addrman_impl.h: ADDRMAN_REPLACEMENT_HOURS, ADDRMAN_TEST_WINDOW):
	//   - ADDRMAN_REPLACEMENT (4h): occupants with last_success < 4h are kept WITHOUT probing.
	//   - 60s grace: never evict an occupant within 60s of a probe attempt.
	//   - TEST_WINDOW (40m): SelectTriedCollision_ skips any occupant tried within the last
	//     40 minutes so recently-probed entries are NOT re-tested (Round-12 P1 #4).
	PEXReplacementSec     int64 = 4 * 3600 // 4h: occupant with last_success < 4h is kept WITHOUT probing
	PEXTriedTestGraceSec  int64 = 60       // 60s: failed probe confirms eviction once >= 60s elapsed
	PEXTriedTestWindowSec int64 = 40 * 60  // 40m: do NOT re-test entries tried within the last 40 minutes

	// Compact binary peers.dat persistence bounds & cadence (Bitcoin Core style,
	// Round-12 P1 #4):
	//   Header (44B): magic "NPX3" (4B) || version=3 (be32) || nKey (32B) || count (be32)
	//   Entry  (52B): ip16 (16B) || port (be16) || srcKind (1B) || srcPrefix (4B) ||
	//                 flags (1B) || lastSeen (be64) || lastTry (be64) || lastSuccess (be64) || attempts (be32)
	//   Trailer(32B): SHA256(SHA256(header || entries))
	// MaxPeersFileBytes is derived strictly from MaxPeersFileEntries (81,920) so a
	// completely full addrman (IPv4 or IPv6) ALWAYS fits and round-trips (~4.06 MiB).
	peersFileMagic                  = "NPX3"
	peersFileFormatVersion   uint32 = 3
	peersFileHeaderBytes     int64  = 4 + 4 + 32 + 4                     // 44 bytes
	peersFileEntryBytes      int64  = 16 + 2 + 1 + 4 + 1 + 8 + 8 + 8 + 4 // 52 bytes
	peersFileChecksumBytes   int64  = 32
	MaxPeersFileEntries             = PEXNewBucketCount*PEXBucketSize + PEXTriedBucketCount*PEXBucketSize
	MaxPeersFileBytes        int64  = peersFileHeaderBytes + int64(MaxPeersFileEntries)*peersFileEntryBytes + peersFileChecksumBytes
	DefaultPeersSaveInterval        = 15 * time.Minute
)

var (
	// ErrPEXEntropyUnavailable is returned when OS CSPRNG fails to generate nKey.
	ErrPEXEntropyUnavailable = errors.New("p2p: failed to read CSPRNG entropy for addrman nKey")
	// ErrPeersFileCorrupt is returned when peers.dat has an invalid format, checksum, nKey, or entry.
	ErrPeersFileCorrupt = errors.New("p2p: corrupt peers.dat addrman file")
	// ErrPeersFileTooLarge is returned when peers.dat exceeds MaxPeersFileBytes.
	ErrPeersFileTooLarge = errors.New("p2p: peers.dat exceeds max size")
	// ErrPeersFileInsecurePerms is returned when peers.dat is readable/writable by group or others on Unix.
	ErrPeersFileInsecurePerms = errors.New("p2p: peers.dat has insecure file permissions (require 0600)")
	// ErrPeersFileChecksum is returned when peers.dat fails Bitcoin SHA256d integrity verification.
	ErrPeersFileChecksum = errors.New("p2p: peers.dat sha256d checksum mismatch")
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
	probeFailed     bool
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
//   - Loopback IP: single collapsed "loopback" group (NEVER grouped by ip:port,
//     so 4096 loopback ports on one host remain strictly capped to
//     PEXTriedBucketsPerGroup = 8 tried buckets).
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
		return "loopback"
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
	e.probeFailed = false
	if e.inTried {
		return false
	}

	tb := b.triedBucket(addr)
	tp := b.bucketPosition(false, tb, addr)
	if occupant := b.tried[tb][tp]; occupant != nil && occupant != e {
		// Bitcoin Core ADDRMAN_REPLACEMENT (4h): an occupant that succeeded
		// within the last 4 hours is kept WITHOUT probing or queueing a collision.
		if occupant.lastSuccessUnix > 0 && now-occupant.lastSuccessUnix < PEXReplacementSec {
			return false
		}
		// Bitcoin Core 60s grace: never queue/re-probe an occupant tried in the last 60s.
		if occupant.lastTryUnix > 0 && now-occupant.lastTryUnix < PEXTriedTestGraceSec {
			return false
		}
		// Bitcoin Core test-before-evict: NEVER evict an existing tried peer
		// without a full P2P handshake probe + grace/window confirmation.
		// Keep at most one pending collision candidate per (tb, tp) tried slot so
		// flooding a single slot cannot starve PEXMaxTriedCollisions or race an
		// in-flight probe resolution for that slot.
		if !b.triedCollSet[addr] && len(b.triedCollisions) < PEXMaxTriedCollisions && !b.hasPendingCollisionForSlot(tb, tp) {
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

func (b *pexAddrBook) hasPendingCollisionForSlot(tb, tp int) bool {
	for _, c := range b.triedCollisions {
		cb := b.triedBucket(c)
		if cb == tb && b.bucketPosition(false, cb, c) == tp {
			return true
		}
	}
	return false
}

func (b *pexAddrBook) removeTriedCollision(cand string) {
	if !b.triedCollSet[cand] {
		return
	}
	delete(b.triedCollSet, cand)
	for i, c := range b.triedCollisions {
		if c == cand {
			b.triedCollisions = append(b.triedCollisions[:i], b.triedCollisions[i+1:]...)
			return
		}
	}
}

func (b *pexAddrBook) replaceTriedOccupant(tb, tp int, occ, cand *pexAddrEntry, now int64) {
	// Demote unreachable occupant from tried -> new (or drop if new slot healthy).
	b.tried[tb][tp] = nil
	b.removeFromTriedList(occ.addr)
	b.triedCount--
	occ.inTried = false
	occ.probeFailed = false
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
	if cand.bucket >= 0 && cand.pos >= 0 && b.newTbl[cand.bucket][cand.pos] == cand {
		b.newTbl[cand.bucket][cand.pos] = nil
		b.removeFromNewList(cand.addr)
		b.newCount--
	}
	cand.inTried = true
	cand.bucket = tb
	cand.pos = tp
	cand.lastSuccessUnix = now
	b.tried[tb][tp] = cand
	b.addToTriedList(cand.addr)
	b.triedCount++
}

// ResolveExpiredTriedCollisions mirrors Bitcoin Core CAddrManImpl::ResolveCollisions_:
// for every pending collision whose occupant last succeeded >= 4h ago and was
// probed without succeeding at least 60s ago (PEXTriedTestGraceSec), it demotes
// the unreachable occupant and promotes the candidate into `tried`.
// Occupants with last_success < 4h are dropped from the collision queue and kept;
// occupants probed < 60s ago wait out grace.
func (b *pexAddrBook) ResolveExpiredTriedCollisions() (promoted int) {
	if b == nil || len(b.triedCollisions) == 0 {
		return 0
	}
	now := b.nowUnix()
	remaining := b.triedCollisions[:0]
	for _, cand := range b.triedCollisions {
		e, exists := b.entries[cand]
		if !exists || e.inTried {
			delete(b.triedCollSet, cand)
			continue
		}
		tb := b.triedBucket(cand)
		tp := b.bucketPosition(false, tb, cand)
		occ := b.tried[tb][tp]
		if occ == nil {
			delete(b.triedCollSet, cand)
			if b.MarkGood(cand) {
				promoted++
			}
			continue
		}
		// Bitcoin Core ADDRMAN_REPLACEMENT (4h): fresh occupant wins without eviction.
		if occ.lastSuccessUnix > 0 && now-occ.lastSuccessUnix < PEXReplacementSec {
			delete(b.triedCollSet, cand)
			continue
		}
		if occ.probeFailed && occ.lastTryUnix > 0 && occ.lastSuccessUnix < occ.lastTryUnix {
			elapsed := now - occ.lastTryUnix
			if elapsed < PEXTriedTestGraceSec {
				// Still inside 60s grace window: wait before deciding.
				remaining = append(remaining, cand)
				continue
			}
			// Failed probe confirmed past 60s grace: evict occupant & promote candidate.
			delete(b.triedCollSet, cand)
			b.replaceTriedOccupant(tb, tp, occ, e, now)
			promoted++
			continue
		}
		remaining = append(remaining, cand)
	}
	b.triedCollisions = remaining
	return promoted
}

// PopTriedCollision resolves any expired failed probes first, then mirrors
// Bitcoin Core CAddrManImpl::SelectTriedCollision_: it pops one pending
// tried-table collision (candidate, occupant) eligible for a full P2P handshake
// probe — skipping occupants whose last_success < 4h (ADDRMAN_REPLACEMENT) AND
// skipping occupants already tried within the last 40 minutes (TEST_WINDOW,
// PEXTriedTestWindowSec) so recently-probed entries are NOT re-tested.
func (b *pexAddrBook) PopTriedCollision() (candidate string, occupant string, ok bool) {
	if b == nil {
		return "", "", false
	}
	b.ResolveExpiredTriedCollisions()
	now := b.nowUnix()
	for i := 0; i < len(b.triedCollisions); {
		cand := b.triedCollisions[i]
		e, exists := b.entries[cand]
		if !exists || e.inTried {
			b.triedCollisions = append(b.triedCollisions[:i], b.triedCollisions[i+1:]...)
			delete(b.triedCollSet, cand)
			continue
		}
		tb := b.triedBucket(cand)
		tp := b.bucketPosition(false, tb, cand)
		occ := b.tried[tb][tp]
		if occ == nil {
			b.triedCollisions = append(b.triedCollisions[:i], b.triedCollisions[i+1:]...)
			delete(b.triedCollSet, cand)
			b.MarkGood(cand)
			continue
		}
		if occ.lastSuccessUnix > 0 && now-occ.lastSuccessUnix < PEXReplacementSec {
			b.triedCollisions = append(b.triedCollisions[:i], b.triedCollisions[i+1:]...)
			delete(b.triedCollSet, cand)
			continue
		}
		// Bitcoin Core TEST_WINDOW (40m): do NOT re-test an occupant tried within
		// the last 40 minutes (Round-12 P1 #4).
		if occ.lastTryUnix > 0 && now-occ.lastTryUnix < PEXTriedTestWindowSec {
			i++
			continue
		}
		b.triedCollisions = append(b.triedCollisions[:i], b.triedCollisions[i+1:]...)
		delete(b.triedCollSet, cand)
		occ.lastTryUnix = now
		return cand, occ.addr, true
	}
	return "", "", false
}

// ResolveTriedCollision applies the outcome of a full P2P handshake probe
// against the current tried occupant in a test-before-evict collision:
//   - If occupant last_success < 4h (ADDRMAN_REPLACEMENT): always keep occupant.
//   - If occupantAlive == true: refresh occupant's lastSuccessUnix and KEEP it
//     in `tried` (candidate stays in `new`, returns false).
//   - If occupantAlive == false: enforce the 60s grace window
//     (PEXTriedTestGraceSec). Once >= 60s have elapsed since lastTryUnix, the
//     unreachable occupant is demoted to `new` (or dropped) and candidate is
//     promoted to `tried` (returns true). Otherwise candidate is re-queued so
//     ResolveExpiredTriedCollisions finalizes after 60s.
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
		b.removeTriedCollision(norm)
		return b.MarkGood(norm)
	}
	// Bitcoin Core ADDRMAN_REPLACEMENT (4h): never evict recently successful occupant.
	if occ.lastSuccessUnix > 0 && now-occ.lastSuccessUnix < PEXReplacementSec {
		b.removeTriedCollision(norm)
		return false
	}
	if occupantAlive {
		occ.lastSuccessUnix = now
		occ.lastSeenUnix = now
		occ.attempts = 0
		occ.probeFailed = false
		b.removeTriedCollision(norm)
		return false
	}

	occ.attempts++
	occ.probeFailed = true
	if occ.lastTryUnix == 0 {
		occ.lastTryUnix = now
	}
	elapsed := now - occ.lastTryUnix
	if elapsed < PEXTriedTestGraceSec {
		// Within 60s grace: do NOT evict yet; re-queue so ResolveExpiredTriedCollisions
		// finalizes eviction once >= 60s elapse.
		if !b.triedCollSet[norm] && len(b.triedCollisions) < PEXMaxTriedCollisions {
			b.triedCollSet[norm] = true
			b.triedCollisions = append(b.triedCollisions, norm)
		}
		return false
	}

	b.removeTriedCollision(norm)
	b.replaceTriedOccupant(tb, tp, occ, e, now)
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

const (
	peersSrcKindUnknown  byte = 0
	peersSrcKindIPv4_16  byte = 1
	peersSrcKindIPv6_32  byte = 2
	peersSrcKindLoopback byte = 3
)

func encodeSourceGroup(src string) (byte, [4]byte) {
	var p [4]byte
	if src == "loopback" {
		return peersSrcKindLoopback, p
	}
	if strings.HasPrefix(src, "ipv4:") && strings.HasSuffix(src, "/16") {
		ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(src, "ipv4:"), "/16"))
		if ip4 := ip.To4(); ip4 != nil {
			p[0], p[1] = ip4[0], ip4[1]
			return peersSrcKindIPv4_16, p
		}
	}
	if strings.HasPrefix(src, "ipv6:") && strings.HasSuffix(src, "/32") {
		ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(src, "ipv6:"), "/32"))
		if ip16 := ip.To16(); ip16 != nil {
			copy(p[:], ip16[:4])
			return peersSrcKindIPv6_32, p
		}
	}
	return peersSrcKindUnknown, p
}

func decodeSourceGroup(kind byte, p [4]byte, fallbackAddr string) string {
	switch kind {
	case peersSrcKindIPv4_16:
		return fmt.Sprintf("ipv4:%d.%d.0.0/16", p[0], p[1])
	case peersSrcKindIPv6_32:
		return fmt.Sprintf("ipv6:%02x%02x:%02x%02x::/32", p[0], p[1], p[2], p[3])
	case peersSrcKindLoopback:
		return "loopback"
	default:
		return pexNetGroup(fallbackAddr)
	}
}

func peersFileSHA256d(payload []byte) [32]byte {
	h1 := sha256.Sum256(payload)
	return sha256.Sum256(h1[:])
}

// MarshalBinary serializes the addrman table AND its secret 32-byte nKey into
// a compact fixed-size binary payload with a trailing 32-byte Bitcoin-style
// SHA256d checksum. Callers holding PeerNode.peersMu can call MarshalBinary
// under RLock, release the lock, and perform disk I/O via writePeersFileAtomic
// without blocking peer handling (Round-12 P1 #4).
func (b *pexAddrBook) MarshalBinary() ([]byte, error) {
	if b == nil {
		return nil, nil
	}
	addrs := b.All()
	// Pre-collect valid IP:port records so header count matches written entries exactly.
	type encEntry struct {
		ip16 [16]byte
		port uint16
		e    *pexAddrEntry
	}
	recs := make([]encEntry, 0, len(addrs))
	for _, a := range addrs {
		e := b.entries[a]
		if e == nil {
			continue
		}
		host, portStr, err := net.SplitHostPort(e.addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		ip16 := ip.To16()
		if ip16 == nil {
			continue
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum <= 0 || portNum > 65535 {
			continue
		}
		var ee encEntry
		copy(ee.ip16[:], ip16)
		ee.port = uint16(portNum)
		ee.e = e
		recs = append(recs, ee)
	}
	if len(recs) > MaxPeersFileEntries {
		return nil, fmt.Errorf("%w: entry count %d exceeds %d", ErrPeersFileTooLarge, len(recs), MaxPeersFileEntries)
	}
	payloadLen := peersFileHeaderBytes + int64(len(recs))*peersFileEntryBytes
	totalLen := payloadLen + peersFileChecksumBytes
	if totalLen > MaxPeersFileBytes {
		return nil, fmt.Errorf("%w: serialized size %d exceeds %d", ErrPeersFileTooLarge, totalLen, MaxPeersFileBytes)
	}
	raw := make([]byte, totalLen)
	copy(raw[0:4], peersFileMagic)
	binary.BigEndian.PutUint32(raw[4:8], peersFileFormatVersion)
	copy(raw[8:40], b.key[:])
	binary.BigEndian.PutUint32(raw[40:44], uint32(len(recs)))

	off := int(peersFileHeaderBytes)
	for _, r := range recs {
		copy(raw[off:off+16], r.ip16[:])
		binary.BigEndian.PutUint16(raw[off+16:off+18], r.port)
		sk, sp := encodeSourceGroup(r.e.sourceGroup)
		raw[off+18] = sk
		copy(raw[off+19:off+23], sp[:])
		var flags byte
		if r.e.inTried {
			flags |= 1
		}
		raw[off+23] = flags
		binary.BigEndian.PutUint64(raw[off+24:off+32], uint64(r.e.lastSeenUnix))
		binary.BigEndian.PutUint64(raw[off+32:off+40], uint64(r.e.lastTryUnix))
		binary.BigEndian.PutUint64(raw[off+40:off+48], uint64(r.e.lastSuccessUnix))
		binary.BigEndian.PutUint32(raw[off+48:off+52], uint32(int32(r.e.attempts)))
		off += int(peersFileEntryBytes)
	}
	checksum := peersFileSHA256d(raw[:payloadLen])
	copy(raw[payloadLen:], checksum[:])
	return raw, nil
}

func writePeersFileAtomic(path string, raw []byte) error {
	if path == "" || len(raw) == 0 {
		return nil
	}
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

// Save atomically persists the addrman table AND its secret 32-byte nKey to
// path (e.g. <DataDir>/peers.dat) in compact fixed-size binary format wrapped
// with a 32-byte Bitcoin-style SHA256d integrity trailer (temp + fsync + rename
// + dir fsync with mode 0600).
func (b *pexAddrBook) Save(path string) error {
	if b == nil || path == "" {
		return nil
	}
	raw, err := b.MarshalBinary()
	if err != nil {
		return err
	}
	return writePeersFileAtomic(path, raw)
}

// Load restores nKey and all routable tried/new entries from path (peers.dat)
// with allowPrivate=false (public Bitcoin Core CNetAddr::IsRoutable rules).
func (b *pexAddrBook) Load(path string) error {
	return b.LoadWithOptions(path, false)
}

// LoadWithOptions restores nKey and all tried/new entries from path (peers.dat),
// enforcing (Round-12 P1 #4):
//  1. Symlink refusal via O_NOFOLLOW (Unix) / Lstat (Windows) + regular file check.
//  2. Strict 0600 permissions on Unix (no group/other bits).
//  3. MaxPeersFileBytes size cap via fstat BEFORE reading into memory (+ LimitReader).
//  4. Bitcoin-style 32-byte SHA256d checksum trailer verification (constant-time).
//  5. Strict binary header (magic, version, count) and exact payload length check.
//  6. Per-entry IsRoutableIP(ip, allowPrivate) filtering on every loaded address.
func (b *pexAddrBook) LoadWithOptions(path string, allowPrivate bool) error {
	if b == nil || path == "" {
		return ErrPeersFileCorrupt
	}
	f, err := openPeersFileNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrPeersFileCorrupt)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %w (got %04o)", ErrPeersFileCorrupt, ErrPeersFileInsecurePerms, st.Mode().Perm())
	}
	if st.Size() > MaxPeersFileBytes {
		return fmt.Errorf("%w: %w (%d > %d)", ErrPeersFileCorrupt, ErrPeersFileTooLarge, st.Size(), MaxPeersFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxPeersFileBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > MaxPeersFileBytes {
		return fmt.Errorf("%w: %w (> %d bytes)", ErrPeersFileCorrupt, ErrPeersFileTooLarge, MaxPeersFileBytes)
	}
	if int64(len(raw)) < peersFileHeaderBytes+peersFileChecksumBytes {
		return fmt.Errorf("%w: %w (truncated file: %d bytes)", ErrPeersFileCorrupt, ErrPeersFileChecksum, len(raw))
	}
	payload := raw[:len(raw)-int(peersFileChecksumBytes)]
	gotSum := raw[len(raw)-int(peersFileChecksumBytes):]
	wantSum := peersFileSHA256d(payload)
	if subtle.ConstantTimeCompare(gotSum, wantSum[:]) != 1 {
		return fmt.Errorf("%w: %w", ErrPeersFileCorrupt, ErrPeersFileChecksum)
	}

	if string(payload[0:4]) != peersFileMagic {
		return fmt.Errorf("%w: bad magic %q", ErrPeersFileCorrupt, string(payload[0:4]))
	}
	ver := binary.BigEndian.Uint32(payload[4:8])
	if ver != peersFileFormatVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrPeersFileCorrupt, ver)
	}
	count := binary.BigEndian.Uint32(payload[40:44])
	if int(count) > MaxPeersFileEntries {
		return fmt.Errorf("%w: %w (entries %d > %d)", ErrPeersFileCorrupt, ErrPeersFileTooLarge, count, MaxPeersFileEntries)
	}
	wantPayloadLen := peersFileHeaderBytes + int64(count)*peersFileEntryBytes
	if int64(len(payload)) != wantPayloadLen {
		return fmt.Errorf("%w: payload length %d != expected %d for %d entries", ErrPeersFileCorrupt, len(payload), wantPayloadLen, count)
	}

	b.Reset()
	copy(b.key[:], payload[8:40])

	off := int(peersFileHeaderBytes)
	for i := uint32(0); i < count; i++ {
		rec := payload[off : off+int(peersFileEntryBytes)]
		off += int(peersFileEntryBytes)

		rawIP := make(net.IP, 16)
		copy(rawIP, rec[0:16])
		ip := rawIP
		if ip4 := rawIP.To4(); ip4 != nil {
			ip = ip4
		}
		port := binary.BigEndian.Uint16(rec[16:18])
		if port == 0 || !IsRoutableIP(ip, allowPrivate) {
			continue
		}
		norm := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
		if _, dup := b.entries[norm]; dup {
			continue
		}
		var sp [4]byte
		copy(sp[:], rec[19:23])
		srcGroup := decodeSourceGroup(rec[18], sp, norm)
		inTried := (rec[23] & 1) != 0
		lastSeen := int64(binary.BigEndian.Uint64(rec[24:32]))
		lastTry := int64(binary.BigEndian.Uint64(rec[32:40]))
		lastSuccess := int64(binary.BigEndian.Uint64(rec[40:48]))
		attempts := int(int32(binary.BigEndian.Uint32(rec[48:52])))

		e := &pexAddrEntry{
			addr:            norm,
			sourceGroup:     srcGroup,
			inTried:         inTried,
			lastSeenUnix:    lastSeen,
			lastTryUnix:     lastTry,
			lastSuccessUnix: lastSuccess,
			attempts:        attempts,
		}
		if inTried {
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
// remain stable across restarts. Disk writes happen outside p.peersMu.
func (p *PeerNode) SetPeersFilePath(path string) error {
	if p == nil || path == "" {
		return nil
	}
	p.peersMu.Lock()
	p.peersFilePath = path
	allowPriv := p.AllowPrivateAddrs
	err := p.addrBook.LoadWithOptions(path, allowPriv)
	if err == nil {
		p.peersMu.Unlock()
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		p.peersMu.Unlock()
		return err
	}
	raw, merr := p.addrBook.MarshalBinary()
	p.peersMu.Unlock()
	if merr != nil {
		return merr
	}
	p.peersSaveMu.Lock()
	werr := writePeersFileAtomic(path, raw)
	p.peersSaveMu.Unlock()
	return werr
}

// SavePeers persists the current addrman (including nKey) to peersFilePath if
// configured. Snapshots serialized bytes under peersMu.RLock and releases the
// lock BEFORE disk I/O (Round-12 P1 #4).
func (p *PeerNode) SavePeers() error {
	if p == nil {
		return nil
	}
	p.peersMu.RLock()
	path := p.peersFilePath
	if path == "" {
		p.peersMu.RUnlock()
		return nil
	}
	raw, err := p.addrBook.MarshalBinary()
	p.peersMu.RUnlock()
	if err != nil {
		return err
	}
	p.peersSaveMu.Lock()
	err = writePeersFileAtomic(path, raw)
	p.peersSaveMu.Unlock()
	return err
}
