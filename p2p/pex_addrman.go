package p2p

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	// Bitcoin addrman-inspired source-bucketed PEX table constants.
	// Total capacity = PEXNumBuckets * PEXBucketSize = 32 * 8 = 256 (MaxKnownPeers).
	// A single source netgroup can map into at most PEXMaxBucketsPerSource (4)
	// buckets = 32 slots (12.5% of the table), preventing any single peer or /16
	// (IPv4) / /32 (IPv6) source subnet from filling or eclipsing the PEX table.
	PEXNumBuckets          = 32
	PEXBucketSize          = 8
	PEXMaxBucketsPerSource = 4
)

// pexAddrBook is a Bitcoin addrman-inspired source-bucketed peer address table.
// Addresses are keyed into buckets derived from (secretKey, sourceGroup, addrGroup)
// so a single source subnet can only occupy at most PEXMaxBucketsPerSource buckets
// and evictions from a full bucket never disturb addresses in other buckets.
type pexAddrBook struct {
	key          [32]byte
	buckets      [PEXNumBuckets][]string
	addrToBucket map[string]int
}

func newPEXAddrBook(nodeID string) *pexAddrBook {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		key = ncrypto.DomainHash("noegesis/v0/pex-key-fallback", []byte(nodeID))
	}
	return &pexAddrBook{
		key:          key,
		addrToBucket: make(map[string]int, MaxKnownPeers),
	}
}

// pexNetGroup normalizes a host:port or IP string into a Bitcoin addrman-style
// network group:
//   - IPv4 (non-loopback): /16 prefix ("ipv4:A.B.0.0/16")
//   - IPv6 (non-loopback): /32 prefix ("ipv6:AAAA:BBBB::/32")
//   - Loopback IP: exact host:port so distinct local test peers remain distinct sources
//     while each individual local peer is still strictly capped to PEXMaxBucketsPerSource buckets.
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

func (b *pexAddrBook) bucketFor(addr, sourceGroup string) int {
	addrGroup := pexNetGroup(addr)
	h1 := ncrypto.DomainHashFields("noegesis/v0/pex-addrman-group", b.key[:], []byte(sourceGroup), []byte(addrGroup))
	subBucket := binary.BigEndian.Uint64(h1[:8]) % PEXMaxBucketsPerSource
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], subBucket)
	h2 := ncrypto.DomainHashFields("noegesis/v0/pex-addrman-bucket", b.key[:], []byte(sourceGroup), sb[:])
	return int(binary.BigEndian.Uint64(h2[:8]) % PEXNumBuckets)
}

// Add inserts addr learned from sourceGroup into its source-mapped bucket.
// Returns true if addr was newly inserted (false if already present).
// If the target bucket is full, the oldest entry in THAT bucket only is evicted,
// so one flooding source can never fill more than PEXMaxBucketsPerSource * PEXBucketSize
// slots or evict addresses in buckets owned by other sources.
func (b *pexAddrBook) Add(addr, sourceGroup string) bool {
	if b == nil || addr == "" {
		return false
	}
	if b.addrToBucket == nil {
		b.addrToBucket = make(map[string]int, MaxKnownPeers)
	}
	if _, exists := b.addrToBucket[addr]; exists {
		return false
	}
	if sourceGroup == "" {
		sourceGroup = "unknown"
	}
	idx := b.bucketFor(addr, sourceGroup)
	slot := b.buckets[idx]
	if len(slot) >= PEXBucketSize {
		evicted := slot[0]
		delete(b.addrToBucket, evicted)
		slot = append(slot[1:], addr)
	} else {
		slot = append(slot, addr)
	}
	b.buckets[idx] = slot
	b.addrToBucket[addr] = idx
	return true
}

// Has reports whether addr is currently present in the address book.
func (b *pexAddrBook) Has(addr string) bool {
	if b == nil {
		return false
	}
	_, ok := b.addrToBucket[addr]
	return ok
}

// Len returns the total number of addresses currently stored across all buckets.
func (b *pexAddrBook) Len() int {
	if b == nil {
		return 0
	}
	return len(b.addrToBucket)
}

// Reset clears all stored PEX addresses.
func (b *pexAddrBook) Reset() {
	if b == nil {
		return
	}
	for i := range b.buckets {
		b.buckets[i] = nil
	}
	b.addrToBucket = make(map[string]int, MaxKnownPeers)
}

// All returns all stored addresses in sorted canonical order.
func (b *pexAddrBook) All() []string {
	if b == nil || len(b.addrToBucket) == 0 {
		return nil
	}
	out := make([]string, 0, len(b.addrToBucket))
	for a := range b.addrToBucket {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// ShareAddrs selects up to limit addresses for a MsgPeers response using
// round-robin across buckets so no single source's buckets can crowd out
// addresses learned from diverse peers.
func (b *pexAddrBook) ShareAddrs(excludeSelf, excludeRequester string, limit int) []string {
	if b == nil || limit <= 0 || len(b.addrToBucket) == 0 {
		return nil
	}
	out := make([]string, 0, limit)
	for pos := 0; pos < PEXBucketSize && len(out) < limit; pos++ {
		for bi := 0; bi < PEXNumBuckets && len(out) < limit; bi++ {
			slot := b.buckets[bi]
			if pos >= len(slot) {
				continue
			}
			a := slot[pos]
			if a == excludeSelf || a == excludeRequester {
				continue
			}
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}
