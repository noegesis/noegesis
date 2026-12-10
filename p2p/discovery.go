package p2p

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxKnownPeers bounds the in-memory peer address table against PEX memory-flooding DoS.
	MaxKnownPeers = 256
	// MaxPEXShare bounds how many peer addresses are returned in a single MsgPeers frame.
	MaxPEXShare = 32
	// MaxAutoDialPeers caps concurrent outbound PEX-discovered peer connections.
	MaxAutoDialPeers = 16
	// DefaultP2PPort is used when a DNS seed entry omits an explicit port.
	DefaultP2PPort = 9090
)

// HostResolver abstracts stdlib DNS lookup so DNS seed resolution is 100% unit-testable.
type HostResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// ValidatePeerAddr validates a dialable IP-literal "ip:port" address for PEX
// and addrman storage. Hostnames are strictly rejected so wildcard DNS cannot
// bypass per-/16 (IPv4) or per-/32 (IPv6) address-group bucket caps.
func ValidatePeerAddr(addr string) (string, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" || len(addr) > 128 {
		return "", false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return "", false
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), true
}

// ValidateDialAddr validates an operator-configured dial target ("host:port"),
// permitting explicit static hostnames (e.g., Docker Compose service names like
// "seed:9090") for persistent peer dialing while rejecting malformed/wildcard
// addresses. Hostnames validated here MUST NOT enter the PEX address book.
func ValidateDialAddr(addr string) (string, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" || len(addr) > 128 {
		return "", false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return "", false
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), true
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

// ResolveDNSSeeds resolves a list of DNS seed hostnames (e.g. "seed1.noegesis.com"
// or "seed1.noegesis.com:9090") into deduplicated dialable "ip:port" peer addresses.
// Unreachable or invalid seeds are skipped gracefully so partial DNS failure never
// blocks startup.
func ResolveDNSSeeds(ctx context.Context, resolver HostResolver, seeds []string, defaultPort int) []string {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if defaultPort <= 0 || defaultPort > 65535 {
		defaultPort = DefaultP2PPort
	}

	seen := make(map[string]struct{})
	var out []string
	for _, raw := range seeds {
		raw = strings.TrimSpace(raw)
		if raw == "" || len(raw) > 128 {
			continue
		}
		host := raw
		port := strconv.Itoa(defaultPort)
		if h, p, err := net.SplitHostPort(raw); err == nil {
			if pNum, err2 := strconv.Atoi(p); err2 != nil || pNum <= 0 || pNum > 65535 {
				continue
			}
			host = h
			port = p
		}
		// If already an IP literal, validate directly without DNS lookup
		if ip := net.ParseIP(host); ip != nil {
			if addr, ok := ValidatePeerAddr(net.JoinHostPort(ip.String(), port)); ok {
				if _, dup := seen[addr]; !dup {
					seen[addr] = struct{}{}
					out = append(out, addr)
				}
			}
			continue
		}

		ips, err := resolver.LookupHost(ctx, host)
		if err != nil {
			continue
		}
		for _, ipStr := range ips {
			if addr, ok := ValidatePeerAddr(net.JoinHostPort(ipStr, port)); ok {
				if _, dup := seen[addr]; !dup {
					seen[addr] = struct{}{}
					out = append(out, addr)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
