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

// IsRoutableIP reports whether ip is a publicly routable peer address under
// Bitcoin Core CNetAddr::IsRoutable rules. It unconditionally rejects
// unspecified (0.0.0.0/8, ::), loopback (127.0.0.0/8, ::1), link-local
// (169.254.0.0/16, fe80::/10), multicast (224.0.0.0/4, ff00::/8), reserved and
// limited-broadcast (240.0.0.0/4, 255.255.255.255) ranges. RFC 1918 private
// IPv4 (10/8, 172.16/12, 192.168/16), RFC 6598 CGNAT (100.64/10), and IPv6
// ULA (fc00::/7) are rejected by default unless allowPrivate is true.
func IsRoutableIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 0.0.0.0/8 ("this network"), 127.0.0.0/8 (loopback),
		// 169.254.0.0/16 (link-local), 224.0.0.0/4 (multicast) & 240.0.0.0/4
		// (reserved + 255.255.255.255 broadcast).
		if ip4[0] == 0 || ip4[0] == 127 || (ip4[0] == 169 && ip4[1] == 254) || ip4[0] >= 224 {
			return false
		}
		// RFC 1918 private networks & RFC 6598 shared/CGNAT space.
		if ip4[0] == 10 ||
			(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
			(ip4[0] == 192 && ip4[1] == 168) ||
			(ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return allowPrivate
		}
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if ip.IsPrivate() {
		return allowPrivate
	}
	return true
}

// IsRoutableAddr reports whether addr is a valid IP-literal "ip:port" whose IP
// satisfies IsRoutableIP(ip, allowPrivate).
func IsRoutableAddr(addr string, allowPrivate bool) bool {
	_, ok := ValidateRoutablePeerAddr(addr, allowPrivate)
	return ok
}

// ValidateRoutablePeerAddr validates that addr is an IP-literal "ip:port" AND
// that its IP satisfies IsRoutableIP(ip, allowPrivate).
func ValidateRoutablePeerAddr(addr string, allowPrivate bool) (string, bool) {
	norm, ok := ValidatePeerAddr(addr)
	if !ok {
		return "", false
	}
	host, _, err := net.SplitHostPort(norm)
	if err != nil {
		return "", false
	}
	if !IsRoutableIP(net.ParseIP(host), allowPrivate) {
		return "", false
	}
	return norm, true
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
