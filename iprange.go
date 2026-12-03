package main

import (
	"net"
	"strings"
)

// cgnatBlock is the shared carrier-grade NAT / Tailscale range (100.64.0.0/10),
// which net.IP's own IsPrivate() does not cover.
var cgnatBlock = mustParseCIDR("100.64.0.0/10")

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// isLANOrReserved reports whether ip is a loopback, private (RFC1918), link-local,
// or CGNAT address that should never be treated as a "bad actor" candidate.
func isLANOrReserved(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true // can't parse it, don't act on it
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if cgnatBlock.Contains(ip) {
		return true
	}
	return false
}

// matchesIPList reports whether ipStr matches any entry in entries, where each
// entry may be an exact IP, a CIDR (e.g. 10.0.0.0/8), or a '*'-wildcard IPv4
// pattern (e.g. 192.168.1.*) -- the same three forms Zoraxy itself accepts in
// its access-rule IP lists.
func matchesIPList(ipStr string, entries map[string]string) bool {
	if len(entries) == 0 {
		return false
	}
	ip := net.ParseIP(ipStr)
	for entry := range entries {
		if entry == ipStr {
			return true
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if strings.Contains(entry, "*") {
			if wildcardMatch(entry, ipStr) {
				return true
			}
		}
	}
	return false
}

func matchesIPStrings(ipStr string, entries []string) bool {
	m := make(map[string]string, len(entries))
	for _, e := range entries {
		m[e] = ""
	}
	return matchesIPList(ipStr, m)
}

// wildcardMatch does simple '*' glob matching anchored to the whole string
// (only '*' is treated as special, matching any run of characters).
func wildcardMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(s, parts[i])
		if idx < 0 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
