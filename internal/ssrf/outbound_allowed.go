package ssrf

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ParseAllowedPrefixes parses operator-supplied CIDRs for
// Allowlist.WithHTTPSOnly (OMNARA_OUTBOUND_ALLOWED_CIDRS). Blank entries are
// skipped. A prefix that covers every address, or overlaps loopback or any of
// reservedAllowlistPrefixes, is rejected: IPv4 destinations must be listed in
// plain IPv4 form, and loopback stays behind the caller's allowLoopback switch
// so the list never exposes the process's own listeners.
func ParseAllowedPrefixes(cidrs []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR: %w", err)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("CIDR %q allows every address", cidr)
		}
		for _, loopback := range loopbackPrefixes {
			if prefix.Overlaps(loopback) {
				return nil, fmt.Errorf("CIDR %q overlaps loopback range %s", cidr, loopback)
			}
		}
		for _, reserved := range reservedAllowlistPrefixes {
			if prefix.Overlaps(reserved) {
				return nil, fmt.Errorf("CIDR %q overlaps reserved range %s", cidr, reserved)
			}
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// WithHTTPSOnly returns a copy of a that also admits destinations inside
// prefixes, on any port, for connections that are not plain HTTP. Only
// PermitsIP, and with it the dial path for HTTPS requests, sees them. Contains,
// PermitsLocalhost and Configured ignore them, so they never make a plain
// http:// URL acceptable, and a transport that restricts plain HTTP (every
// policy except PlainHTTPUnrestricted) never dials them for an http:// request.
// Addresses in reservedAllowlistPrefixes or alwaysBlocked never match, even
// when prefixes was not built by ParseAllowedPrefixes. With no prefixes it
// returns a itself, so an unset list changes nothing.
func (a *Allowlist) WithHTTPSOnly(prefixes []netip.Prefix) *Allowlist {
	if len(prefixes) == 0 {
		return a
	}
	merged := &Allowlist{}
	if a != nil {
		merged.entries = slices.Clone(a.entries)
		merged.httpsOnly = slices.Clone(a.httpsOnly)
	}
	merged.httpsOnly = append(merged.httpsOnly, prefixes...)
	return merged
}

func (a *Allowlist) hasHTTPSOnly() bool {
	return a != nil && len(a.httpsOnly) > 0
}

// containsHTTPSOnly reports whether ip falls inside one of the HTTPS-only
// prefixes. IPv4-mapped IPv6 addresses match IPv4 prefixes.
func (a *Allowlist) containsHTTPSOnly(ip net.IP) bool {
	if !a.hasHTTPSOnly() || isAlwaysBlocked(ip) {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if slices.ContainsFunc(reservedAllowlistPrefixes, func(reserved netip.Prefix) bool {
		return reserved.Contains(address)
	}) {
		return false
	}
	return slices.ContainsFunc(a.httpsOnly, func(prefix netip.Prefix) bool {
		return prefix.Contains(address)
	})
}

// reservedAllowlistPrefixes can never be opened by ParseAllowedPrefixes:
// unspecified, link-local (including cloud metadata), and multicast ranges,
// plus the IPv6 forms that embed an IPv4 address and could otherwise smuggle a
// link-local IPv4 destination past the IPv4 checks. ::/96 also covers the IPv6
// unspecified address. Network-specific NAT64 prefixes (RFC 6052) cannot be
// recognized here, so operators must not list their own NAT64 prefix.
var reservedAllowlistPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	ipv4CompatibleIPv6,
	nat64WellKnownIPv6,
	netip.MustParsePrefix("64:ff9b:1::/48"),
	sixToFourIPv6,
}

// loopbackPrefixes are rejected by ParseAllowedPrefixes only; dialing loopback
// remains governed by the allowLoopback development switch.
var loopbackPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}
