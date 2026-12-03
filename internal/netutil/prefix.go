// Package netutil holds small address helpers shared by the filter, the API
// and the threat feeds.
package netutil

import (
	"fmt"
	"net/netip"
)

// NormalizePrefix masks the prefix and maps IPv4-mapped IPv6 prefixes to IPv4.
// The XDP filter matches IPv4 packets against the v4 trie only, so a mapped
// entry would never match, and width checks must see the real IPv4 length.
func NormalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid prefix %q", p)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped prefix %s is wider than the mapped range", p)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}
