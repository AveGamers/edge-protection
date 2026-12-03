package netutil

import (
	"net/netip"
	"testing"
)

func TestNormalizePrefix(t *testing.T) {
	cases := map[string]string{
		"192.0.2.77/24":        "192.0.2.0/24",
		"::ffff:192.0.2.1/128": "192.0.2.1/32",
		"::ffff:192.0.2.0/120": "192.0.2.0/24",
		"2001:db8::1/48":       "2001:db8::/48",
	}
	for in, want := range cases {
		got, err := NormalizePrefix(netip.MustParsePrefix(in))
		if err != nil || got.String() != want {
			t.Errorf("NormalizePrefix(%s) = %v, %v; want %s", in, got, err, want)
		}
	}
	if _, err := NormalizePrefix(netip.MustParsePrefix("::ffff:0:0/80")); err == nil {
		t.Error("a mapped prefix wider than /96 must be rejected")
	}
	if _, err := NormalizePrefix(netip.Prefix{}); err == nil {
		t.Error("the zero prefix must be rejected")
	}
}
