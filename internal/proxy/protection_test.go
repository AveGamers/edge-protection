package proxy

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/protectiongate"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return p
}

func TestPrefixSetContains(t *testing.T) {
	set := newPrefixSet([]netip.Prefix{
		mustPrefix(t, "203.0.113.0/24"),
		mustPrefix(t, "198.51.100.7/32"),
		mustPrefix(t, "2001:db8::/32"),
	})
	cases := []struct {
		addr string
		want bool
	}{
		{"203.0.113.55", true},   // inside the /24
		{"203.0.114.1", false},   // just outside
		{"198.51.100.7", true},   // exact /32
		{"198.51.100.8", false},  // neighbour, not blocked
		{"2001:db8::dead", true}, // inside the v6 /32
		{"2001:dbff::1", false},  // outside the v6 /32
		{"10.0.0.1", false},      // unrelated
	}
	for _, c := range cases {
		got := set.Contains(netip.MustParseAddr(c.addr))
		if got != c.want {
			t.Errorf("Contains(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
}

func TestGateProtectionLoadAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protection-gate.json")
	if err := protectiongate.Write(path,
		[]netip.Prefix{mustPrefix(t, "203.0.113.0/24")},
		[]string{"Notch"}); err != nil {
		t.Fatal(err)
	}

	g := NewGateProtection(path, nil)

	if !g.SoftBlocked(netip.MustParseAddr("203.0.113.9")) {
		t.Error("address in soft range should be blocked")
	}
	if g.SoftBlocked(netip.MustParseAddr("8.8.8.8")) {
		t.Error("unrelated address must not be blocked")
	}
	// Username match is case-insensitive.
	if !g.AllowedUser("notch") {
		t.Error("whitelisted username should be allowed (case-insensitive)")
	}
	if g.AllowedUser("Herobrine") {
		t.Error("unlisted username must not be allowed")
	}

	// Rewrite the gate with a different range and reload picks it up. Clear the
	// tracked mtime so the reload is not skipped when the two writes land in the
	// same coarse-granularity filesystem timestamp.
	if err := protectiongate.Write(path,
		[]netip.Prefix{mustPrefix(t, "192.0.2.0/24")}, nil); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.modTime = time.Time{}
	g.mu.Unlock()
	g.reload()
	if g.SoftBlocked(netip.MustParseAddr("203.0.113.9")) {
		t.Error("old range should be gone after reload")
	}
	if !g.SoftBlocked(netip.MustParseAddr("192.0.2.1")) {
		t.Error("new range should be active after reload")
	}
}
