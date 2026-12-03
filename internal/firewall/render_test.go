package firewall

import (
	"net/netip"
	"strings"
	"testing"
)

// liveConfig mirrors a realistic production edge, so the tests check
// the renderer against a ruleset we know works in production.
func liveConfig() Config {
	return Config{
		WAN:       "eth0",
		AllowICMP: true,
		Management: Management{
			SSHPorts: []uint16{22},
		},
		LocalTCP: []Port{{25565, "minecraft-java (sentry)"}},
		LocalUDP: []Port{{1551, "wireguard"}},
		Forwards: []Forward{
			{Name: "bedrock-main", Port: 19132, Backends: []Backend{{Addr: netip.MustParseAddr("10.200.0.2"), Egress: "wg0"}}},
			{Name: "bedrock-dev", Port: 19133, Backends: []Backend{{Addr: netip.MustParseAddr("10.200.2.2"), Egress: "wg0"}}},
			{Name: "voice-main", Port: 29999, Backends: []Backend{{Addr: netip.MustParseAddr("10.200.0.2"), Egress: "wg0"}}},
			{Name: "voice-dev", Port: 29998, Backends: []Backend{{Addr: netip.MustParseAddr("10.200.2.2"), Egress: "wg0"}}},
		},
	}
}

func TestRenderNeverFlushes(t *testing.T) {
	// The whole reason this renderer exists. `flush ruleset` would delete
	// fail2ban's table and every active ban with it.
	out, err := liveConfig().Render()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "flush ruleset") {
		t.Fatal("renderer emitted `flush ruleset`; it must only touch its own tables")
	}
}

func TestRenderTouchesOnlyOwnTables(t *testing.T) {
	out, err := liveConfig().Render()
	if err != nil {
		t.Fatal(err)
	}
	// Every table statement must name one of ours.
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "table ") && !strings.HasPrefix(trimmed, "delete table ") {
			continue
		}
		if !strings.Contains(trimmed, TableFilter) && !strings.Contains(trimmed, TableNAT) {
			t.Errorf("touches a foreign table: %q", trimmed)
		}
	}
	if strings.Contains(out, "f2b") {
		t.Error("output references fail2ban's table")
	}
}

func TestRenderIsIdempotentTeardown(t *testing.T) {
	// Each table is created empty then deleted, so `delete table` cannot fail
	// on a clean system where the table does not yet exist.
	out, err := liveConfig().Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{TableFilter, TableNAT} {
		if !strings.Contains(out, "table inet "+tbl+" {}") {
			t.Errorf("missing empty-table guard for %s", tbl)
		}
		if !strings.Contains(out, "delete table inet "+tbl) {
			t.Errorf("missing delete for %s", tbl)
		}
	}
}

func TestRenderSSHIsAlwaysPresent(t *testing.T) {
	out, err := liveConfig().Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "tcp dport 22 accept") {
		t.Error("SSH accept rule is missing; this ruleset would lock the box out")
	}
}

func TestRenderOutputIsStable(t *testing.T) {
	// A ruleset that reorders on every render is impossible to diff, so an
	// operator could never tell an intended change from noise.
	c := liveConfig()
	first, _ := c.Render()
	for i := 0; i < 20; i++ {
		again, _ := c.Render()
		if again != first {
			t.Fatal("render output is not deterministic")
		}
	}
}

func TestRenderRestrictedSSHSplitsFamilies(t *testing.T) {
	// A v6 admin prefix wrongly emitted under `ip saddr` would never match,
	// and that admin would be locked out the instant the drop policy applied.
	c := liveConfig()
	c.Management.AdminSources = []netip.Prefix{
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2a01:4f8::/32"),
	}
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ip saddr { 198.51.100.7/32 }") {
		t.Error("v4 admin source not rendered under ip saddr")
	}
	if !strings.Contains(out, "ip6 saddr { 2a01:4f8::/32 }") {
		t.Error("v6 admin source not rendered under ip6 saddr")
	}
}

func TestRenderNATFamilyMatchesBackend(t *testing.T) {
	c := Config{
		WAN:        "eth0",
		AllowICMP:  true,
		Management: Management{SSHPorts: []uint16{22}},
		Forwards: []Forward{
			{Name: "v4", Port: 19132, Backends: []Backend{{Addr: netip.MustParseAddr("10.200.0.2"), Egress: "wg0"}}},
			{Name: "v6", Port: 19134, Backends: []Backend{{Addr: netip.MustParseAddr("fd00::2"), Egress: "wg0"}}},
		},
	}
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "meta nfproto ipv4 udp dport 19132 dnat ip to 10.200.0.2:19132") {
		t.Error("v4 DNAT rule wrong or missing")
	}
	if !strings.Contains(out, "meta nfproto ipv6 udp dport 19134 dnat ip6 to [fd00::2]:19134") {
		t.Error("v6 DNAT rule wrong or missing")
	}
}

func TestValidateCatchesLockout(t *testing.T) {
	c := liveConfig()
	c.Management.SSHPorts = nil
	if err := c.Validate(); err == nil {
		t.Fatal("a config with no SSH port must not validate")
	}
}

func TestValidateCatchesDuplicatePort(t *testing.T) {
	c := liveConfig()
	c.Forwards = append(c.Forwards, Forward{
		Name: "clash", Port: 19132,
		Backends: []Backend{{Addr: netip.MustParseAddr("10.200.0.2"), Port: 1, Egress: "wg0"}},
	})
	if err := c.Validate(); err == nil {
		t.Fatal("two forwards on the same UDP port must not validate")
	}
}

func TestDirectForwardOmitsTunnelConstraint(t *testing.T) {
	// ADR 0003: a backend reached without a tunnel must still render valid
	// forward rules, just without an oifname pinned to a tunnel interface.
	c := Config{
		WAN:        "eth0",
		Management: Management{SSHPorts: []uint16{22}},
		Forwards: []Forward{
			{Name: "direct", Port: 30000, Backends: []Backend{{Addr: netip.MustParseAddr("203.0.113.5")}}},
		},
	}
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `iifname "eth0" meta l4proto udp ct original proto-dst { 30000 } accept comment "direct forward"`) {
		t.Errorf("direct forward not rendered as expected:\n%s", out)
	}
}

func TestMultipleBackendsPerFamilyLoadBalance(t *testing.T) {
	// The shape Jonas asked for: a service with several IPv4 and several IPv6
	// backends. Each family is balanced independently, and by source-hash so a
	// player keeps the same backend across a session.
	c := Config{
		WAN:        "eth0",
		AllowICMP:  true,
		Management: Management{SSHPorts: []uint16{22}},
		Forwards: []Forward{{
			Name: "bedrock-main",
			Port: 19132,
			Backends: []Backend{
				{Addr: netip.MustParseAddr("10.200.0.2"), Egress: "wg0"},
				{Addr: netip.MustParseAddr("10.200.0.3"), Egress: "wg0"},
				{Addr: netip.MustParseAddr("fd00::2"), Egress: "wg0"},
				{Addr: netip.MustParseAddr("fd00::3"), Egress: "wg0"},
			},
		}},
	}
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}

	// IPv4 clients balanced across the two IPv4 backends by source hash.
	if !strings.Contains(out, "meta nfproto ipv4 udp dport 19132 dnat ip addr . port to jhash ip saddr mod 2 seed 0x65646765 map { 0 : 10.200.0.2 . 19132, 1 : 10.200.0.3 . 19132 }") {
		t.Errorf("IPv4 load-balancing DNAT wrong or missing:\n%s", out)
	}
	// IPv6 clients balanced across the two IPv6 backends, independently.
	if !strings.Contains(out, "meta nfproto ipv6 udp dport 19132 dnat ip6 addr . port to jhash ip6 saddr mod 2 seed 0x65646765 map { 0 : fd00::2 . 19132, 1 : fd00::3 . 19132 }") {
		t.Errorf("IPv6 load-balancing DNAT wrong or missing:\n%s", out)
	}
}

func TestWeightsExpandSlots(t *testing.T) {
	// A backend of weight 2 gets twice the slots, so hashing lands on it about
	// twice as often.
	c := Config{
		WAN:        "eth0",
		Management: Management{SSHPorts: []uint16{22}},
		Forwards: []Forward{{
			Name: "weighted",
			Port: 19132,
			Backends: []Backend{
				{Addr: netip.MustParseAddr("10.0.0.1"), Weight: 2, Egress: "wg0"},
				{Addr: netip.MustParseAddr("10.0.0.2"), Weight: 1, Egress: "wg0"},
			},
		}},
	}
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "mod 3 seed 0x65646765 map { 0 : 10.0.0.1 . 19132, 1 : 10.0.0.1 . 19132, 2 : 10.0.0.2 . 19132 }") {
		t.Errorf("weight expansion wrong:\n%s", out)
	}
}

func TestSingleFamilyMissingBackendJustDrops(t *testing.T) {
	// A v4-only service emits no v6 DNAT rule. v6 clients to that port drop —
	// honest, since there is nowhere to send them, and not a silent black hole
	// to some wrong backend.
	c := Config{
		WAN:        "eth0",
		Management: Management{SSHPorts: []uint16{22}},
		Forwards: []Forward{{
			Name:     "v4only",
			Port:     19132,
			Backends: []Backend{{Addr: netip.MustParseAddr("10.0.0.1"), Egress: "wg0"}},
		}},
	}
	out, _ := c.Render()
	if strings.Contains(out, "nfproto ipv6 udp dport 19132") {
		t.Error("a v6 DNAT rule was emitted for a v4-only service")
	}
}

func TestWeightSumOverLimitRejected(t *testing.T) {
	c := Config{
		WAN:        "eth0",
		Management: Management{SSHPorts: []uint16{22}},
		Forwards: []Forward{{
			Name:     "fat",
			Port:     19132,
			Backends: []Backend{{Addr: netip.MustParseAddr("10.0.0.1"), Weight: 200, Egress: "wg0"}},
		}},
	}
	if err := c.Validate(); err == nil {
		t.Fatal("a weight over the slot limit must not validate")
	}
}

func TestTCPForwardRendersAllChains(t *testing.T) {
	c := liveConfig()
	c.Forwards = append(c.Forwards, Forward{Name: "bedrock-main", Port: 19132, TCP: true,
		Backends: []Backend{{Addr: netip.MustParseAddr("10.200.0.2"), Egress: "wg0"}}})
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`tcp dport { 19132 } accept comment "forwarded services"`,
		`iifname "eth0" oifname "wg0" meta l4proto tcp ct original proto-dst { 19132 } accept`,
		`iifname "wg0" oifname "eth0" tcp sport { 19132 } accept`,
		`iifname "eth0" meta nfproto ipv4 tcp dport 19132 dnat ip to 10.200.0.2:19132`,
		`iifname "eth0" meta nfproto ipv4 udp dport 19132 dnat ip to 10.200.0.2:19132`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestValidateRejectsTCPForwardOnLocalPort(t *testing.T) {
	c := liveConfig()
	for _, p := range []uint16{22, 25565} {
		c.Forwards = []Forward{{Name: "x", Port: p, TCP: true, Backends: []Backend{{Addr: netip.MustParseAddr("10.0.0.1")}}}}
		if err := c.Validate(); err == nil {
			t.Errorf("TCP forward on local port %d validated", p)
		}
	}
}
