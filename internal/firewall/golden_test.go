package firewall

import (
	"net/netip"
	"os"
	"testing"
)

// TestWriteGolden renders sample rulesets to testdata for external validation
// with `nft -c -f`. Enabled by env so the go test flag parser stays out of the
// way: EDGE_WRITE_GOLDEN=1 go test -run TestWriteGolden ./...
func TestWriteGolden(t *testing.T) {
	if os.Getenv("EDGE_WRITE_GOLDEN") == "" {
		t.Skip("set EDGE_WRITE_GOLDEN=1 to regenerate the golden rulesets")
	}
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}

	// The current single-backend live config.
	write(t, "edge.nft", liveConfig())

	// A multi-backend, dual-stack config: what a load-balanced service with
	// native IPv6 backends looks like.
	lb := Config{
		WAN:        "eth0",
		AllowICMP:  true,
		Management: Management{SSHPorts: []uint16{22}, AdminSources: []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}},
		LocalTCP:   []Port{{25565, "minecraft-java (sentry)"}, {443, "https (caddy)"}},
		LocalUDP:   []Port{{1551, "wireguard"}},
		Forwards: []Forward{{
			Name: "bedrock-main",
			Port: 19132,
			Backends: []Backend{
				{Addr: netip.MustParseAddr("10.200.0.2"), Weight: 2, Egress: "wg0"},
				{Addr: netip.MustParseAddr("10.200.0.3"), Egress: "wg0"},
				{Addr: netip.MustParseAddr("fd00:25::2"), Egress: "wg0"},
				{Addr: netip.MustParseAddr("fd00:25::3"), Egress: "wg0"},
			},
		}},
	}
	write(t, "edge-loadbalance.nft", lb)
}

func write(t *testing.T, name string, c Config) {
	t.Helper()
	out, err := c.Render()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := os.WriteFile("testdata/"+name, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote testdata/%s (%d bytes)", name, len(out))
}
