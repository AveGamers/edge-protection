package proxy

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func TestRecordEmitsHostileEvents(t *testing.T) {
	var buf bytes.Buffer
	cfg := Config{
		Listen: "127.0.0.1:0",
		Routes: []Route{{Hosts: []string{"mc.example.com"}, Backend: "127.0.0.1:25566"}},
		Events: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		// A public management range that must never be reported or blocked.
		NeverBlock: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}

	attacker := netip.MustParseAddrPort("198.51.100.9:5000")
	exempt := netip.MustParseAddrPort("203.0.113.7:5000")

	// A hostile verdict from a normal source is reported.
	srv.record("198.51.100.9", VerdictMalformed, attacker)
	// Verdicts that catch real players are not reported.
	srv.record("198.51.100.9", VerdictUnknownHost, attacker)
	// A non-hostile verdict is not.
	srv.record("198.51.100.9", VerdictForwarded, attacker)
	// A hostile verdict from an exempt source is not.
	srv.record("203.0.113.7", VerdictMalformed, exempt)

	lines := strings.Count(strings.TrimSpace(buf.String()), "\n") + 1
	if strings.TrimSpace(buf.String()) == "" {
		t.Fatal("expected an event line, got none")
	}
	if lines != 1 {
		t.Fatalf("expected exactly 1 event line, got %d:\n%s", lines, buf.String())
	}
	out := buf.String()
	if !strings.Contains(out, `"client_ip":"198.51.100.9"`) || !strings.Contains(out, `"verdict":"malformed"`) {
		t.Errorf("event line missing expected fields: %s", out)
	}
	if strings.Contains(out, "203.0.113.7") {
		t.Error("exempt source must not be reported")
	}
}
