package registry

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/AveGamers/edge-protection/internal/firewall"
)

func nodeWith(services int) Node {
	n := Node{Name: "n", WAN: "eth0", GateProxy: GateConfig{Listen: "127.0.0.1:25566"},
		Management: firewall.Management{SSHPorts: []uint16{22}}}
	return n // services count is cosmetic for these tests
}

func TestHistoryPushAndRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.json")
	s, err := LoadNodeStore(path, nodeWith(0))
	if err != nil {
		t.Fatal(err)
	}
	// Three edits → history holds the prior versions, newest first.
	a := nodeWith(0)
	a.Name = "v1"
	b := nodeWith(0)
	b.Name = "v2"
	_ = s.SetNode(a) // pushes the seed
	_ = s.SetNode(b) // pushes v1
	if got := s.Node().Name; got != "v2" {
		t.Fatalf("current should be v2, got %s", got)
	}
	hist := s.History()
	if len(hist) != 2 {
		t.Fatalf("expected 2 history entries, got %d", len(hist))
	}
	// Roll back to the most recent snapshot (v1, which was current before v2).
	if err := s.Rollback(hist[0].ID); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := s.Node().Name; got != "v1" {
		t.Fatalf("after rollback current should be v1, got %s", got)
	}
	// The rollback itself is undoable (v2 pushed to history).
	if len(s.History()) != 3 {
		t.Fatalf("rollback should record the pre-rollback state, got %d", len(s.History()))
	}
}

func TestHistoryCapAtTen(t *testing.T) {
	dir := t.TempDir()
	s, _ := LoadNodeStore(filepath.Join(dir, "node.json"), nodeWith(0))
	for i := 0; i < 15; i++ {
		n := nodeWith(0)
		n.Name = "v"
		_ = s.SetNode(n)
	}
	if len(s.History()) != maxHistory {
		t.Fatalf("history should cap at %d, got %d", maxHistory, len(s.History()))
	}
}

func TestHistoryPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.json")
	s, _ := LoadNodeStore(path, nodeWith(0))
	n := nodeWith(0)
	n.Name = "x"
	_ = s.SetNode(n)
	// Reopen; history should survive.
	s2, err := LoadNodeStore(path, nodeWith(0))
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.History()) == 0 {
		t.Fatal("history did not persist across reload")
	}
}

func TestUpdateIfNoOpKeepsHistory(t *testing.T) {
	s, err := LoadNodeStore(filepath.Join(t.TempDir(), "node.json"), nodeWith(0))
	if err != nil {
		t.Fatal(err)
	}
	same := func(cur Node) (Node, error) { return cur, nil }
	for range 3 {
		if _, err := s.UpdateIf(same); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.History()); n != 0 {
		t.Fatalf("no-op updates pushed %d snapshots", n)
	}
}

func TestValidateRejectsMappedAdminSources(t *testing.T) {
	n := nodeWith(0)
	n.Management.AdminSources = []netip.Prefix{netip.MustParsePrefix("::ffff:198.51.100.7/128")}
	if n.Validate() == nil {
		t.Fatal("mapped admin network must be rejected")
	}
}
