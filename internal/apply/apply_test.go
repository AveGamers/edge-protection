package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/firewall"
	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// fakeRunner records calls and can be told to fail specific commands.
type fakeRunner struct {
	mu        sync.Mutex
	calls     []string
	failOn    map[string]bool // key: "name arg0" e.g. "systemctl restart"
	inactive  map[string]bool // units that report inactive
	guardFile string          // emulated fw-guard state file
}

func newFake() *fakeRunner {
	return &fakeRunner{failOn: map[string]bool{}, inactive: map[string]bool{}}
}

func (f *fakeRunner) Run(name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	key := name
	if len(args) > 0 {
		key = name + " " + args[0]
	}
	if f.failOn[key] {
		return []byte("boom"), fmt.Errorf("forced failure")
	}
	if f.guardFile != "" && name == "fw-guard" && len(args) > 0 && args[0] == "arm" {
		_ = os.WriteFile(f.guardFile, []byte("armed\n"), 0o600)
	}
	// fw-guard confirm --persist <src> <dst> writes the boot config itself.
	if len(args) >= 3 && args[0] == "confirm" && args[len(args)-3] == "--persist" {
		b, err := os.ReadFile(args[len(args)-2])
		if err == nil {
			err = os.WriteFile(args[len(args)-1], b, 0o755)
		}
		if err != nil {
			return []byte(err.Error()), err
		}
	}
	if f.guardFile != "" && name == "fw-guard" && len(args) > 0 && args[0] == "confirm" {
		_ = os.Remove(f.guardFile)
	}
	// is-active reflects the inactive set (unit is the last arg).
	if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
		if f.inactive[args[1]] {
			return []byte("inactive"), fmt.Errorf("inactive")
		}
	}
	return []byte("ok"), nil
}
func (f *fakeRunner) RunStdin(_ []byte, name string, args ...string) ([]byte, error) {
	return f.Run(name, args...)
}
func (f *fakeRunner) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, name+" ") {
			n++
		}
	}
	return n
}

func (f *fakeRunner) didCall(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func (f *fakeRunner) didCallAfter(n int, sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		if i >= n && strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func testNode() registry.Node {
	return registry.Node{
		Name:        "test",
		WAN:         "eth0",
		PublicAddrs: []netip.Addr{netip.MustParseAddr("203.0.113.1")},
		Management:  firewall.Management{SSHPorts: []uint16{22}, AdminSources: []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}},
		Tunnels:     []registry.Tunnel{{Interface: "wg0", ListenPort: 51820}},
		GateProxy:   registry.GateConfig{Listen: "127.0.0.1:25566"},
		Services: []model.Service{{
			Name: "mc", Enabled: true, Protocol: model.ProtocolMinecraftJava,
			Listen:    []model.ListenAddr{{Port: 25565}},
			Hostnames: []string{"mc.example.net"},
			Endpoints: []model.Endpoint{{Name: "v", Host: "10.0.0.2", Port: 25565, Transport: model.TransportWireGuard, Tunnel: "wg0", ProxyProtocol: true}},
		}},
	}
}

func newApplier(t *testing.T, f Runner) (*Applier, string) {
	t.Helper()
	dir := t.TempDir()
	a := New(Options{
		SentryConfig: filepath.Join(dir, "sentry.yml"),
		GateConfig:   filepath.Join(dir, "gate.yml"),
		SentryBin:    "edge-sentry",
		SentryUnit:   "edge-sentry",
		GateUnit:     "gate",
		CaddyFile:    filepath.Join(dir, "edge.caddy"),
		CertDir:      filepath.Join(dir, "certs"),
		CaddyMain:    filepath.Join(dir, "Caddyfile"),
		WebSecrets:   filepath.Join(dir, "web-secrets.json"),
		Runner:       f,
	})
	_ = os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte("import "+filepath.Join(dir, "edge.caddy")+"\n"), 0o644)
	return a, dir
}

func TestApplyWritesAndRestarts(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	res, err := a.Apply(testNode())
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if len(res.Restarted) != 2 {
		t.Fatalf("expected sentry+gate restarted, got %v", res.Restarted)
	}
	if _, err := os.Stat(filepath.Join(dir, "sentry.yml")); err != nil {
		t.Fatal("sentry.yml not written")
	}
	if !f.didCall("edge-sentry --config") || !f.didCall("--check") {
		t.Fatal("sentry config was not validated with --check")
	}
	if !f.didCall("systemctl restart edge-sentry") || !f.didCall("systemctl restart gate") {
		t.Fatal("services not restarted")
	}
}

func TestReapplyUnchangedRestartsNothing(t *testing.T) {
	f := newFake()
	a, _ := newApplier(t, f)
	if _, err := a.Apply(testNode()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	before := len(f.calls)
	f.mu.Unlock()
	res, err := a.Apply(testNode())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Restarted)+len(res.Reloaded) != 0 {
		t.Fatalf("unchanged apply touched units: %+v", res)
	}
	if f.didCallAfter(before, "systemctl restart") || f.didCallAfter(before, "systemctl reload") {
		t.Fatal("unchanged apply restarted or reloaded a unit")
	}
}

func TestRouteOnlyChangeReloadsSentry(t *testing.T) {
	f := newFake()
	a, _ := newApplier(t, f)
	if _, err := a.Apply(testNode()); err != nil {
		t.Fatal(err)
	}
	n := testNode()
	n.Services[0].Hostnames = append(n.Services[0].Hostnames, "play.example.net")
	res, err := a.Apply(n)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reloaded) != 1 || res.Reloaded[0] != "edge-sentry" {
		t.Fatalf("sentry not reloaded: %+v", res)
	}
	if !f.didCall("systemctl reload edge-sentry") {
		t.Fatal("no systemctl reload issued")
	}
}

func TestApplyValidatesBeforeWriting(t *testing.T) {
	f := newFake()
	// Make --check fail: the sentry binary returns an error. The failOn key is
	// name + first arg, which for the check call is "edge-sentry --config".
	f.failOn["edge-sentry --config"] = true
	a, dir := newApplier(t, f)
	if _, err := a.Apply(testNode()); err == nil {
		t.Fatal("apply should fail when --check fails")
	}
	if _, err := os.Stat(filepath.Join(dir, "sentry.yml")); !os.IsNotExist(err) {
		t.Fatal("nothing must be written when validation fails")
	}
}

func TestApplyRollsBackOnRestartFailure(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	// Pre-existing sentry config to roll back to.
	orig := []byte("listen: original\n")
	if err := os.WriteFile(filepath.Join(dir, "sentry.yml"), orig, 0o640); err != nil {
		t.Fatal(err)
	}
	// Restarting sentry fails.
	f.failOn["systemctl restart"] = true

	if _, err := a.Apply(testNode()); err == nil {
		t.Fatal("apply should fail when restart fails")
	}
	// The original config must be restored.
	got, _ := os.ReadFile(filepath.Join(dir, "sentry.yml"))
	if string(got) != string(orig) {
		t.Fatalf("config was not rolled back, got %q", got)
	}
}

func newFwApplier(t *testing.T, f Runner) (*Applier, string) {
	t.Helper()
	dir := t.TempDir()
	a := New(Options{
		SentryConfig: filepath.Join(dir, "sentry.yml"),
		GateConfig:   filepath.Join(dir, "gate.yml"),
		SentryBin:    "edge-sentry", SentryUnit: "edge-sentry", GateUnit: "gate",
		NftBin: "nft", FwGuard: "fw-guard", Backup: "backup",
		NftStage:      filepath.Join(dir, "edge.nft"),
		NftPersist:    filepath.Join(dir, "nftables.conf"),
		GuardFile:     filepath.Join(dir, "fw-guard"),
		GuardLock:     filepath.Join(dir, "fw-guard.lock"),
		BackupRuleset: filepath.Join(dir, "backup-ruleset.nft"),
		BackupBoot:    filepath.Join(dir, "backup-boot.conf"),
		LegacyTables:  [][2]string{{"inet", "filter"}, {"ip", "nat"}},
		ConfirmWindow: 5 * time.Minute,
		Runner:        f,
	})
	if fr, ok := f.(*fakeRunner); ok {
		fr.guardFile = filepath.Join(dir, "fw-guard")
	}
	if err := os.WriteFile(filepath.Join(dir, "backup-ruleset.nft"), []byte("table inet filter {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backup-boot.conf"), []byte("table inet filter {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return a, dir
}

func TestApplyRefusedWithoutRestorableBackup(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	_ = os.Remove(filepath.Join(dir, "backup-ruleset.nft"))
	if _, err := a.ApplyFirewall(testNode()); err == nil {
		t.Fatal("an apply without a restorable backup must be refused")
	}
	if f.didCall("fw-guard arm") || f.didCall("nft -f") {
		t.Fatal("nothing may be armed or loaded without a restorable backup")
	}
}

func TestFailedRetryCannotReplacePendingRuleset(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	first, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	firstRuleset := append([]byte(nil), a.fwPending...)
	changed := testNode()
	changed.WAN = "eth1"
	f.failOn["nft -f"] = true
	if _, err := a.ApplyFirewall(changed); err == nil {
		t.Fatal("expected the retry to fail")
	}
	delete(f.failOn, "nft -f")
	_ = firstRuleset
	// The live state is unknown after a failed load, so nothing is confirmable
	// and nothing may be persisted; the watchdog restores the backup.
	if err := a.ConfirmFirewall(first.ID); !errors.Is(err, ErrNoPendingFirewall) {
		t.Fatalf("after a failed retry no confirmation may be accepted, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "nftables.conf")); err == nil {
		t.Fatal("nothing may be persisted after a failed retry")
	}
}

func TestApplyFirewallSequence(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	res, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatalf("apply firewall: %v", err)
	}
	if !res.Applied || res.Deadline.Before(time.Now()) {
		t.Fatalf("expected applied with a future deadline, got %+v", res)
	}
	// The safety order matters: check, then backup, then arm, then apply.
	for _, want := range []string{"nft --check", "backup", "fw-guard arm", "nft -f",
		"nft delete table inet filter", "nft delete table ip nat"} {
		if !f.didCall(want) {
			t.Fatalf("firewall apply did not call %q; calls: %v", want, f.calls)
		}
	}
	// The staged ruleset must be written; the boot file must NOT be (only on confirm).
	if _, err := os.Stat(filepath.Join(dir, "edge.nft."+res.ID)); err != nil {
		t.Fatal("staged ruleset not written")
	}
	if _, err := os.Stat(filepath.Join(dir, "nftables.conf")); !os.IsNotExist(err) {
		t.Fatal("boot config must not be written before confirm")
	}
}

func TestApplyFirewallAbortsOnBadCheck(t *testing.T) {
	f := newFake()
	f.failOn["nft --check"] = true
	a, _ := newFwApplier(t, f)
	if _, err := a.ApplyFirewall(testNode()); err == nil {
		t.Fatal("apply must abort when nft --check fails")
	}
	// Nothing risky should have run.
	if f.didCall("fw-guard arm") || f.didCall("nft -f") {
		t.Fatal("must not arm or apply when validation fails")
	}
}

func TestReapplyWhilePendingKeepsBackup(t *testing.T) {
	f := newFake()
	a, _ := newFwApplier(t, f)
	if _, err := a.ApplyFirewall(testNode()); err != nil {
		t.Fatal(err)
	}
	backups := f.count("backup")
	if backups != 1 {
		t.Fatalf("first apply must take exactly one backup, took %d", backups)
	}
	if _, err := a.ApplyFirewall(testNode()); err != nil {
		t.Fatal(err)
	}
	if f.count("backup") != backups {
		t.Fatal("a re-apply while unconfirmed must not overwrite the rollback backup")
	}
}

func TestStaleConfirmIsRejected(t *testing.T) {
	f := newFake()
	a, _ := newFwApplier(t, f)
	first, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ConfirmFirewall(first.ID); !errors.Is(err, ErrStaleFirewallConfirm) {
		t.Fatalf("confirming an older apply must fail, got %v", err)
	}
	if err := a.ConfirmFirewall(second.ID); err != nil {
		t.Fatalf("confirming the live apply: %v", err)
	}
}

func TestFailedFirstLoadKeepsGuardArmed(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	f.failOn["nft -f"] = true // e.g. a timeout after the kernel committed
	if _, err := a.ApplyFirewall(testNode()); err == nil {
		t.Fatal("expected the load to fail")
	}
	if f.didCall("fw-guard confirm") {
		t.Fatal("an ambiguous load must never disarm the watchdog")
	}
	if _, err := os.Stat(filepath.Join(dir, "fw-guard")); err != nil {
		t.Fatal("the guard must stay armed")
	}
}

func TestBackupDirIsPinned(t *testing.T) {
	if got := backupDir([]byte("Fertig: x\nBACKUP_DIR=/var/backups/edge-protection/20261120T000000Z\n")); got != "/var/backups/edge-protection/20261120T000000Z" {
		t.Fatalf("got %q", got)
	}
	if backupDir([]byte("BACKUP_DIR=relative/path\n")) != "" {
		t.Fatal("only absolute paths may be pinned")
	}
}

func TestFailedReapplyKeepsGuardArmed(t *testing.T) {
	f := newFake()
	a, _ := newFwApplier(t, f)
	if _, err := a.ApplyFirewall(testNode()); err != nil {
		t.Fatal(err)
	}
	f.failOn["nft -f"] = true
	if _, err := a.ApplyFirewall(testNode()); err == nil {
		t.Fatal("expected the re-apply to fail")
	}
	if f.didCall("fw-guard confirm") {
		t.Fatal("a failed re-apply must not disarm the guard")
	}
	if _, _, ok := a.PendingFirewall(); ok {
		t.Fatal("after a failed load nothing may remain confirmable")
	}
}

func TestFailedPersistKeepsChangePending(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	res, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "nftables.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.ConfirmFirewall(res.ID); err == nil {
		t.Fatal("confirm must fail when the boot config cannot be written")
	}
	if _, _, ok := a.PendingFirewall(); !ok {
		t.Fatal("a failed persist must leave the change pending so it can be retried or rolled back")
	}
}

func TestRefusedConfirmLeavesBootConfig(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	boot := filepath.Join(dir, "nftables.conf")
	if err := os.WriteFile(boot, []byte("old-ruleset\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	f.failOn["fw-guard confirm"] = true // the watchdog already rolled back
	if err := a.ConfirmFirewall(res.ID); err == nil {
		t.Fatal("confirm must fail when the guard refuses")
	}
	if got, _ := os.ReadFile(boot); string(got) != "old-ruleset\n" {
		t.Fatalf("a refused confirm must not touch the boot config, got %q", got)
	}
}

func TestApplyRefusedWhileExpiredChangeSettles(t *testing.T) {
	f := newFake()
	a, _ := newFwApplier(t, f)
	res, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	a.fwMu.Lock()
	a.fwExpires = time.Now().Add(-time.Second) // confirm window over
	a.fwMu.Unlock()
	if err := os.WriteFile(a.opts.GuardFile, []byte("state='rolling-back'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.ConfirmFirewall(res.ID); !errors.Is(err, ErrNoPendingFirewall) {
		t.Fatalf("confirm after the deadline must fail, got %v", err)
	}
	backups := f.count("backup")
	if _, err := a.ApplyFirewall(testNode()); !errors.Is(err, ErrFirewallSettling) {
		t.Fatalf("apply during rollback must be refused, got %v", err)
	}
	if f.count("backup") != backups {
		t.Fatal("no backup may be taken while the unconfirmed ruleset may still be live")
	}
}

func TestApplyRefusedWhenGuardArmedByEarlierProcess(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	if err := os.WriteFile(filepath.Join(dir, "fw-guard"), []byte("deadline=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyFirewall(testNode()); !errors.Is(err, ErrFirewallUnknownPending) {
		t.Fatalf("want ErrFirewallUnknownPending, got %v", err)
	}
	if f.didCall("fw-guard") {
		t.Fatal("the foreign guard must not be touched")
	}
}

func TestConfirmFirewallWithoutApplyIsRejected(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	if err := a.ConfirmFirewall("anything"); !errors.Is(err, ErrNoPendingFirewall) {
		t.Fatalf("want ErrNoPendingFirewall, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "nftables.conf")); err == nil {
		t.Fatal("nothing may be persisted without a pending apply")
	}
	if f.didCall("fw-guard confirm") {
		t.Fatal("watchdog must not be touched without a pending apply")
	}
}

func TestConfirmFirewallPersistsAndDisarms(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	if _, err := a.ApplyFirewall(testNode()); err != nil {
		t.Fatal(err)
	}
	id, _, ok := a.PendingFirewall()
	if !ok {
		t.Fatal("apply must leave a pending confirmation")
	}
	if err := a.ConfirmFirewall(id); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if err := a.ConfirmFirewall(id); !errors.Is(err, ErrNoPendingFirewall) {
		t.Fatalf("second confirm must report nothing pending, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "nftables.conf")); err != nil {
		t.Fatal("boot config must be written on confirm")
	}
	if !f.didCall("fw-guard confirm") {
		t.Fatal("confirm must disarm the watchdog")
	}
}

func TestApplyRollsBackWhenUnitInactive(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	orig := []byte("listen: original\n")
	os.WriteFile(filepath.Join(dir, "sentry.yml"), orig, 0o640)
	// Restart "succeeds" but the unit is not active afterwards.
	f.inactive["edge-sentry"] = true

	if _, err := a.Apply(testNode()); err == nil {
		t.Fatal("apply should fail when the unit is inactive after restart")
	}
	got, _ := os.ReadFile(filepath.Join(dir, "sentry.yml"))
	if string(got) != string(orig) {
		t.Fatal("config was not rolled back after inactive unit")
	}
}

func TestApplyFirewallUnchangedIsNoop(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	// Persist a boot config equal to what the node renders → unchanged.
	fw, _ := testNode().Firewall()
	ruleset, _ := fw.Render()
	if err := os.WriteFile(filepath.Join(dir, "nftables.conf"), []byte(ruleset), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Unchanged || res.Applied {
		t.Fatalf("unchanged firewall should be a no-op, got %+v", res)
	}
	if f.didCall("fw-guard arm") || f.didCall("nft -f") {
		t.Fatal("no watchdog or apply should run for an unchanged firewall")
	}
}

func TestConfirmedNodeIsRecordedAsActive(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	a.opts.ActiveNodePath = filepath.Join(dir, "firewall-active.json")
	res, err := a.ApplyFirewall(testNode())
	if err != nil {
		t.Fatal(err)
	}
	if len(a.ActiveFirewallNodes()) != 1 {
		t.Fatal("the pending node must count as active")
	}
	if err := a.ConfirmFirewall(res.ID); err != nil {
		t.Fatal(err)
	}
	fresh := New(a.opts) // a restarted edged
	if got := fresh.ActiveFirewallNodes(); len(got) != 1 || got[0].WAN != testNode().WAN {
		t.Fatalf("the confirmed node must survive a restart, got %+v", got)
	}
}

func TestActiveRecordKeepsUncompactedNodes(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	a.opts.ActiveNodePath = filepath.Join(dir, "firewall-active.json")
	nodeA := testNode()
	if err := a.recordActive(nodeA); err != nil {
		t.Fatal(err)
	}
	nodeB := testNode()
	nodeB.WAN = "eth1"
	if err := a.setPending(&nodeB); err != nil { // B pending; compaction after its confirm "failed"
		t.Fatal(err)
	}
	nodeC := testNode()
	nodeC.WAN = "eth2"
	if err := a.setPending(&nodeC); err != nil {
		t.Fatal(err)
	}
	wans := map[string]bool{}
	for _, n := range New(a.opts).ActiveFirewallNodes() {
		wans[n.WAN] = true
	}
	if !wans["eth0"] || !wans["eth1"] || !wans["eth2"] {
		t.Fatalf("no possibly live node may be dropped, got %v", wans)
	}
}

func TestApplyRefusedWithoutRestorableBootSnapshot(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	if err := os.WriteFile(filepath.Join(dir, "nftables.conf"), []byte("old\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "backup-boot.conf"))
	if err := os.Symlink("/nonexistent", filepath.Join(dir, "backup-boot.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyFirewall(testNode()); err == nil {
		t.Fatal("an apply whose backup cannot restore the boot config must be refused")
	}
}

func httpNode(host string) registry.Node {
	n := testNode()
	n.Services = append(n.Services, model.Service{
		Name: "web", Enabled: true, Protocol: model.ProtocolHTTP,
		Listen:    []model.ListenAddr{{Port: 443}},
		Hostnames: []string{host},
		Endpoints: []model.Endpoint{{Name: "app", Host: "10.0.0.3", Port: 8080, Transport: model.TransportWireGuard, Tunnel: "wg0"}},
	})
	return n
}

func TestApplyLeavesCaddyAloneWithoutCaddy(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	_ = os.Remove(filepath.Join(dir, "Caddyfile"))
	if _, err := a.Apply(httpNode("app.example.net")); err != nil {
		t.Fatal(err)
	}
	if f.didCall("caddy") {
		t.Fatal("caddy touched on a node without Caddy")
	}
}

func TestApplyRendersAndReloadsCaddy(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	res, err := a.Apply(httpNode("app.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "edge.caddy"))
	if err != nil || !strings.Contains(string(b), "\napp.example.net {") || !strings.Contains(string(b), "reverse_proxy 10.0.0.3:8080") {
		t.Fatalf("sites file: %v\n%s", err, b)
	}
	if !f.didCall("caddy adapt --adapter caddyfile") || !f.didCall("systemctl reload caddy") {
		t.Fatalf("caddy not validated and reloaded: %v", f.calls)
	}
	if len(res.Reloaded) == 0 || res.Reloaded[len(res.Reloaded)-1] != "caddy" {
		t.Fatalf("result: %+v", res)
	}

	// A refused reload restores the previous sites.
	f.failOn = map[string]bool{"systemctl reload": true}
	f.mu.Lock()
	before := len(f.calls)
	f.mu.Unlock()
	changed := httpNode("other.example.net")
	changed.Services[0].Endpoints[0].Host = "10.0.0.9" // a sentry/gate change in the same apply
	if _, err := a.Apply(changed); err == nil {
		t.Fatal("expected the failed reload to fail the apply")
	}
	if f.didCallAfter(before, "systemctl restart") {
		t.Fatal("a refused caddy reload restarted a unit or applied sentry/gate")
	}
	if b2, _ := os.ReadFile(filepath.Join(dir, "edge.caddy")); string(b2) != string(b) {
		t.Fatalf("sites not rolled back:\n%s", b2)
	}

	// Removing the last HTTP service clears the sites.
	f.failOn = nil
	if _, err := a.Apply(testNode()); err != nil {
		t.Fatal(err)
	}
	if b3, _ := os.ReadFile(filepath.Join(dir, "edge.caddy")); strings.Contains(string(b3), "# service web") {
		t.Fatalf("sites not cleared:\n%s", b3)
	}
}

func TestCaddyPreflightRefusesMissingImport(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	_ = os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte("edge.example.net {\n}\n# import "+filepath.Join(dir, "edge.caddy")+"\n"), 0o644)
	if _, err := a.Apply(httpNode("app.example.net")); err == nil || !strings.Contains(err.Error(), "does not import") {
		t.Fatalf("missing import accepted: %v", err)
	}
	if f.didCall("systemctl reload caddy") {
		t.Fatal("caddy reloaded despite a failed preflight")
	}
}

func TestApplyWebWritesCertificatesAndPrunes(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	chain, key := selfSigned(t, "app.example.net")
	cert, err := registry.ParseCertificate("app", chain, key)
	if err != nil {
		t.Fatal(err)
	}
	n := httpNode("app.example.net")
	n.Web.Certificates = []registry.Certificate{cert}
	web := &n.Services[len(n.Services)-1]
	web.TLS = model.TLS{Mode: model.TLSCertificate, Certificate: "app"}
	if err := (registry.WebSecrets{Keys: map[string]string{"app": key}}).Save(filepath.Join(dir, "web-secrets.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyWeb(n); err != nil {
		t.Fatal(err)
	}
	live, _ := os.ReadFile(filepath.Join(dir, "edge.caddy"))
	files, _ := filepath.Glob(filepath.Join(dir, "certs", "app-*"))
	if len(files) != 2 || !strings.Contains(string(live), "tls "+strings.TrimSuffix(files[0], ".key")) {
		t.Fatalf("certificate files %v not referenced:\n%s", files, live)
	}
	for _, p := range files {
		if b, _ := os.ReadFile(p); strings.HasSuffix(p, ".key") && string(b) != key {
			t.Fatal("private key not written")
		}
	}
	// Back to automatic certificates: the files go.
	web.TLS = model.TLS{}
	if _, err := a.ApplyWeb(n); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "certs", "*")); len(files) != 0 {
		t.Fatalf("stale certificate files kept: %v", files)
	}
}

func TestFailedGateRestoresCaddy(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	if _, err := a.Apply(httpNode("app.example.net")); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "edge.caddy"))
	f.failOn = map[string]bool{"systemctl restart": true}
	changed := httpNode("other.example.net")
	changed.Services[0].Endpoints[0].Host = "10.0.0.9" // forces a sentry/gate restart that fails
	_, err := a.Apply(changed)
	if err == nil {
		t.Fatal("expected the failed restart to fail the apply")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "edge.caddy")); string(after) != string(before) {
		t.Fatalf("caddy sites not restored:\n%s", after)
	}
}

func selfSigned(t *testing.T, names ...string) (string, string) {
	t.Helper()
	c, k, err := registry.SelfSigned(names...)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func TestApplyWebKeepsUnappliedServicesOut(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	a.opts.CaddyServices = filepath.Join(dir, "caddy-services.json")
	if _, err := a.Apply(httpNode("app.example.net")); err != nil {
		t.Fatal(err)
	}
	draft := httpNode("draft.example.net") // saved, not applied
	draft.Web.Domain = "edge.example.net"
	if _, err := a.ApplyWeb(draft); err != nil {
		t.Fatal(err)
	}
	live, _ := os.ReadFile(filepath.Join(dir, "edge.caddy"))
	if !strings.Contains(string(live), "app.example.net {") || strings.Contains(string(live), "draft.example.net") || !strings.Contains(string(live), "edge.example.net {") {
		t.Fatalf("web apply did not keep the applied sites:\n%s", live)
	}
}

func TestImportsSitesMatchesShippedGlob(t *testing.T) {
	main, err := os.ReadFile("../../deploy/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if importPattern(main, registry.CaddyFile) == "" {
		t.Fatal("the shipped Caddyfile does not import the rendered one")
	}
}

func TestApplyWebBeforeFirstServicesApplyKeepsLegacySites(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	a.opts.CaddyServices = filepath.Join(dir, "caddy-services.json") // not written yet
	a.opts.LegacySites = filepath.Join(dir, "caddy-sites.caddy")
	_ = os.WriteFile(a.opts.LegacySites, []byte("app.example.net {\n}\n"), 0o644)
	if _, err := a.ApplyWeb(httpNode("draft.example.net")); err != nil {
		t.Fatal(err)
	}
	live, _ := os.ReadFile(filepath.Join(dir, "edge.caddy"))
	if strings.Contains(string(live), "draft.example.net") || !strings.Contains(string(live), "import "+a.opts.LegacySites) {
		t.Fatalf("unapplied draft live or legacy sites dropped:\n%s", live)
	}
}

func TestRenderUsesCurrentWeb(t *testing.T) {
	f := newFake()
	a, dir := newApplier(t, f)
	a.opts.CurrentWeb = func() registry.Web { return registry.Web{Domain: "new.example.net"} }
	stale := httpNode("app.example.net")
	stale.Web.Domain = "old.example.net" // read before a web change
	if _, err := a.Apply(stale); err != nil {
		t.Fatal(err)
	}
	live, _ := os.ReadFile(filepath.Join(dir, "edge.caddy"))
	if strings.Contains(string(live), "old.example.net") || !strings.Contains(string(live), "new.example.net {") {
		t.Fatalf("services apply reloaded a stale domain:\n%s", live)
	}
}

func TestIPv6BackendEnablesForwardingWithAcceptRA(t *testing.T) {
	f := newFake()
	a, dir := newFwApplier(t, f)
	a.opts.SysctlIPv6 = filepath.Join(dir, "98-ipv6.conf")

	if _, err := a.ApplyFirewall(testNode()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.opts.SysctlIPv6); err == nil || f.didCall("sysctl") {
		t.Fatal("no IPv6 backend: IPv6 forwarding must stay untouched")
	}

	n := testNode()
	n.Services = append(n.Services, model.Service{
		Name: "bedrock", Enabled: true, Protocol: model.ProtocolMinecraftBedrock,
		Listen:    []model.ListenAddr{{Port: 19132}},
		Endpoints: []model.Endpoint{{Name: "v6", Host: "fd66::2", Port: 19132, Transport: model.TransportWireGuard, Tunnel: "wg0"}},
	})
	if _, err := a.ApplyFirewall(n); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(a.opts.SysctlIPv6)
	if err != nil {
		t.Fatal(err)
	}
	ra := strings.Index(string(conf), "net.ipv6.conf.eth0.accept_ra = 2")
	fwd := strings.Index(string(conf), "net.ipv6.conf.all.forwarding = 1")
	if ra < 0 || fwd < 0 || ra > fwd {
		t.Fatalf("accept_ra=2 must come before forwarding:\n%s", conf)
	}
	if !f.didCall("sysctl -q -p") {
		t.Fatal("the sysctl file was not loaded")
	}
}
