// Package apply turns a stored registry into running configuration: it renders
// the edge-sentry and gate configs, validates them, writes them, and restarts
// the services — with a backup taken first so a failed restart rolls back
// instead of leaving the edge down.
//
// Firewall changes are applied separately (firewall.go) under a commit/confirm
// guard, because a bad ruleset can lock an administrator out.
package apply

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/proxy"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// Runner executes external commands. Abstracted so the applier can be tested
// without touching systemd or the real binaries.
type Runner interface {
	// Run executes name with args and returns combined output.
	Run(name string, args ...string) ([]byte, error)
	// RunStdin executes name with args, feeding stdin.
	RunStdin(stdin []byte, name string, args ...string) ([]byte, error)
}

// Options configures an Applier. Paths and unit names default to the live
// layout when zero.
type Options struct {
	SentryConfig string // default /etc/edge-protection/sentry.yml
	GateConfig   string // default /etc/gate/config.yml
	SentryBin    string // default /usr/local/sbin/edge-sentry (for --check)
	SentryUnit   string // default edge-sentry
	GateUnit     string // default gate
	CaddyFile    string // default registry.CaddyFile, imported by the main Caddyfile
	CertDir      string // default registry.CertDir
	CaddyBin     string // default caddy (for adapt)
	CaddyUnit    string // default caddy
	CaddyMain    string // default /etc/caddy/Caddyfile, must import CaddyFile
	CaddyGroup   string // default caddy, the user that owns the rendered files
	WebSecrets   string // web-secrets.json; empty renders without secrets (tests)
	// CaddyServices records the services of the last applied node, so a web
	// settings change never puts unapplied service drafts live. Empty keeps none.
	CaddyServices string
	// CurrentWeb returns the saved web settings. Every Caddy render uses it
	// under the Caddy lock, so a Services apply that read its node before a
	// web change cannot reload the old domain.
	CurrentWeb func() registry.Web
	// LegacySites is the sites file of releases before the web settings; until
	// the first Services apply records its services, it is imported as is.
	LegacySites string

	// Firewall apply. NftBin/FwGuard/Backup are the external commands; NftStage
	// is where the rendered ruleset is written for `nft -f`; NftPersist is the
	// boot-time file rewritten on confirm; LegacyTables are the hand-maintained
	// tables removed during the one-time migration ({family, name} pairs).
	NftBin  string
	FwGuard string
	// ActiveNodePath records the node whose firewall was last confirmed, so
	// the management ranges it admits stay protected from blocks even after
	// the registry has moved on. Empty disables the record.
	ActiveNodePath string
	// BackupRuleset is the runtime ruleset captured by Backup, which the
	// watchdog restores; an apply is refused unless it exists and validates.
	BackupRuleset string
	// BackupBoot is the boot config inside that backup; it must be a regular
	// file whenever the node has a boot config, so a rollback can repair it.
	BackupBoot string
	// GuardLock is fw-guard's lock file, held across backup, arm and the live
	// load so a manual rollback cannot interleave with an apply.
	GuardLock string
	// GuardFile is fw-guard's state file. Its presence without a pending
	// apply in memory means an unconfirmed change survived an edged restart.
	GuardFile  string
	Backup     string
	NftStage   string
	NftPersist string
	// SysctlIPv6 is written once an IPv6 backend exists, to turn on IPv6
	// forwarding; default /etc/sysctl.d/98-edge-protection-ipv6.conf.
	SysctlIPv6    string
	LegacyTables  [][2]string
	ConfirmWindow time.Duration

	Runner Runner
	Log    *slog.Logger
}

func (o Options) withDefaults() Options {
	if o.SentryConfig == "" {
		o.SentryConfig = "/etc/edge-protection/sentry.yml"
	}
	if o.GateConfig == "" {
		o.GateConfig = "/etc/gate/config.yml"
	}
	if o.SentryBin == "" {
		o.SentryBin = "/usr/local/sbin/edge-sentry"
	}
	if o.SentryUnit == "" {
		o.SentryUnit = "edge-sentry"
	}
	if o.GateUnit == "" {
		o.GateUnit = "gate"
	}
	if o.CaddyFile == "" {
		o.CaddyFile = registry.CaddyFile
	}
	if o.CertDir == "" {
		o.CertDir = registry.CertDir
	}
	if o.CaddyGroup == "" {
		o.CaddyGroup = "caddy"
	}
	if o.CaddyBin == "" {
		o.CaddyBin = "caddy"
	}
	if o.CaddyUnit == "" {
		o.CaddyUnit = "caddy"
	}
	if o.CaddyMain == "" {
		o.CaddyMain = "/etc/caddy/Caddyfile"
	}
	if o.NftBin == "" {
		o.NftBin = "nft"
	}
	if o.BackupBoot == "" {
		o.BackupBoot = "/var/backups/edge-protection/latest/etc/etc/nftables.conf"
	}
	if o.BackupRuleset == "" {
		o.BackupRuleset = "/var/backups/edge-protection/latest/state/nft-ruleset.nft"
	}
	if o.GuardLock == "" {
		o.GuardLock = "/run/edge-protection/fwguard/.lock"
	}
	if o.GuardFile == "" {
		o.GuardFile = "/run/edge-protection/fwguard/fw-guard"
	}
	if o.FwGuard == "" {
		o.FwGuard = "/usr/local/sbin/fw-guard.sh"
	}
	if o.Backup == "" {
		o.Backup = "/usr/local/sbin/backup.sh"
	}
	if o.NftStage == "" {
		o.NftStage = "/etc/edge-protection/edge.nft"
	}
	if o.NftPersist == "" {
		o.NftPersist = "/etc/nftables.conf"
	}
	if o.SysctlIPv6 == "" {
		o.SysctlIPv6 = "/etc/sysctl.d/98-edge-protection-ipv6.conf"
	}
	if o.LegacyTables == nil {
		o.LegacyTables = [][2]string{{"inet", "filter"}, {"ip", "nat"}}
	}
	if o.ConfirmWindow <= 0 {
		o.ConfirmWindow = 5 * time.Minute
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return o
}

// Applier renders and applies the sentry and gate configuration.
type Applier struct {
	opts Options

	// caddyMu serialises Caddy applies from Services and the web settings.
	caddyMu sync.Mutex

	// fwMu guards the pending firewall apply: the exact ruleset that went live
	// and the moment the watchdog rolls it back.
	fwMu      sync.Mutex
	fwPending []byte
	fwID      string
	fwExpires time.Time
	fwNode    *registry.Node // node of the pending apply
	fwStage   string         // staging file of the pending apply
	// fwUnrecorded is a confirmed node whose active record could not be
	// written; no further apply is accepted until it is.
	fwUnrecorded *registry.Node

	activeMu sync.Mutex // separate from fwMu: read on every block check
	active   []registry.Node
}

// ActiveFirewallNodes returns the nodes whose firewall is live or may be
// restored: the last confirmed one and a pending one. Their management ranges
// must never be blocked.
func (a *Applier) ActiveFirewallNodes() []registry.Node {
	a.activeMu.Lock()
	defer a.activeMu.Unlock()
	if a.active == nil && a.opts.ActiveNodePath != "" {
		if b, err := os.ReadFile(a.opts.ActiveNodePath); err == nil {
			var nodes []registry.Node
			if json.Unmarshal(b, &nodes) == nil {
				a.active = nodes
			}
		}
	}
	return append([]registry.Node(nil), a.active...)
}

// recordActive stores the nodes whose firewall is live or may be restored,
// durably, so their management ranges stay protected across restarts.
func (a *Applier) recordActive(nodes ...registry.Node) error {
	if a.opts.ActiveNodePath != "" {
		b, err := json.Marshal(nodes)
		if err != nil {
			return err
		}
		if err := writeAtomic(a.opts.ActiveNodePath, b); err != nil {
			return err
		}
	}
	a.activeMu.Lock()
	a.active = nodes
	a.activeMu.Unlock()
	return nil
}

// recordConfirmed stores node as the only active firewall node.
func (a *Applier) recordConfirmed(node registry.Node) error { return a.recordActive(node) }

// setPending records the pending apply's node next to the last confirmed one,
// in memory and on disk, before anything goes live.
// Earlier entries are kept: until a confirm compacts the list, any of them
// may be the live ruleset or the watchdog's rollback target.
// The first entry (the confirmed node, the watchdog's rollback target) is
// pinned; identical retries are not added twice.
func (a *Applier) setPending(node *registry.Node) error {
	nodes := a.ActiveFirewallNodes()
	nb, err := json.Marshal(node)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if b, _ := json.Marshal(n); string(b) == string(nb) {
			return nil
		}
	}
	nodes = append(nodes, *node)
	if len(nodes) > maxActiveNodes {
		nodes = append(nodes[:1:1], nodes[len(nodes)-maxActiveNodes+1:]...)
	}
	return a.recordActive(nodes...)
}

// maxActiveNodes bounds the active record; it only grows while confirms keep
// failing to compact it.
const maxActiveNodes = 8

// New builds an Applier.
func New(opts Options) *Applier { return &Applier{opts: opts.withDefaults()} }

// Rendered holds the generated configuration as bytes, ready to write.
type Rendered struct {
	Sentry []byte
	Gate   []byte
	// Caddy is the rendered Caddyfile with secrets hidden, for previews.
	Caddy []byte
}

// Render produces the sentry, gate and (redacted) Caddy configuration.
func Render(node registry.Node) (Rendered, error) {
	sc, err := node.Sentry()
	if err != nil {
		return Rendered{}, fmt.Errorf("rendering sentry config: %w", err)
	}
	sentryYAML, err := yaml.Marshal(sc)
	if err != nil {
		return Rendered{}, err
	}
	gc, err := node.Gate()
	if err != nil {
		return Rendered{}, fmt.Errorf("rendering gate config: %w", err)
	}
	gateYAML, err := yaml.Marshal(gc)
	if err != nil {
		return Rendered{}, err
	}
	cc, err := node.Caddy(nil)
	if err != nil {
		return Rendered{}, fmt.Errorf("rendering caddy config: %w", err)
	}
	return Rendered{Sentry: sentryYAML, Gate: gateYAML, Caddy: cc.File}, nil
}

// Validate renders the config and checks the sentry config with the binary's
// own --check, without touching anything live. A nil error means an apply is
// expected to succeed.
func (a *Applier) Validate(node registry.Node) error {
	r, err := Render(node)
	if err != nil {
		return err
	}
	if err := a.checkSentry(r.Sentry); err != nil {
		return err
	}
	cc, err := a.renderCaddy(node)
	if err != nil {
		return err
	}
	return a.checkCaddy(cc)
}

// caddyManaged reports whether the node runs Caddy at all; a node without it
// (no dashboard) is left alone.
func (a *Applier) caddyManaged() bool {
	_, err := os.Stat(a.opts.CaddyMain)
	return err == nil
}

// renderCaddy renders the Caddy config with the real secrets.
func (a *Applier) renderCaddy(node registry.Node) (registry.CaddyConfig, error) {
	if a.opts.CurrentWeb != nil {
		node.Web = a.opts.CurrentWeb()
	}
	var sec registry.WebSecrets
	if a.opts.WebSecrets != "" {
		var err error
		if sec, err = registry.LoadWebSecrets(a.opts.WebSecrets); err != nil {
			return registry.CaddyConfig{}, fmt.Errorf("reading web secrets: %w", err)
		}
	}
	return node.Caddy(&sec)
}

// checkCaddy adapts the main Caddyfile with the rendered config in place of
// the live one, which is what Caddy will load. adapt, not validate: validate
// opens the log files, which edged's sandbox cannot write.
func (a *Applier) checkCaddy(cc registry.CaddyConfig) error {
	if !a.caddyManaged() {
		return nil
	}
	main, err := os.ReadFile(a.opts.CaddyMain)
	pattern := ""
	if err == nil {
		pattern = importPattern(main, a.opts.CaddyFile)
	}
	// A Caddyfile restored from an older backup lacks the import, and a reload would then serve the old sites.
	if pattern == "" {
		return fmt.Errorf("%s does not import %s; reinstall it from the release (deploy/caddy/Caddyfile)", a.opts.CaddyMain, a.opts.CaddyFile)
	}
	dir, err := os.MkdirTemp("", "caddy-check-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	rendered, combined := filepath.Join(dir, "rendered"), filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(rendered, cc.File, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(combined, bytes.Replace(main, []byte("import "+pattern), []byte("import "+rendered), 1), 0o600); err != nil {
		return err
	}
	if out, err := a.opts.Runner.Run(a.opts.CaddyBin, "adapt", "--adapter", "caddyfile", "--config", combined); err != nil {
		return fmt.Errorf("caddy config invalid: %s", string(out))
	}
	return nil
}

// applyCaddy writes the certificate files and the Caddyfile and reloads Caddy.
// Certificate files carry a content hash in their name, so a running config
// never sees one change under it. undo restores the previous Caddyfile.
func (a *Applier) applyCaddy(cc registry.CaddyConfig) (act action, undo func(), err error) {
	undo = func() {}
	if !a.caddyManaged() {
		return actionNone, undo, nil
	}
	// Owned by the caddy user alone: the caddy group also holds Alloy, which
	// reads the access log and must not read credentials or keys.
	perm := filePerm{uid: -1, gid: -1, mode: 0o600}
	if u, err := user.Lookup(a.opts.CaddyGroup); err == nil {
		perm.uid, _ = strconv.Atoi(u.Uid)
		perm.gid, _ = strconv.Atoi(u.Gid)
	}
	if os.Geteuid() != 0 {
		perm.uid, perm.gid = -1, -1 // tests
	}
	for path, content := range cc.Files {
		rel, err := filepath.Rel(registry.CertDir, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return actionNone, undo, fmt.Errorf("certificate path %s outside %s", path, registry.CertDir)
		}
		if err := writeAtomicPerm(filepath.Join(a.opts.CertDir, rel), content, perm); err != nil {
			return actionNone, undo, fmt.Errorf("writing certificate: %w", err)
		}
	}
	prev, prevErr := os.ReadFile(a.opts.CaddyFile)
	file := cc.File
	if a.opts.CertDir != registry.CertDir {
		file = bytes.ReplaceAll(file, []byte(registry.CertDir), []byte(a.opts.CertDir))
	}
	if prevErr != nil {
		// applyOne needs an existing file to compare and restore.
		if err := writeAtomicPerm(a.opts.CaddyFile, nil, perm); err != nil {
			return actionNone, undo, fmt.Errorf("applying caddy: %w", err)
		}
	}
	act, err = a.applyOne(a.opts.CaddyFile, file, a.opts.CaddyUnit, func(_, _ []byte) bool { return true })
	if err != nil {
		// systemctl only says the reload failed; Caddy's reason is in its journal.
		why, _ := a.opts.Runner.Run("journalctl", "-u", a.opts.CaddyUnit, "-n", "3", "-o", "cat", "--no-pager")
		return actionNone, undo, fmt.Errorf("applying caddy: %w\n%s", err, bytes.TrimSpace(why))
	}
	if act != actionNone {
		undo = func() {
			if writeAtomicPerm(a.opts.CaddyFile, prev, perm) == nil {
				_, _ = a.opts.Runner.Run("systemctl", "reload", a.opts.CaddyUnit)
			}
		}
	}
	return act, undo, nil
}

// pruneCerts removes certificate files the live Caddyfile no longer names.
func (a *Applier) pruneCerts() {
	live, err := os.ReadFile(a.opts.CaddyFile)
	if err != nil {
		return
	}
	entries, _ := os.ReadDir(a.opts.CertDir)
	for _, e := range entries {
		p := filepath.Join(a.opts.CertDir, e.Name())
		if !bytes.Contains(live, []byte(p)) {
			_ = os.Remove(p)
		}
	}
}

// ApplyWeb renders and reloads only Caddy, for changes to the dashboard
// domain and certificate settings. Sites come from the last applied services.
func (a *Applier) ApplyWeb(node registry.Node) (Result, error) {
	a.caddyMu.Lock()
	defer a.caddyMu.Unlock()
	legacy := false
	if a.opts.CaddyServices == "" {
		// No record kept (tests): render the node as given.
	} else if b, err := os.ReadFile(a.opts.CaddyServices); err == nil {
		var applied []model.Service
		if err := json.Unmarshal(b, &applied); err != nil {
			return Result{}, fmt.Errorf("reading applied services: %w", err)
		}
		node.Services = applied
	} else {
		// No Services apply since the upgrade: the saved HTTP services may be
		// unapplied drafts, so the live sites come from the old sites file.
		kept := node.Services[:0:0]
		for _, s := range node.Services {
			if s.Protocol != model.ProtocolHTTP {
				kept = append(kept, s)
			}
		}
		node.Services = kept
		_, err := os.Stat(a.opts.LegacySites)
		legacy = a.opts.LegacySites != "" && err == nil
	}
	cc, err := a.renderCaddy(node)
	if err != nil {
		return Result{}, err
	}
	if legacy {
		cc.File = append(cc.File, []byte("\n# HTTP services as last applied before the upgrade\nimport "+a.opts.LegacySites+"\n")...)
	}
	if err := a.checkCaddy(cc); err != nil {
		return Result{}, err
	}
	var res Result
	act, _, err := a.applyCaddy(cc)
	if err != nil {
		return res, err
	}
	res.add(a.opts.CaddyUnit, act)
	a.pruneCerts()
	res.At = time.Now()
	return res, nil
}

// importPattern returns the path or glob of the Caddyfile's active import
// line that matches file, or "".
func importPattern(caddyfile []byte, file string) string {
	for _, line := range strings.Split(string(caddyfile), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "import" {
			if ok, _ := filepath.Match(f[1], file); ok {
				return f[1]
			}
		}
	}
	return ""
}

// checkSentry writes the rendered sentry config to a temp file and runs the
// sentry binary's --check against it.
func (a *Applier) checkSentry(sentryYAML []byte) error {
	tmp, err := os.CreateTemp("", "sentry-check-*.yml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(sentryYAML); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if out, err := a.opts.Runner.Run(a.opts.SentryBin, "--config", tmp.Name(), "--check"); err != nil {
		return fmt.Errorf("sentry config invalid: %s", string(out))
	}
	return nil
}

// Result reports what an apply changed.
type Result struct {
	Restarted []string  `json:"restarted"`
	Reloaded  []string  `json:"reloaded,omitempty"`
	At        time.Time `json:"at"`
}

// Apply validates, backs up, writes and restarts. On any restart failure it
// restores the backup and restarts again, so a bad config cannot leave a
// service down. The order — sentry then gate — matches the data path direction;
// both are validated up front so a failure aborts before anything is written.
func (a *Applier) Apply(node registry.Node) (Result, error) { return a.ApplyWith(node, nil) }

// ApplyWith is Apply with an authorisation check, run after validation and
// right before the first live write, so a caller revoked meanwhile cannot
// commit.
func (a *Applier) ApplyWith(node registry.Node, authorize func() error) (Result, error) {
	r, err := Render(node)
	if err != nil {
		return Result{}, err
	}
	if err := a.checkSentry(r.Sentry); err != nil {
		return Result{}, err
	}
	a.caddyMu.Lock()
	defer a.caddyMu.Unlock()
	cc, err := a.renderCaddy(node)
	if err != nil {
		return Result{}, err
	}
	if err := a.checkCaddy(cc); err != nil {
		return Result{}, err
	}
	if authorize != nil {
		if err := authorize(); err != nil {
			return Result{}, err
		}
	}

	var res Result
	// Caddy goes first: a hostname clash is only found by its reload, and
	// failing there leaves sentry and gate untouched. Caddy refuses a bad
	// config while keeping the old one.
	act, undoCaddy, err := a.applyCaddy(cc)
	if err != nil {
		return res, err
	}
	res.add(a.opts.CaddyUnit, act)

	// Sentry applies route-only changes on reload, keeping players connected.
	act, err = a.applyOne(a.opts.SentryConfig, r.Sentry, a.opts.SentryUnit, sentryReloadable)
	if err != nil {
		undoCaddy()
		return res, fmt.Errorf("applying sentry: %w", err)
	}
	res.add(a.opts.SentryUnit, act)

	// Gate.
	act, err = a.applyOne(a.opts.GateConfig, r.Gate, a.opts.GateUnit, nil)
	if err != nil {
		undoCaddy()
		return res, fmt.Errorf("applying gate: %w", err)
	}
	res.add(a.opts.GateUnit, act)

	a.pruneCerts()
	if a.opts.CaddyServices != "" {
		if b, err := json.Marshal(node.Services); err == nil {
			if err := writeAtomicPerm(a.opts.CaddyServices, b, filePerm{uid: -1, gid: -1, mode: 0o600}); err != nil && a.opts.Log != nil {
				a.opts.Log.Warn("recording applied services for Caddy failed", "err", err)
			}
		}
	}
	res.At = time.Now()
	return res, nil
}

// applyOne backs up path, writes content, restarts unit, and verifies the unit
// is active — restoring the backup and restarting on any failure. It captures
// the target's ownership and mode before writing and preserves them on every
// write, including the rollback: sentry.yml is root:edge-sentry and gate's
// config is root:gate, and a rewrite that drops the group leaves the service
// unable to read its own config — which is exactly how the first apply broke.
//
// An unchanged config on a running unit is left alone, and a change that
// reloadable accepts is applied with a reload instead of a restart.
func (a *Applier) applyOne(path string, content []byte, unit string, reloadable func(old, next []byte) bool) (action, error) {
	old, readErr := os.ReadFile(path)
	if readErr == nil && bytes.Equal(old, content) && a.verifyActive(unit) == nil {
		return actionNone, nil
	}
	act := actionRestart
	if readErr == nil && reloadable != nil && reloadable(old, content) && a.verifyActive(unit) == nil {
		act = actionReload
	}

	perm := statPerm(path)
	backup, hadBackup, err := a.backup(path)
	if err != nil {
		return actionNone, err
	}
	if err := writeAtomicPerm(path, content, perm); err != nil {
		return actionNone, err
	}
	verb := "restart"
	if act == actionReload {
		verb = "reload"
	}
	if out, err := a.opts.Runner.Run("systemctl", verb, unit); err != nil {
		a.opts.Log.Warn(verb+" failed, rolling back", "unit", unit, "err", err)
		a.rollback(path, backup, hadBackup, unit, perm, act)
		return actionNone, fmt.Errorf("%w: %s", err, string(out))
	}
	// A service can accept a restart and then exit on a bad config; confirm it
	// actually stayed up.
	if err := a.verifyActive(unit); err != nil {
		a.opts.Log.Warn("unit not active after "+verb+", rolling back", "unit", unit)
		a.rollback(path, backup, hadBackup, unit, perm, act)
		return actionNone, err
	}
	return act, nil
}

type action int

const (
	actionNone action = iota
	actionRestart
	actionReload
)

func (r *Result) add(unit string, act action) {
	switch act {
	case actionRestart:
		r.Restarted = append(r.Restarted, unit)
	case actionReload:
		r.Reloaded = append(r.Reloaded, unit)
	}
}

// sentryReloadable reports whether edge-sentry can take the new config on
// SIGHUP: both parse and only the routes differ.
func sentryReloadable(old, next []byte) bool {
	a, err := proxy.ParseFile(old, "current")
	if err != nil {
		return false
	}
	b, err := proxy.ParseFile(next, "rendered")
	if err != nil {
		return false
	}
	return proxy.RoutesOnlyDiffer(*a, *b)
}

func (a *Applier) backup(path string) (backupPath string, existed bool, err error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	bp := path + ".bak"
	if err := os.WriteFile(bp, data, 0o640); err != nil {
		return "", false, err
	}
	return bp, true, nil
}

// rollback restores the previous file. After a refused reload the unit still
// runs the old config, so it is reloaded rather than restarted, which would
// drop every connection; a unit that went down is restarted.
func (a *Applier) rollback(path, backup string, hadBackup bool, unit string, perm filePerm, act action) {
	if hadBackup {
		if data, err := os.ReadFile(backup); err == nil {
			_ = writeAtomicPerm(path, data, perm)
		}
	}
	if act == actionReload && a.verifyActive(unit) == nil {
		_, _ = a.opts.Runner.Run("systemctl", "reload", unit)
		return
	}
	_ = a.restart(unit)
}

func (a *Applier) restart(unit string) error {
	if out, err := a.opts.Runner.Run("systemctl", "restart", unit); err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}

func (a *Applier) verifyActive(unit string) error {
	// systemctl is-active returns non-zero and "failed"/"inactive" when down.
	out, err := a.opts.Runner.Run("systemctl", "is-active", unit)
	if err != nil {
		return fmt.Errorf("%s is not active: %s", unit, string(out))
	}
	return nil
}

// filePerm is a target file's ownership and mode, captured so a rewrite can
// preserve them. uid/gid of -1 mean "leave as the writing process".
type filePerm struct {
	uid, gid int
	mode     os.FileMode
}

// statPerm reads a file's ownership and mode. For a file that does not exist yet
// it returns a safe default (0640, current process owner).
func statPerm(path string) filePerm {
	p := filePerm{uid: -1, gid: -1, mode: 0o640}
	if fi, err := os.Stat(path); err == nil {
		p.mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			p.uid, p.gid = int(st.Uid), int(st.Gid)
		}
	}
	return p
}

// writeAtomic writes content via a temp file and rename, with default perms.
func writeAtomic(path string, content []byte) error {
	return writeAtomicPerm(path, content, filePerm{uid: -1, gid: -1, mode: 0o640})
}

// writeAtomicPerm writes content atomically, applying the given ownership and
// mode to the new file before the rename so the result is never briefly
// world-readable or owned wrong.
func writeAtomicPerm(path string, content []byte, perm filePerm) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writeSynced(tmp, content, perm.mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm.mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if perm.uid >= 0 && perm.gid >= 0 {
		if err := os.Chown(tmp, perm.uid, perm.gid); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// Sync the directory so the rename itself survives a power cut.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeSynced(path string, content []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
