package apply

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/AveGamers/edge-protection/internal/firewall"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/AveGamers/edge-protection/internal/registry"
)

// The firewall apply follows the commit/confirm pattern, because a bad rule can
// drop the very SSH session applying it. The sequence is: render, `nft --check`,
// take a fresh backup (what the watchdog rolls back to), arm the fw-guard
// watchdog, apply the new ruleset, and remove the legacy hand-maintained tables.
// The change is now live but *unconfirmed*: if the operator can still reach the
// box they confirm within the window and the boot-time file is rewritten; if not
// — because the change cut them off — the watchdog restores the backup on its
// own. The boot-time file is only rewritten on confirm, so a rollback leaves a
// consistent on-disk config too.

// FirewallResult reports the outcome of a firewall apply. Unchanged means the
// rendered ruleset matches the boot config and no apply is pending, so nothing
// was done and no confirmation is needed.
type FirewallResult struct {
	Applied   bool      `json:"applied"`
	Unchanged bool      `json:"unchanged"`
	ID        string    `json:"id,omitempty"`
	Deadline  time.Time `json:"deadline"`
	Window    string    `json:"window"`
}

// confirmMargin keeps the API's deadline ahead of the watchdog's, so a confirm
// can never succeed after the watchdog's deadline (fw-guard also refuses an
// expired confirm under its lock).
const confirmMargin = 5 * time.Second

// ErrFirewallUnknownPending means the watchdog is armed for a change this
// process does not know about, typically one applied before an edged restart.
var ErrFirewallUnknownPending = errors.New("the firewall watchdog holds an unconfirmed or failed change (see fw-guard.sh status); wait for its rollback or resolve it")

// ErrFirewallSettling means an expired apply is still awaiting or running its
// rollback (the guard file exists until the rollback has finished).
var ErrFirewallSettling = errors.New("the previous firewall change expired and is being rolled back; try again in a minute")

// ApplyFirewall renders and applies the nftables ruleset under the watchdog.
// The whole sequence holds fwMu, so concurrent applies and confirms cannot
// interleave on the staging file or the pending state. The caller must confirm
// with the returned ID before Deadline, or the change rolls back.
func (a *Applier) ApplyFirewall(node registry.Node) (FirewallResult, error) {
	return a.ApplyFirewallWith(node, nil)
}

// ApplyFirewallWith is ApplyFirewall with an authorisation check, run under
// the locks and right before the first live change.
func (a *Applier) ApplyFirewallWith(node registry.Node, authorize func() error) (FirewallResult, error) {
	fw, err := node.Firewall()
	if err != nil {
		return FirewallResult{}, fmt.Errorf("rendering firewall: %w", err)
	}
	ruleset, err := fw.Render()
	if err != nil {
		return FirewallResult{}, fmt.Errorf("rendering firewall: %w", err)
	}

	a.fwMu.Lock()
	defer a.fwMu.Unlock()
	// The guard lock comes first: whether an apply is pending (and so whether
	// a fresh backup is needed) must be decided after any manual rollback that
	// held it has finished.
	unlock, err := a.lockGuard()
	if err != nil {
		return FirewallResult{}, err
	}
	defer unlock()
	if a.fwUnrecorded != nil {
		if err := a.recordConfirmed(*a.fwUnrecorded); err != nil {
			return FirewallResult{}, fmt.Errorf("the last confirmed firewall is not recorded yet: %w", err)
		}
		a.fwUnrecorded = nil
	}
	pending := a.pendingLocked()
	// Without a live pending apply, an existing guard file means a rollback
	// is due or running (ours after expiry, or one from before a restart).
	if !pending {
		if _, err := os.Stat(a.opts.GuardFile); err == nil {
			if a.fwPending != nil {
				return FirewallResult{}, ErrFirewallSettling
			}
			return FirewallResult{}, ErrFirewallUnknownPending
		}
	}

	if current, err := os.ReadFile(a.opts.NftPersist); !pending && err == nil && string(current) == ruleset {
		// The live firewall already matches this node: record it as active
		// (also seeds the record on upgrade, when nothing was ever confirmed).
		if err := a.recordConfirmed(node); err != nil {
			return FirewallResult{}, err
		}
		a.ensureIPv6Forwarding(fw)
		return FirewallResult{Unchanged: true}, nil
	}

	id, err := randomID()
	if err != nil {
		return FirewallResult{}, err
	}
	// One staging file per apply: a failed retry must never overwrite the
	// ruleset an earlier, still pending apply would persist on confirm.
	stage := a.opts.NftStage + "." + id
	if err := writeAtomic(stage, []byte(ruleset)); err != nil {
		return FirewallResult{}, err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.Remove(stage)
		}
	}()
	if out, err := a.opts.Runner.Run(a.opts.NftBin, "--check", "-f", stage); err != nil {
		return FirewallResult{}, fmt.Errorf("nft --check failed: %s", string(out))
	}
	// While an apply is pending the live ruleset is unconfirmed, so the
	// existing backup must stay the rollback target.
	armArgs := []string{"arm", "--locked", "--id", id}
	if !pending {
		out, err := a.opts.Runner.Run(a.opts.Backup)
		if err != nil {
			return FirewallResult{}, fmt.Errorf("backup failed: %s", string(out))
		}
		ruleset, boot := a.opts.BackupRuleset, a.opts.BackupBoot
		if dir := backupDir(out); dir != "" {
			// Pin exactly this snapshot; "latest" could be moved meanwhile.
			ruleset = filepath.Join(dir, "state", "nft-ruleset.nft")
			boot = filepath.Join(dir, "etc", "etc", "nftables.conf")
			armArgs = append(armArgs, "--backup", dir)
		}
		if err := a.checkRestorable(ruleset, boot); err != nil {
			return FirewallResult{}, err
		}
	}
	// Protect the incoming node's management ranges before it goes live.
	if err := a.setPending(&node); err != nil {
		return FirewallResult{}, fmt.Errorf("recording the pending firewall node: %w", err)
	}
	// Last check before anything live changes (after every slow step).
	if authorize != nil {
		if err := authorize(); err != nil {
			return FirewallResult{}, err
		}
	}

	armedAt := time.Now()
	secs := int(a.opts.ConfirmWindow.Seconds())
	if out, err := a.opts.Runner.Run(a.opts.FwGuard, append(armArgs, "--timeout", fmt.Sprint(secs), "--label", "firewall-apply")...); err != nil {
		return FirewallResult{}, fmt.Errorf("arming watchdog: %s", string(out))
	}
	margin := min(confirmMargin, a.opts.ConfirmWindow/4)
	deadline := armedAt.Add(a.opts.ConfirmWindow - margin)

	if out, err := a.opts.Runner.Run(a.opts.NftBin, "-f", stage); err != nil {
		// The outcome is not trusted: a timeout can strike after the kernel
		// committed the transaction. The guard stays armed and nothing is
		// confirmable; the watchdog restores the pinned backup when it expires.
		a.fwPending, a.fwID = nil, ""
		return FirewallResult{}, fmt.Errorf("nft -f failed (%s); the watchdog will restore the previous firewall within %s", strings.TrimSpace(string(out)), a.opts.ConfirmWindow)
	}
	for _, t := range a.opts.LegacyTables {
		_, _ = a.opts.Runner.Run(a.opts.NftBin, "delete", "table", t[0], t[1])
	}
	a.ensureIPv6Forwarding(fw)

	if a.fwStage != "" {
		_ = os.Remove(a.fwStage) // superseded pending apply
	}
	keepStage = true
	a.fwPending, a.fwID, a.fwExpires, a.fwNode, a.fwStage = []byte(ruleset), id, deadline, &node, stage

	a.opts.Log.Warn("firewall applied, awaiting confirmation",
		"deadline", deadline.Format(time.RFC3339), "window", a.opts.ConfirmWindow.String())
	return FirewallResult{Applied: true, ID: id, Deadline: deadline, Window: a.opts.ConfirmWindow.String()}, nil
}

// ErrNoPendingFirewall means there is no unconfirmed firewall apply, either
// because none was made or because its window passed and it rolled back.
var ErrNoPendingFirewall = errors.New("no firewall change is awaiting confirmation")

// ErrStaleFirewallConfirm means the confirm refers to an older apply than the
// one currently live.
var ErrStaleFirewallConfirm = errors.New("this confirmation is for an older firewall change; review the current one")

// pendingLocked reports a live unconfirmed apply. A missing guard file means
// it is gone: rolled back, or cleared by an operator's manual rollback.
func (a *Applier) pendingLocked() bool {
	if a.fwPending == nil || !time.Now().Before(a.fwExpires) {
		return false
	}
	_, err := os.Stat(a.opts.GuardFile)
	return err == nil
}

// lockGuard takes fw-guard's lock (shared with its check and confirm, and with
// rollback.sh) for the duration of an apply.
func (a *Applier) lockGuard() (func(), error) {
	if err := os.MkdirAll(filepath.Dir(a.opts.GuardLock), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(a.opts.GuardLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// PendingFirewall returns the ID and confirm deadline of an unconfirmed apply.
func (a *Applier) PendingFirewall() (string, time.Time, bool) {
	a.fwMu.Lock()
	defer a.fwMu.Unlock()
	if !a.pendingLocked() {
		return "", time.Time{}, false
	}
	return a.fwID, a.fwExpires, true
}

// ConfirmFirewall persists, for boot, exactly the ruleset that was applied and
// tested, then disarms the watchdog. Persisting first keeps the rollback
// available until the boot config is safely written: if disarming fails, the
// watchdog restores both the live ruleset and the boot config from the backup.
func (a *Applier) ConfirmFirewall(id string) error { return a.ConfirmFirewallWith(id, nil) }

// ConfirmFirewallWith is ConfirmFirewall with an authorisation check, run
// under fwMu right before persisting.
func (a *Applier) ConfirmFirewallWith(id string, authorize func() error) error {
	a.fwMu.Lock()
	defer a.fwMu.Unlock()
	unlock, err := a.lockGuard()
	if err != nil {
		return err
	}
	defer unlock()
	if !a.pendingLocked() {
		return ErrNoPendingFirewall
	}
	if id != a.fwID {
		return ErrStaleFirewallConfirm
	}
	if authorize != nil {
		if err := authorize(); err != nil {
			return err
		}
	}
	// The staging file holds exactly the pending ruleset: every apply and
	// confirm runs under fwMu. fw-guard verifies the guard is live, writes the
	// boot config and disarms in one step under the lock it shares with the
	// rollback, so neither can interleave with the other.
	if out, err := a.opts.Runner.Run(a.opts.FwGuard, "confirm", "--locked", "--id", a.fwID, "--persist", a.fwStage, a.opts.NftPersist); err != nil {
		return fmt.Errorf("confirming watchdog: %s", string(out))
	}
	_ = os.Remove(a.fwStage)
	confirmed := a.fwNode
	a.fwPending, a.fwID, a.fwNode, a.fwStage = nil, "", nil, ""
	if err := a.recordConfirmed(*confirmed); err != nil {
		// The firewall is confirmed; only the protection record failed. It is
		// retried before any further apply, which is refused until it works.
		a.fwUnrecorded = confirmed
		return fmt.Errorf("firewall confirmed, but recording its management ranges failed: %w", err)
	}
	a.opts.Log.Info("firewall apply confirmed and persisted")
	return nil
}

// checkRestorable verifies that the backup just taken holds a runtime ruleset
// the watchdog can actually restore (as one flush+load transaction). Without
// it a rollback would fall back to the boot file, which may not replace the
// rules that caused a lockout.
func (a *Applier) checkRestorable(rulesetPath, bootPath string) error {
	snap, err := os.ReadFile(rulesetPath)
	if err != nil || len(snap) == 0 {
		return fmt.Errorf("backup has no runtime ruleset (%s); refusing to apply without a restorable rollback", rulesetPath)
	}
	if _, err := os.Lstat(a.opts.NftPersist); err == nil {
		if fi, err := os.Lstat(bootPath); err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("backup has no restorable boot config (%s); refusing to apply", bootPath)
		}
	}
	tx := a.opts.NftStage + ".restore-check"
	defer os.Remove(tx)
	if err := writeAtomic(tx, append([]byte("flush ruleset\n"), snap...)); err != nil {
		return err
	}
	if out, err := a.opts.Runner.Run(a.opts.NftBin, "--check", "-f", tx); err != nil {
		return fmt.Errorf("the backup's ruleset would not restore: %s", string(out))
	}
	return nil
}

// backupDir extracts the BACKUP_DIR=... line backup.sh prints last.
func backupDir(out []byte) string {
	for _, line := range strings.Split(string(out), "\n") {
		if d, ok := strings.CutPrefix(strings.TrimSpace(line), "BACKUP_DIR="); ok && filepath.IsAbs(d) {
			return d
		}
	}
	return ""
}

func randomID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *Applier) ensureIPv6Forwarding(fw firewall.Config) {
	if !fw.HasIPv6Backends() {
		return
	}
	if err := a.enableIPv6Forwarding(fw.WAN); err != nil {
		a.opts.Log.Warn("IPv6 backends need IPv6 forwarding, which could not be enabled", "err", err)
	}
}

// enableIPv6Forwarding turns on IPv6 forwarding for DNAT to IPv6 backends. It
// is off until then on purpose: with forwarding on, the kernel ignores router
// advertisements unless accept_ra is 2, and many VPS get their IPv6 default
// route from them. So accept_ra=2 on the WAN comes first, then forwarding.
// Only ever turned on; the watchdog's firewall rollback does not undo it.
func (a *Applier) enableIPv6Forwarding(wan string) error {
	// sysctl.d separates keys with dots, so a dot in an interface name (VLAN) is written as a slash.
	conf := fmt.Sprintf("# Written by edged: a forwarded service has an IPv6 backend.\n"+
		"# accept_ra=2 keeps router advertisements (SLAAC routes) with forwarding on.\n"+
		"net.ipv6.conf.%s.accept_ra = 2\n"+
		"net.ipv6.conf.all.forwarding = 1\n", strings.ReplaceAll(wan, ".", "/"))
	// Written in place: edged's sandbox may write this one file, not its directory.
	if cur, err := os.ReadFile(a.opts.SysctlIPv6); err != nil || string(cur) != conf {
		if err := os.WriteFile(a.opts.SysctlIPv6, []byte(conf), 0o644); err != nil {
			return err
		}
	}
	if out, err := a.opts.Runner.Run("sysctl", "-q", "-p", a.opts.SysctlIPv6); err != nil {
		return fmt.Errorf("sysctl: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
