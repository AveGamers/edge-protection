// Package system reports and controls the node's own services for the web UI:
// unit status, journal logs, restarts and the release update. Every unit is
// taken from a fixed list, so the API can never act on arbitrary units.
package system

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Runner executes external commands and returns their combined output.
type Runner interface {
	Run(name string, args ...string) ([]byte, error)
}

// Unit is one managed service as known to the UI.
type Unit struct {
	Name  string `json:"name"`
	Group string `json:"group"` // core, protection, monitoring
	// Restartable is false where a restart would bypass a safety mechanism.
	Restartable bool `json:"restartable"`
}

// Units lists every unit the UI may show. nftables is not restartable: a
// restart loads the boot ruleset and bypasses the fw-guard confirmation.
var Units = []Unit{
	{"edged", "core", true},
	{"edge-sentry", "core", true},
	{"gate", "core", true},
	{"caddy", "core", true},
	{"edge-xdp", "core", true},
	{"nftables", "core", false},
	{"edge-fw-guard.timer", "core", false},
	{"crowdsec", "protection", true},
	{"prometheus", "monitoring", true},
	{"prometheus-alertmanager", "monitoring", true},
	{"loki", "monitoring", true},
	{"alloy", "monitoring", true},
	{"grafana-server", "monitoring", true},
	{"edge-node-exporter", "monitoring", true},
	{"edge-wg-exporter", "monitoring", true},
	{"edge-latency-probe", "monitoring", true},
}

// Status is a unit's live state.
type Status struct {
	Unit
	Installed bool   `json:"installed"`
	Active    string `json:"active"`          // active, inactive, failed, activating…
	Sub       string `json:"sub"`             // running, exited, dead…
	Since     int64  `json:"since,omitempty"` // unix seconds
	Enabled   string `json:"enabled,omitempty"`
}

// ErrUnknownUnit is returned for a unit outside the list.
var ErrUnknownUnit = errors.New("unknown unit")

// ErrNotRestartable is returned for a unit that must not be restarted from the UI.
var ErrNotRestartable = errors.New("this unit cannot be restarted from the web UI")

// Manager runs the systemctl, journalctl and edge-update commands.
type Manager struct {
	Run       Runner
	UpdateBin string // default /usr/local/sbin/edge-update
}

func (m *Manager) updateBin() string {
	if m.UpdateBin == "" {
		return "/usr/local/sbin/edge-update"
	}
	return m.UpdateBin
}

func find(name string) (Unit, bool) {
	for _, u := range Units {
		if u.Name == name {
			return u, true
		}
	}
	return Unit{}, false
}

// Statuses reads all units in one systemctl call.
func (m *Manager) Statuses() ([]Status, error) {
	args := []string{"show", "--timestamp=unix", "--property=Id,LoadState,ActiveState,SubState,ActiveEnterTimestamp,UnitFileState"}
	for _, u := range Units {
		args = append(args, u.Name)
	}
	out, err := m.Run.Run("systemctl", args...)
	if err != nil {
		// systemd before 251 has no --timestamp=unix; the list then shows without "since".
		out, err = m.Run.Run("systemctl", append(args[:1:1], args[2:]...)...)
	}
	if err != nil {
		return nil, fmt.Errorf("systemctl show: %w: %s", err, out)
	}
	return parseShow(string(out)), nil
}

// parseShow maps systemctl show's blank-line-separated blocks, which come in
// argument order, onto Units.
func parseShow(out string) []Status {
	blocks := strings.Split(strings.TrimSpace(out), "\n\n")
	res := make([]Status, 0, len(Units))
	for i, u := range Units {
		st := Status{Unit: u}
		if i < len(blocks) {
			kv := map[string]string{}
			for _, line := range strings.Split(blocks[i], "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					kv[k] = v
				}
			}
			st.Installed = kv["LoadState"] == "loaded"
			st.Active, st.Sub = kv["ActiveState"], kv["SubState"]
			st.Enabled = kv["UnitFileState"]
			// --timestamp=unix prints "@<seconds>"; the UI formats it in its locale.
			if sec, err := strconv.ParseInt(strings.TrimPrefix(kv["ActiveEnterTimestamp"], "@"), 10, 64); err == nil && sec > 0 {
				st.Since = sec
			}
		}
		res = append(res, st)
	}
	return res
}

// Logs returns the unit's last lines from the journal.
func (m *Manager) Logs(unit string, lines int) (string, error) {
	if _, ok := find(unit); !ok && unit != UpdateUnit {
		return "", ErrUnknownUnit
	}
	lines = min(max(lines, 1), 2000)
	out, err := m.Run.Run("journalctl", "-u", unit, "-n", strconv.Itoa(lines), "-o", "short-iso", "--no-pager")
	if err != nil {
		return "", fmt.Errorf("journalctl: %w: %s", err, out)
	}
	return string(out), nil
}

// Restart restarts a unit. edged and caddy restart without waiting, so the
// request can still be answered.
func (m *Manager) Restart(unit string) error {
	u, ok := find(unit)
	if !ok {
		return ErrUnknownUnit
	}
	if !u.Restartable {
		return ErrNotRestartable
	}
	args := []string{"restart", unit}
	// The request runs through Caddy into edged: waiting for either to stop would deadlock until systemd's stop timeout.
	if unit == "edged" || unit == "caddy" {
		args = []string{"restart", "--no-block", unit}
	}
	if out, err := m.Run.Run("systemctl", args...); err != nil {
		return fmt.Errorf("restart %s: %w: %s", unit, err, out)
	}
	return nil
}

// UpdateUnit is the transient unit an update runs in, outside edged's sandbox
// and outside edged itself, which the update restarts.
const UpdateUnit = "edge-update"

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// UpdateInfo is the installed and the latest release.
type UpdateInfo struct {
	Current string `json:"current"`
	Latest  string `json:"latest"`
	// Newer is true only when Latest is a higher version than Current, so an
	// older stable release is never offered to a node on a newer candidate.
	Newer   bool `json:"newer"`
	Running bool `json:"running"`
}

// CheckUpdate asks edge-update for the installed and latest version, so the
// release source and its credentials stay in one place.
func (m *Manager) CheckUpdate() (UpdateInfo, error) {
	info := UpdateInfo{Running: m.UpdateRunning()}
	out, err := m.Run.Run(m.updateBin(), "--check")
	if err != nil {
		why := strings.TrimSpace(string(out))
		if why == "" {
			why = err.Error()
		}
		return info, errors.New(why)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	f := strings.Fields(lines[len(lines)-1])
	if len(f) != 2 {
		return info, fmt.Errorf("update check: unexpected output %q", lines[len(lines)-1])
	}
	info.Current, info.Latest = strings.TrimPrefix(f[0], "-"), f[1]
	info.Newer = info.Current == "" || VersionLess(info.Current, info.Latest)
	return info, nil
}

// VersionLess compares release tags like v1.2.3 and v1.2.3-rc1 numerically;
// a release without a suffix ranks above its candidates.
func VersionLess(a, b string) bool {
	pa, sa, _ := strings.Cut(strings.TrimPrefix(a, "v"), "-")
	pb, sb, _ := strings.Cut(strings.TrimPrefix(b, "v"), "-")
	na, nb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < max(len(na), len(nb)); i++ {
		var x, y int
		if i < len(na) {
			x, _ = strconv.Atoi(na[i])
		}
		if i < len(nb) {
			y, _ = strconv.Atoi(nb[i])
		}
		if x != y {
			return x < y
		}
	}
	switch {
	case sa == sb:
		return false
	case sa == "":
		return false
	case sb == "":
		return true
	}
	// rc9 < rc10: compare the letters, then the number after them.
	la, lb := strings.TrimRight(sa, "0123456789"), strings.TrimRight(sb, "0123456789")
	if la != lb {
		return la < lb
	}
	x, _ := strconv.Atoi(sa[len(la):])
	y, _ := strconv.Atoi(sb[len(lb):])
	return x < y
}

// UpdateLock is held by edge-update for its whole run, also over SSH.
var UpdateLock = "/run/edge-update.lock"

// UpdateRunning reports whether an update is running: the dashboard's unit,
// or an edge-update started over SSH (it holds UpdateLock).
func (m *Manager) UpdateRunning() bool {
	if _, err := m.Run.Run("systemctl", "is-active", "--quiet", UpdateUnit); err == nil {
		return true
	}
	f, err := os.Open(UpdateLock)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// StartUpdate runs edge-update in a transient unit; its output lands in the
// journal under UpdateUnit. A fixed unit name refuses a second concurrent run.
func (m *Manager) StartUpdate(version string) error {
	if !versionRe.MatchString(version) {
		return fmt.Errorf("invalid version %q", version)
	}
	if m.UpdateRunning() {
		return errors.New("an update is already running")
	}
	out, err := m.Run.Run("systemd-run", "--unit="+UpdateUnit, "--collect", "--quiet", m.updateBin(), version)
	if err != nil {
		return fmt.Errorf("starting the update failed: %w: %s", err, out)
	}
	return nil
}
