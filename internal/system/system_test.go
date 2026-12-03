package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type fake struct {
	calls []string
	out   map[string]string
	fail  map[string]bool
}

func (f *fake) Run(name string, args ...string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	for k, v := range f.out {
		if strings.HasPrefix(call, k) {
			return []byte(v), nil
		}
	}
	for k := range f.fail {
		if strings.HasPrefix(call, k) {
			return []byte("nope"), errors.New("failed")
		}
	}
	return nil, nil
}

func TestParseShowFollowsUnitOrder(t *testing.T) {
	out := "Id=edged.service\nLoadState=loaded\nActiveState=active\nSubState=running\nActiveEnterTimestamp=@1795168800\nUnitFileState=enabled\n\n" +
		"Id=edge-sentry.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"
	st := parseShow(out)
	if len(st) != len(Units) || !st[0].Installed || st[0].Sub != "running" || st[1].Installed || st[0].Since != 1795168800 {
		t.Fatalf("parsed %+v", st[:2])
	}
}

func TestRestartOnlyListedUnits(t *testing.T) {
	f := &fake{}
	m := &Manager{Run: f}
	if err := m.Restart("ssh"); !errors.Is(err, ErrUnknownUnit) {
		t.Fatalf("ssh: %v", err)
	}
	if err := m.Restart("nftables"); !errors.Is(err, ErrNotRestartable) {
		t.Fatalf("nftables: %v", err)
	}
	if err := m.Restart("edged"); err != nil || f.calls[0] != "systemctl restart --no-block edged" {
		t.Fatalf("edged: %v %v", err, f.calls)
	}
	if _, err := m.Logs("../etc/shadow", 10); !errors.Is(err, ErrUnknownUnit) {
		t.Fatalf("logs: %v", err)
	}
}

func TestUpdate(t *testing.T) {
	f := &fake{out: map[string]string{"/usr/local/sbin/edge-update --check": "  ! some warning\nv0.2.0 v0.3.0\n"}, fail: map[string]bool{"systemctl is-active": true}}
	m := &Manager{Run: f}
	info, err := m.CheckUpdate()
	if err != nil || info.Current != "v0.2.0" || info.Latest != "v0.3.0" || info.Running || !info.Newer {
		t.Fatalf("check: %+v %v", info, err)
	}
	if err := m.StartUpdate("v0.3.0; rm -rf /"); err == nil {
		t.Fatal("bad version accepted")
	}
	if err := m.StartUpdate("v0.3.0"); err != nil || !strings.Contains(f.calls[len(f.calls)-1], "systemd-run --unit=edge-update --collect --quiet /usr/local/sbin/edge-update v0.3.0") {
		t.Fatalf("start: %v %v", err, f.calls)
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.2.0", "v0.3.0", true},
		{"v0.10.0", "v0.9.0", false},
		{"v0.2.0-rc1", "v0.2.0", true},
		{"v0.2.0", "v0.2.0-rc1", false},
		{"v0.2.0-rc1", "v0.2.0-rc2", true},
		{"v0.3.0-rc1", "v0.2.0", false},
		{"v0.2.0", "v0.2.0", false},
		{"v0.2.0-rc9", "v0.2.0-rc10", true},
		{"v0.2.0-rc10", "v0.2.0-rc9", false},
		{"v0.2.0-beta2", "v0.2.0-rc1", true},
	} {
		if got := VersionLess(c.a, c.b); got != c.want {
			t.Errorf("VersionLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestStatusesFallsBackOnOldSystemd(t *testing.T) {
	f := &fake{
		out:  map[string]string{"systemctl show --property": "Id=edged.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"},
		fail: map[string]bool{"systemctl show --timestamp=unix": true},
	}
	st, err := (&Manager{Run: f}).Statuses()
	if err != nil || !st[0].Installed {
		t.Fatalf("fallback: %v %+v", err, st[0])
	}
}

func TestUpdateRunningSeesLockHeldOverSSH(t *testing.T) {
	old := UpdateLock
	UpdateLock = filepath.Join(t.TempDir(), "edge-update.lock")
	defer func() { UpdateLock = old }()
	m := &Manager{Run: &fake{fail: map[string]bool{"systemctl is-active": true}}}
	if m.UpdateRunning() {
		t.Fatal("no unit, no lock file: not running")
	}
	f, err := os.Create(UpdateLock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if m.UpdateRunning() {
		t.Fatal("lock file present but not held: not running")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if !m.UpdateRunning() {
		t.Fatal("lock held (edge-update over SSH): must report running")
	}
}
