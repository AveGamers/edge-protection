package wg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// This file lets the operator edit the real /etc/wireguard/<iface>.conf files as
// text; edged validates, writes and applies them. The .conf is the single source
// of truth (no separate key store), and tunnels survive a reboot because
// EnsureConfigsUp brings every config up at startup (no systemd wg-quick@ unit).
//
// It deliberately does NOT shell out to wg-quick. edged runs with
// NoNewPrivileges, under which wg-quick's grandchild ip/wg processes lose
// CAP_NET_ADMIN ("Operation not permitted"). Instead edged parses the .conf and
// applies it through wgctrl (in-process netlink, keeps edged's caps) plus a
// directly exec'd `ip` for the link and addresses — both of which work under
// NoNewPrivileges. A live interface is reconfigured in place (ConfigureDevice
// replaces peers/keys without dropping the link), so editing a peer never cuts
// the backend traffic already flowing.
//
// Note: the .conf carries the interface's PrivateKey in clear. Reading a config
// therefore returns a secret to the (admin-gated) caller — a deliberate
// consequence of "edit the file as text", not an accident.

// confDir is the wg-quick config directory. A var, not a const, so tests point
// it at a temp directory.
var confDir = "/etc/wireguard"

// cmdTimeout bounds every wg/wg-quick subprocess. wg-quick up runs ip/wg/sysctl
// in sequence, so it is a little generous.
const cmdTimeout = 20 * time.Second

// ifaceNameRE constrains an interface name to what the kernel accepts (max 15
// chars) and to a safe charset, so a name can never smuggle a path traversal or
// an argument into the wg/wg-quick calls or the file path.
var ifaceNameRE = regexp.MustCompile(`^[a-z0-9_-]{1,15}$`)

func validateName(name string) error {
	if !ifaceNameRE.MatchString(name) {
		return fmt.Errorf("wg: invalid interface name %q (want ^[a-z0-9_-]{1,15}$)", name)
	}
	return nil
}

// shellHookRE matches the wg-quick directives that run arbitrary shell commands
// as root when the interface comes up. A web-editable file that can execute code
// as root is a remote-code-execution vector, so we refuse these — a Minecraft
// edge tunnel routes purely on AllowedIPs and never needs them.
var shellHookRE = regexp.MustCompile(`(?im)^[ \t]*(PostUp|PostDown|PreUp|PreDown|SaveConfig)[ \t]*=`)

func rejectShellHooks(text string) error {
	if m := shellHookRE.FindStringSubmatch(text); m != nil {
		return fmt.Errorf("wg: %s is not allowed — it would run commands as root", m[1])
	}
	return nil
}

func confPath(name string) string { return filepath.Join(confDir, name+".conf") }

// templateFmt is the starter config for a brand-new interface: a fresh private
// key and commented placeholders. Address is commented so `wg-quick up` on the
// template succeeds (an interface with no address) until the operator fills it
// in and applies.
const templateFmt = `[Interface]
PrivateKey = %s
# Address of this interface as CIDR, e.g. 10.9.0.1/24
# Address = 10.9.0.1/24
ListenPort = 51820

# Add one peer block per backend (commented template):
# [Peer]
# PublicKey = <peer public key>
# AllowedIPs = 10.9.0.2/32
# Endpoint = 203.0.113.5:51820
# PersistentKeepalive = 25
`

// TemplateText is the template with a zero key, so callers can check its port before a key exists.
var TemplateText = fmt.Sprintf(templateFmt, wgtypes.Key{}.String())

// runCmd runs an external command with a timeout, returning its stdout. stderr
// is folded into the error so a wg/wg-quick refusal is legible upstream. It is a
// package var so tests can stub the process calls out.
var runCmd = func(name string, args ...string) (string, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("wg: %q not found in PATH: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("wg: %s %s: %s", name, strings.Join(args, " "), msg)
	}
	return stdout.String(), nil
}

// ListConfigs returns the names (without the .conf suffix) of every config in
// confDir that we would accept as a valid interface name. A missing directory
// is an empty list, not an error.
func (m *Manager) ListConfigs() ([]string, error) {
	entries, err := os.ReadDir(confDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("wg: reading %s: %w", confDir, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		n := strings.TrimSuffix(e.Name(), ".conf")
		if validateName(n) != nil {
			continue // ignore files we would refuse to write anyway
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

// ReadConfig returns the raw text of one config. The text includes the private
// key — callers must gate this like a secret.
func (m *Manager) ReadConfig(name string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	data, err := os.ReadFile(confPath(name))
	if err != nil {
		return "", fmt.Errorf("wg: reading config %q: %w", name, err)
	}
	return string(data), nil
}

// WriteConfig validates the text, writes it 0600, and applies it: a syncconf on
// a running interface (peers/keys reload, no drop) or wg-quick up on a new/down
// one. If the apply fails the file is rolled back to its previous content — so a
// bad edit never leaves a broken file that the next reboot would load, and the
// kernel and the file stay in agreement.
func (m *Manager) WriteConfig(name, text string) error {
	if err := validateName(name); err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("wg: config is empty")
	}
	if err := rejectShellHooks(text); err != nil {
		return err
	}
	// Reject before touching disk, so a malformed edit never even lands as a file.
	if err := validateText(text); err != nil {
		return err
	}

	path := confPath(name)
	old, hadOld := readIfExists(path)
	restore := func() {
		if hadOld {
			_ = writeFileAtomic(path, old, 0o600)
		} else {
			_ = os.Remove(path)
		}
	}

	if err := writeFileAtomic(path, []byte(text), 0o600); err != nil {
		return err
	}
	// Apply; on any failure roll the file back to the last good state, so a bad
	// edit never leaves a broken .conf that the next reboot loads, and the file
	// always agrees with the running kernel.
	if err := m.applyConfig(name, text); err != nil {
		restore()
		return err
	}
	return nil
}

// NewConfig creates a brand-new interface config, refusing to overwrite an
// existing one (editing goes through WriteConfig). With non-empty text it
// validates, writes and applies immediately. With empty text it writes a
// template carrying a freshly generated private key — written but not brought
// up, so the operator can fill in the address/peers first — and returns the
// matching public key for the far end.
func (m *Manager) NewConfig(name, text string) (publicKey string, err error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	if _, err := os.Stat(confPath(name)); err == nil {
		return "", fmt.Errorf("wg: config %q already exists", name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("wg: checking config %q: %w", name, err)
	}
	// A live interface without a file here belongs to something else (networkd, by hand).
	if m.isUp(name) {
		return "", fmt.Errorf("wg: interface %q already exists outside %s", name, confDir)
	}
	if strings.TrimSpace(text) != "" {
		return "", m.WriteConfig(name, text)
	}
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", fmt.Errorf("wg: generating key: %w", err)
	}
	tmpl := fmt.Sprintf(templateFmt, priv.String())
	// Sanity-check the template before it lands (it is written but not brought up,
	// so the operator can fill in the address/peers first).
	if err := validateText(tmpl); err != nil {
		return "", err
	}
	if err := writeFileAtomic(confPath(name), []byte(tmpl), 0o600); err != nil {
		return "", err
	}
	return priv.PublicKey().String(), nil
}

// DeleteConfig brings the interface down (if up) and removes its config file. A
// config file that is already gone is not an error — the goal is that it end up
// absent.
func (m *Manager) DeleteConfig(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	if m.isUp(name) {
		if err := delLink(name); err != nil {
			return err
		}
	}
	if err := os.Remove(confPath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("wg: removing config %q: %w", name, err)
	}
	return nil
}

// EnsureConfigsUp brings up every config in confDir that is not already up. This
// is what makes tunnels survive a reboot without systemd: called at startup, it
// reconciles the interfaces to the .conf files. Errors are collected, not fatal
// — one bad config must not stop the others (or startup).
func (m *Manager) EnsureConfigsUp() error {
	names, err := m.ListConfigs()
	if err != nil {
		return err
	}
	var errs []string
	for _, n := range names {
		if m.isUp(n) {
			continue
		}
		text, err := m.ReadConfig(n)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if err := m.applyConfig(n, text); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// applyConfig makes the live interface match the .conf text. It is built on
// wgctrl (in-process netlink) plus direct `ip` calls rather than wg-quick,
// because edged runs with NoNewPrivileges — under which wg-quick's grandchild
// ip/wg processes lose CAP_NET_ADMIN, while edged's own netlink and a directly
// exec'd `ip` keep it.
//
// A running interface is reconfigured in place: ConfigureDevice replaces the
// peers/keys without dropping the link (the syncconf equivalent), and only
// addresses that actually changed are touched — so editing a peer never blips
// the tunnel. A new interface is created, configured, addressed and set up, and
// torn down again if any step fails.
func (m *Manager) applyConfig(name, text string) (err error) {
	cfg, addrs, mtu, perr := parseConf(text)
	if perr != nil {
		return perr
	}
	created := false
	if !m.isUp(name) {
		if err := addLink(name); err != nil {
			return err
		}
		created = true
		defer func() {
			if err != nil {
				_ = delLink(name) // never leave a half-built interface behind
			}
		}()
	}
	if err = m.c.ConfigureDevice(name, cfg); err != nil {
		return fmt.Errorf("wg: configuring %q: %w", name, err)
	}
	if err = m.reconcileAddrs(name, addrs); err != nil {
		return err
	}
	if created {
		if err = runIP("link", "set", "mtu", mtu, "dev", name); err != nil {
			return err
		}
		if err = runIP("link", "set", name, "up"); err != nil {
			return err
		}
	}
	return nil
}

// isUp reports whether the interface exists, via wgctrl (in-process, so it works
// under NoNewPrivileges where the `wg` CLI would not).
func (m *Manager) isUp(name string) bool {
	_, err := m.c.Device(name)
	return err == nil
}

// reconcileAddrs makes the interface carry exactly the desired CIDRs, adding the
// missing and removing the extra. Untouched when nothing changed, so a peer-only
// edit never disturbs L3.
func (m *Manager) reconcileAddrs(name string, desired []netip.Prefix) error {
	out, err := runCmdOut("ip", "-o", "addr", "show", "dev", name)
	if err != nil {
		return err
	}
	current := map[string]bool{}
	for _, f := range strings.Fields(out) {
		if p, perr := netip.ParsePrefix(f); perr == nil {
			current[p.String()] = true
		}
	}
	want := map[string]bool{}
	for _, p := range desired {
		want[p.String()] = true
		if !current[p.String()] {
			if err := runIP("addr", "add", p.String(), "dev", name); err != nil {
				return err
			}
		}
	}
	for c := range current {
		if !want[c] {
			if err := runIP("addr", "del", c, "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateText checks the text parses into a usable interface config before it
// is written — a clear rejection instead of a broken file on disk.
func validateText(text string) error {
	_, _, _, err := parseConf(text)
	return err
}

// addLink creates the wireguard interface; delLink removes it (tolerating one
// that is already gone). Both go through a directly exec'd `ip`, which keeps
// CAP_NET_ADMIN under NoNewPrivileges.
func addLink(name string) error { return runIP("link", "add", name, "type", "wireguard") }
func delLink(name string) error {
	if err := runIP("link", "del", name); err != nil && !strings.Contains(err.Error(), "Cannot find device") {
		return err
	}
	return nil
}

// runIP runs `ip` and discards stdout; runCmdOut returns it.
func runIP(args ...string) error                        { _, err := runCmd("ip", args...); return err }
func runCmdOut(bin string, a ...string) (string, error) { return runCmd(bin, a...) }

// parseConf turns wg-quick .conf text into a wgctrl device config, the list of
// interface addresses, and the MTU (default 1420, as wg-quick uses). It parses
// the [Interface] key/port/address and every [Peer]; wg-quick-only cosmetics
// (DNS, Table, SaveConfig) are ignored, and the shell hooks were already refused
// upstream. ReplacePeers is set so applying is a full reconcile, not an append.
// ListenPort returns the port a wg-quick config listens on, as the device
// would be configured from it; 0 when it sets none.
func ListenPort(text string) (int, error) {
	cfg, _, _, err := parseConf(text)
	if err != nil || cfg.ListenPort == nil {
		return 0, err
	}
	return *cfg.ListenPort, nil
}

// Addresses returns the interface addresses a config assigns. It reads only
// the Address lines, so an unresolvable peer endpoint cannot hide them.
func Addresses(text string) []netip.Prefix {
	var out []netip.Prefix
	section := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section != "[interface]" || !strings.EqualFold(strings.TrimSpace(k), "address") {
			continue
		}
		for _, a := range strings.Split(v, ",") {
			if p, err := netip.ParsePrefix(strings.TrimSpace(a)); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

func parseConf(text string) (wgtypes.Config, []netip.Prefix, string, error) {
	var (
		cfg     = wgtypes.Config{ReplacePeers: true}
		addrs   []netip.Prefix
		mtu     = "1420"
		peers   []wgtypes.PeerConfig
		cur     *wgtypes.PeerConfig
		section string
		haveKey bool
	)
	flush := func() {
		if cur != nil {
			peers = append(peers, *cur)
			cur = nil
		}
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			section = strings.ToLower(strings.Trim(line, "[]"))
			if section == "peer" {
				cur = &wgtypes.PeerConfig{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return cfg, nil, mtu, fmt.Errorf("wg: config line without '=': %q", line)
		}
		key, val := strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				pk, err := wgtypes.ParseKey(val)
				if err != nil {
					return cfg, nil, mtu, fmt.Errorf("wg: bad PrivateKey: %w", err)
				}
				cfg.PrivateKey, haveKey = &pk, true
			case "listenport":
				p, err := parsePort(val)
				if err != nil {
					return cfg, nil, mtu, err
				}
				cfg.ListenPort = &p
			case "address":
				for _, a := range strings.Split(val, ",") {
					p, err := netip.ParsePrefix(strings.TrimSpace(a))
					if err != nil {
						return cfg, nil, mtu, fmt.Errorf("wg: bad Address %q: %w", a, err)
					}
					addrs = append(addrs, p)
				}
			case "mtu":
				mtu = val
			}
		case "peer":
			if cur == nil {
				cur = &wgtypes.PeerConfig{}
			}
			if err := peerKey(cur, key, val); err != nil {
				return cfg, nil, mtu, err
			}
		}
	}
	flush()
	if !haveKey {
		return cfg, nil, mtu, errors.New("wg: [Interface] PrivateKey missing")
	}
	cfg.Peers = peers
	return cfg, addrs, mtu, nil
}

// peerKey fills one [Peer] field.
func peerKey(p *wgtypes.PeerConfig, key, val string) error {
	switch key {
	case "publickey":
		k, err := wgtypes.ParseKey(val)
		if err != nil {
			return fmt.Errorf("wg: bad Peer PublicKey: %w", err)
		}
		p.PublicKey = k
	case "presharedkey":
		k, err := wgtypes.ParseKey(val)
		if err != nil {
			return fmt.Errorf("wg: bad PresharedKey: %w", err)
		}
		p.PresharedKey = &k
	case "allowedips":
		p.ReplaceAllowedIPs = true
		for _, a := range strings.Split(val, ",") {
			_, ipnet, err := net.ParseCIDR(strings.TrimSpace(a))
			if err != nil {
				return fmt.Errorf("wg: bad AllowedIPs %q: %w", a, err)
			}
			p.AllowedIPs = append(p.AllowedIPs, *ipnet)
		}
	case "endpoint":
		addr, err := net.ResolveUDPAddr("udp", val)
		if err != nil {
			return fmt.Errorf("wg: bad Endpoint %q: %w", val, err)
		}
		p.Endpoint = addr
	case "persistentkeepalive":
		d, err := time.ParseDuration(val + "s")
		if err != nil {
			return fmt.Errorf("wg: bad PersistentKeepalive %q: %w", val, err)
		}
		p.PersistentKeepaliveInterval = &d
	}
	return nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("wg: invalid ListenPort %q", s)
	}
	return p, nil
}

// writeFileAtomic writes data to a temp file in the same directory and renames
// it over path, so a reader never sees a half-written config.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("wg: writing %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("wg: replacing %s: %w", path, err)
	}
	return nil
}

func readIfExists(path string) ([]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}
