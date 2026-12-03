// Package protectiongate is the one-way channel from edged to edge-sentry for
// the "soft" protection layer: IP ranges that should be turned away at L7
// (VPN/proxy/GeoIP) rather than dropped in the kernel, plus the username allow
// list that overrides them.
//
// It exists as its own package, holding nothing but the file schema and atomic
// read/write, so the producer (internal/threatfeed, in edged) and the consumer
// (internal/proxy, in edge-sentry) share a format without depending on each
// other. It mirrors the licence gate: a small JSON file one process writes and
// another reads, so the two need no socket or shared memory.
//
// Why these ranges are enforced in userspace and not XDP: the username is only
// known after the TCP handshake, at the Minecraft login packet. A VPN/proxy
// range dropped in XDP would turn a player away before their username is ever
// seen, so the allow list could never take effect. Enforcing these ranges in
// edge-sentry — where the login packet is parsed — is what makes the username
// whitelist meaningful. High-confidence blocklists stay in XDP, where no
// legitimate player is ever expected.
package protectiongate

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// File is the on-disk schema. Prefixes are stored as strings so the file is
// legible and the two sides need not agree on a binary encoding.
type File struct {
	// SoftCIDR are ranges to reject at login unless the username is allowed.
	SoftCIDR []string `json:"softCIDR"`

	// Usernames are Minecraft names that are always admitted, overriding a
	// soft-block on their address. Compared case-insensitively.
	Usernames []string `json:"usernames"`

	// UpdatedAt lets the reader log staleness and skip re-parsing an unchanged
	// file by mtime.
	UpdatedAt time.Time `json:"updatedAt"`
}

// Write atomically writes the gate. The set can be large, so it is streamed
// through a temp file and renamed — the reader never sees a half-written gate.
func Write(path string, prefixes []netip.Prefix, usernames []string) error {
	f := File{
		SoftCIDR:  make([]string, 0, len(prefixes)),
		Usernames: usernames,
		UpdatedAt: time.Now(),
	}
	for _, p := range prefixes {
		f.SoftCIDR = append(f.SoftCIDR, p.String())
	}
	if f.Usernames == nil {
		f.Usernames = []string{}
	}

	blob, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Read parses the gate. A missing file is not an error — it means no soft
// protection is configured — and yields a zero File.
func Read(path string) (File, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return File{}, nil
		}
		return File{}, err
	}
	var f File
	if err := json.Unmarshal(blob, &f); err != nil {
		return File{}, fmt.Errorf("protectiongate: parsing %s: %w", path, err)
	}
	return f, nil
}

// Prefixes parses the SoftCIDR strings, dropping any that do not parse rather
// than failing the whole load — one bad line must not disable protection.
func (f File) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(f.SoftCIDR))
	for _, s := range f.SoftCIDR {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}
