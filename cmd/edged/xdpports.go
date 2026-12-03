package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"

	"github.com/AveGamers/edge-protection/internal/apply"
	"github.com/AveGamers/edge-protection/internal/model"
	"github.com/AveGamers/edge-protection/internal/registry"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

type portKey struct {
	port  uint16
	proto uint8
}

// desiredPorts derives the XDP port policies for the given nodes: limits for
// their enabled services, and a plain entry for every management, web, tunnel
// and HTTP port, so DropUnlisted never cuts them. Several nodes (the applied
// one and every firewall that is live, pending or a rollback target) are
// merged so a port stays covered while any of them forwards it. Rate limits
// are combined; RakNet validation drops everything else, so it is set only
// when every node using the port asks for it. Management and tunnel ports
// never get a limiter: throttling them can cut the way back in.
func desiredPorts(nodes ...registry.Node) map[portKey]uint32 {
	out := map[portKey]uint32{}
	plain := map[portKey]bool{}
	exempt := map[portKey]bool{}
	add := func(k portKey, flags uint32) {
		out[k] |= flags
		if flags&xdp.PortFlagRakNet == 0 {
			plain[k] = true
		}
	}
	for _, n := range nodes {
		for _, p := range n.Management.SSHPorts {
			add(portKey{p, xdp.ProtoTCP}, 0)
			exempt[portKey{p, xdp.ProtoTCP}] = true
		}
		for _, p := range n.EffectiveWebPorts() {
			add(portKey{p, xdp.ProtoTCP}, 0)
			exempt[portKey{p, xdp.ProtoTCP}] = true
		}
		for _, t := range n.Tunnels {
			add(portKey{t.ListenPort, xdp.ProtoUDP}, 0)
			exempt[portKey{t.ListenPort, xdp.ProtoUDP}] = true
		}
		for _, s := range n.Services {
			if !s.Enabled {
				continue
			}
			var proto uint8
			var flags uint32
			switch s.Protocol {
			case model.ProtocolMinecraftJava, model.ProtocolTCP:
				proto, flags = xdp.ProtoTCP, xdp.PortFlagSynRate
			case model.ProtocolMinecraftBedrock:
				proto, flags = xdp.ProtoUDP, xdp.PortFlagRakNet|xdp.PortFlagUDPRate
			case model.ProtocolUDP:
				proto, flags = xdp.ProtoUDP, xdp.PortFlagUDPRate
			case model.ProtocolHTTP:
				proto = xdp.ProtoTCP
			default:
				continue
			}
			for _, l := range s.Listen {
				add(portKey{l.Port, proto}, flags)
				if s.Protocol == model.ProtocolMinecraftBedrock {
					// NetherNet signaling on TCP. No SYN limit: it shares the per-source
					// bucket with UDP and would cap it to the SYN burst right before the
					// player's UDP handshake.
					add(portKey{l.Port, xdp.ProtoTCP}, 0)
				}
			}
		}
	}
	for k := range plain {
		out[k] &^= xdp.PortFlagRakNet
	}
	for k := range exempt {
		out[k] = 0
	}
	return out
}

type portMap interface {
	Ports() ([]xdp.PortPolicy, error)
	SetPort(port uint16, proto uint8, flags uint32) error
	DeletePort(port uint16, proto uint8) error
}

// syncPorts makes the filter's port policies match want. New policies are set
// before stale ones are removed, so a service is never briefly unprotected; if
// setting fails, the previous policies are restored.
//
// strict is for a settled live state: it removes policies not in want and
// sets the full flags. Otherwise existing policies are only relaxed toward
// want, never tightened, since the port may still carry the old traffic; new
// ports get their flags, minus RakNet unless rakNet allows it.
func syncPorts(m portMap, want map[portKey]uint32, strict, rakNet bool) error {
	list, err := m.Ports()
	if err != nil {
		return err
	}
	cur := make(map[portKey]uint32, len(list))
	for _, p := range list {
		cur[portKey{p.Port, p.Proto}] = p.Flags
	}

	var done []portKey
	for k, flags := range want {
		f, ok := cur[k]
		switch {
		case strict:
		case ok:
			flags &= f
		case !rakNet:
			flags &^= xdp.PortFlagRakNet
		}
		if ok && f == flags {
			continue
		}
		if err := m.SetPort(k.port, k.proto, flags); err != nil {
			return errors.Join(err, restorePorts(m, cur, done))
		}
		done = append(done, k)
	}

	if !strict {
		return nil
	}
	var errs []error
	for k := range cur {
		if _, ok := want[k]; !ok {
			if err := m.DeletePort(k.port, k.proto); err != nil {
				errs = append(errs, fmt.Errorf("removing port %d/%d: %w", k.port, k.proto, err))
			}
		}
	}
	return errors.Join(errs...)
}

func restorePorts(m portMap, cur map[portKey]uint32, done []portKey) error {
	var errs []error
	for _, k := range done {
		var err error
		if f, ok := cur[k]; ok {
			err = m.SetPort(k.port, k.proto, f)
		} else {
			err = m.DeletePort(k.port, k.proto)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("restoring port %d/%d: %w", k.port, k.proto, err))
		}
	}
	return errors.Join(errs...)
}

// portSyncApplier keeps the XDP port policies in line with what is live.
// Applies and startup only add or update policies; stale ones are removed on
// a firewall confirm, the one moment the live ruleset is known exactly. It
// records the applied services node so a restart syncs to that rather than to
// an unapplied registry draft.
type portSyncApplier struct {
	*apply.Applier
	ports portMap
	log   *slog.Logger
	path  string
	mu    sync.Mutex
}

// applied returns the recorded services node. It contributes only what
// Services Apply activates (the sentry/gate Java listeners); every other
// forward is the firewall's and comes from its records. Without a firewall
// record it also keeps the management ports covered.
func (a *portSyncApplier) applied() (registry.Node, bool) {
	data, err := os.ReadFile(a.path)
	if err != nil {
		return registry.Node{}, false
	}
	var n registry.Node
	if json.Unmarshal(data, &n) != nil {
		return registry.Node{}, false
	}
	java := n.Services[:0]
	for _, s := range n.Services {
		if s.Protocol == model.ProtocolMinecraftJava {
			java = append(java, s)
		}
	}
	n.Services = java
	if len(a.ActiveFirewallNodes()) > 0 {
		// Management, web and tunnel ports come from the firewall records
		// then; a stale snapshot must not keep exempting a reused port.
		n.Management.SSHPorts, n.WebPorts, n.Tunnels = nil, []uint16{}, nil
	}
	return n, true
}

func (a *portSyncApplier) record(node registry.Node) error {
	data, err := json.Marshal(node)
	if err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	return os.Rename(tmp, a.path)
}

// sync updates the map; strict only for a settled live state. RakNet on new
// ports needs a recorded firewall: without one, an unrecorded legacy forward
// may still use the port.
func (a *portSyncApplier) sync(strict bool, nodes ...registry.Node) error {
	if len(nodes) == 0 || a.ports == nil {
		return nil
	}
	rakNet := len(a.ActiveFirewallNodes()) > 0
	if err := syncPorts(a.ports, desiredPorts(nodes...), strict, rakNet); err != nil {
		a.log.Error("syncing XDP port policies failed", "err", err)
		return fmt.Errorf("syncing XDP port policies failed: %w", err)
	}
	return nil
}

// live returns the applied services node, if recorded, and every firewall
// node that is live, pending or a rollback target.
func (a *portSyncApplier) live() []registry.Node {
	nodes := a.ActiveFirewallNodes()
	if n, ok := a.applied(); ok {
		nodes = append(nodes, n)
	}
	return nodes
}

// syncStartup adds policies for the recorded live state. With no record, the
// baseline is unknown and the map is left as the boot configuration set it.
func (a *portSyncApplier) syncStartup() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sync(false, a.live()...)
}

func (a *portSyncApplier) ApplyWith(node registry.Node, authorize func() error) (apply.Result, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res, err := a.Applier.ApplyWith(node, authorize)
	if err != nil {
		return res, err
	}
	if err := a.record(node); err != nil {
		a.log.Error("recording applied services failed", "err", err)
		return res, fmt.Errorf("services applied, but recording them for the XDP port sync failed: %w", err)
	}
	if err := a.sync(false, a.live()...); err != nil {
		return res, fmt.Errorf("services applied, but %w", err)
	}
	return res, nil
}

// ApplyFirewallWith installs the policies for the new ruleset's ports before
// it goes live, and refuses to activate it if that fails.
func (a *portSyncApplier) ApplyFirewallWith(node registry.Node, authorize func() error) (apply.FirewallResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.sync(false, append(a.live(), node)...); err != nil {
		return apply.FirewallResult{}, err
	}
	res, err := a.Applier.ApplyFirewallWith(node, authorize)
	if err == nil && res.Unchanged {
		// The live ruleset already is this node's, recorded as confirmed.
		_ = a.sync(true, a.live()...)
	}
	return res, err
}

// ConfirmFirewallWith prunes ports only the retired ruleset forwarded.
func (a *portSyncApplier) ConfirmFirewallWith(id string, authorize func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.Applier.ConfirmFirewallWith(id, authorize); err != nil {
		return err
	}
	// Now the confirmed ruleset is the only live one.
	_ = a.sync(true, a.live()...)
	return nil
}
