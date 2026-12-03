package xdp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/AveGamers/edge-protection/bpf"
)

// DefaultPinPath is where the filter's maps and link are pinned.
//
// Pinning is what lets the filter survive a control plane restart: edged can
// be upgraded, crash, or be stopped for maintenance without the data path
// going down or the blocklist being lost.
const DefaultPinPath = "/sys/fs/bpf/edge-protection"

// Options configures a Loader.
type Options struct {
	// Interface to attach to, e.g. "eth0".
	Interface string

	// PinPath overrides DefaultPinPath.
	PinPath string

	// Mode is the attach mode to try first. Empty means native with an
	// automatic fallback to generic.
	Mode Mode

	// NoFallback makes a failed attach in the requested mode an error rather
	// than falling back. Use when an operator explicitly demanded native and
	// would rather see nothing loaded than silently lose performance.
	NoFallback bool
}

// Loader owns a loaded and attached XDP filter.
type Loader struct {
	objs    bpf.EdgeFilterObjects
	lnk     link.Link
	iface   string
	pinPath string
	cfgMu   sync.Mutex

	// AttachedMode records what the kernel actually accepted, which is not
	// necessarily what was asked for.
	AttachedMode Mode
}

// Load loads the filter and attaches it to the configured interface.
//
// The program is loaded in whatever state its config map holds. A freshly
// created map is all zeroes, which is MODE_DRYRUN with every limiter disabled
// — the safest possible starting point. Callers are expected to follow up with
// SetConfig.
func Load(opts Options) (*Loader, error) {
	if opts.Interface == "" {
		return nil, errors.New("xdp: no interface given")
	}
	pinPath := opts.PinPath
	if pinPath == "" {
		pinPath = DefaultPinPath
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("xdp: removing memlock limit: %w", err)
	}
	if err := os.MkdirAll(pinPath, 0o700); err != nil {
		return nil, fmt.Errorf("xdp: creating pin directory %s: %w", pinPath, err)
	}

	l := &Loader{iface: opts.Interface, pinPath: pinPath}

	// LoadPinOptions makes cilium/ebpf reuse an existing pinned map instead of
	// creating a new one. That is the whole point: a restart must not clear
	// the blocklist or reset every rate-limit bucket, which would hand an
	// attacker a free window on every upgrade.
	if err := bpf.LoadEdgeFilterObjects(&l.objs, &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{PinPath: pinPath},
	}); err != nil {
		return nil, fmt.Errorf("xdp: loading objects: %w", decorateVerifierError(err))
	}

	if err := l.attach(opts); err != nil {
		l.objs.Close()
		return nil, err
	}
	return l, nil
}

// Open attaches to an already-running filter through its pinned maps, without
// loading a program or touching the interface.
//
// This is what short-lived processes use — edgectl reading statistics, a
// Prometheus exporter, the API handling a block request. Loading the program
// again just to read a counter would be wasteful, and attaching again would be
// actively harmful.
func Open(pinPath string) (*Loader, error) {
	if pinPath == "" {
		pinPath = DefaultPinPath
	}
	if _, err := os.Stat(pinPath); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("xdp: no filter loaded (%s does not exist)", pinPath)
		}
		return nil, err
	}

	l := &Loader{pinPath: pinPath}
	m := &l.objs.EdgeFilterMaps

	// Map name in the pin directory -> where it belongs in the struct. The
	// names come from the ebpf struct tags in the generated bindings.
	targets := map[string]**ebpf.Map{
		"blocklist_v4":    &m.BlocklistV4,
		"blocklist_v6":    &m.BlocklistV6,
		"edge_config_map": &m.EdgeConfigMap,
		"events":          &m.Events,
		"protected_ports": &m.ProtectedPorts,
		"rate_v4":         &m.RateV4,
		"rate_v6":         &m.RateV6,
		"stats":           &m.Stats,
	}

	for name, dst := range targets {
		mp, err := ebpf.LoadPinnedMap(filepath.Join(pinPath, name), nil)
		if err != nil {
			l.objs.Close()
			return nil, fmt.Errorf("xdp: opening pinned map %s: %w", name, err)
		}
		*dst = mp
	}
	return l, nil
}

// linkPin is where the attachment itself is pinned, inside the pin directory.
const linkPin = "link"

// attach tries the requested mode, then falls back unless told not to.
//
// The resulting link is pinned. Without that, the filter would detach the
// moment the loading process exits — which is exactly what happens when a
// short-lived CLI does the loading, and would be a spectacular way to lose
// protection during a routine upgrade.
func (l *Loader) attach(opts Options) error {
	dev, err := netInterface(l.iface)
	if err != nil {
		return err
	}
	pinned := filepath.Join(l.pinPath, linkPin)

	// Already attached from an earlier run: swap the program in place rather
	// than detaching and reattaching. Update is atomic, so no packet slips
	// past unfiltered during an upgrade.
	if existing, err := link.LoadPinnedLink(pinned, nil); err == nil {
		if info, err := existing.Info(); err == nil {
			if x := info.XDP(); x != nil && int(x.Ifindex) != dev {
				existing.Close()
				return fmt.Errorf("xdp: the filter is attached to another interface (index %d), not %s; run 'edgectl xdp unload' first to move it", x.Ifindex, l.iface)
			}
		}
		if err := existing.Update(l.objs.EdgeFilter); err != nil {
			existing.Close()
			return fmt.Errorf("xdp: updating the attached program: %w", err)
		}
		l.lnk = existing
		l.AttachedMode = ModeUnknown // the kernel does not report it back
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("xdp: opening pinned link %s: %w", pinned, err)
	}

	modes := []Mode{ModeNative, ModeGeneric}
	if opts.Mode != "" {
		modes = []Mode{opts.Mode}
		if !opts.NoFallback && opts.Mode == ModeNative {
			modes = append(modes, ModeGeneric)
		}
	}

	var errs []error
	for _, mode := range modes {
		lnk, err := link.AttachXDP(link.XDPOptions{
			Program:   l.objs.EdgeFilter,
			Interface: dev,
			Flags:     mode.linkFlags(),
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s", mode, classifyAttachError(err)))
			continue
		}
		if err := lnk.Pin(pinned); err != nil {
			lnk.Close()
			return fmt.Errorf("xdp: pinning the link: %w", err)
		}
		l.lnk = lnk
		l.AttachedMode = mode
		return nil
	}
	return fmt.Errorf("xdp: could not attach to %s: %w", l.iface, errors.Join(errs...))
}

// Detach removes the filter from an interface and unpins the link.
//
// Maps are left alone: detaching is not the same as forgetting who is blocked.
// Use Loader.Unpin for that.
func Detach(iface string) error {
	return DetachPinned(iface, DefaultPinPath)
}

// DetachPinned is Detach with an explicit pin directory.
func DetachPinned(iface, pinPath string) error {
	if pinPath == "" {
		pinPath = DefaultPinPath
	}
	pinned := filepath.Join(pinPath, linkPin)

	lnk, err := link.LoadPinnedLink(pinned, nil)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("xdp: nothing attached (no pinned link at %s)", pinned)
		}
		return fmt.Errorf("xdp: opening pinned link: %w", err)
	}
	defer lnk.Close()

	if err := lnk.Unpin(); err != nil {
		return fmt.Errorf("xdp: unpinning the link: %w", err)
	}
	// Closing the last reference is what actually detaches it.
	return nil
}

// Close detaches the program and releases the file descriptors.
//
// Pinned maps deliberately survive: their contents are operational state, not
// something to discard because a process exited. Use Unpin to remove them.
func (l *Loader) Close() error {
	var errs []error
	if l.lnk != nil {
		if err := l.lnk.Close(); err != nil {
			errs = append(errs, fmt.Errorf("detaching: %w", err))
		}
	}
	if err := l.objs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("closing objects: %w", err))
	}
	return errors.Join(errs...)
}

// Unpin removes the pinned maps, discarding blocklist and rate-limit state.
// Only for uninstalling or for deliberately starting from a clean slate.
func (l *Loader) Unpin() error {
	entries, err := os.ReadDir(l.pinPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var errs []error
	for _, e := range entries {
		if err := os.Remove(filepath.Join(l.pinPath, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Maps exposes the underlying maps for the map-manipulating methods in this
// package. Not intended for callers outside it.
func (l *Loader) maps() *bpf.EdgeFilterMaps { return &l.objs.EdgeFilterMaps }

// decorateVerifierError makes verifier rejections readable.
//
// cilium/ebpf truncates the verifier log by default, and the useful part is
// always at the end. A rejection that says only "invalid argument" costs hours;
// the full log usually points straight at the offending instruction.
func decorateVerifierError(err error) error {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		//nolint:errorlint // deliberately the full verifier log (%+v), not the
		// truncated error message — that is what matters on a BPF load failure.
		return fmt.Errorf("%+v", ve)
	}
	return err
}
