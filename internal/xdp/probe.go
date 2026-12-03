// Package xdp loads and manages the edge's XDP programs.
//
// The probe in this file answers a question that has to be settled before any
// real filter is written: does this NIC accept a native XDP attach, or do we
// have to live with the generic (SKB) path?
//
// It matters a lot. Native XDP runs inside the driver's receive routine,
// before an sk_buff is even allocated — that is where the performance comes
// from. Generic XDP runs later, after allocation, and costs most of the
// benefit. Both still run ahead of netfilter and conntrack, so generic is a
// usable fallback, not a failure.
//
// The probe deliberately needs no clang: the test program is assembled
// directly as BPF instructions, so it runs on a node with no build toolchain.
package xdp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// Mode is an XDP attach mode, ordered from fastest to most compatible.
type Mode string

const (
	// ModeUnknown means the mode could not be determined — the kernel does
	// not report back how an already-attached link was created.
	ModeUnknown Mode = ""

	// ModeOffload runs the program on the NIC itself. Only a handful of
	// SmartNICs support this; virtio never will.
	ModeOffload Mode = "offload"

	// ModeNative runs inside the driver's receive path, before an sk_buff is
	// allocated. This is what we want.
	ModeNative Mode = "native"

	// ModeGeneric runs after sk_buff allocation. Slower, but still ahead of
	// netfilter and conntrack, and it works on every driver.
	ModeGeneric Mode = "generic"
)

// linkFlags maps a mode to the attach flag understood by the kernel.
func (m Mode) linkFlags() link.XDPAttachFlags {
	switch m {
	case ModeOffload:
		return link.XDPOffloadMode
	case ModeNative:
		return link.XDPDriverMode
	default:
		return link.XDPGenericMode
	}
}

// ModeResult records what happened when one mode was tried.
type ModeResult struct {
	Mode      Mode          `json:"mode"`
	Supported bool          `json:"supported"`
	Err       string        `json:"error,omitempty"`
	AttachDur time.Duration `json:"attachDuration,omitempty"`
}

// ProbeResult is the full outcome of a probe run.
type ProbeResult struct {
	Interface string       `json:"interface"`
	Driver    string       `json:"driver,omitempty"`
	Modes     []ModeResult `json:"modes"`

	// Best is the fastest mode that actually attached, empty if none did.
	Best Mode `json:"best,omitempty"`
}

// Supported reports whether m attached successfully.
func (r ProbeResult) Supported(m Mode) bool {
	for _, res := range r.Modes {
		if res.Mode == m {
			return res.Supported
		}
	}
	return false
}

// passProgram builds the smallest possible valid XDP program: return XDP_PASS.
//
// Writing it as instructions rather than compiling C keeps the probe usable on
// nodes without clang — which is every production edge node, by design.
func passProgram() (*ebpf.Program, error) {
	return ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "edge_probe_pass",
		Type: ebpf.XDP,
		Instructions: asm.Instructions{
			// XDP_PASS == 2
			asm.Mov.Imm(asm.R0, 2),
			asm.Return(),
		},
		// The kernel only lets a program call GPL-only helpers if the object
		// declares a GPL-compatible license. This says nothing about the
		// licensing of our own userspace code.
		License: "GPL",
	})
}

// Probe attaches a trivial pass-through program to iface in each mode, records
// which ones the kernel accepts, and detaches again.
//
// It is safe to run against live traffic: the program returns XDP_PASS for
// every packet, so nothing is dropped or altered. On some drivers — virtio_net
// among them — attaching does reconfigure the receive queues, which can cost a
// few packets. Prefer a quiet moment on a production node.
func Probe(iface string) (ProbeResult, error) {
	result := ProbeResult{Interface: iface}

	dev, err := net.InterfaceByName(iface)
	if err != nil {
		return result, fmt.Errorf("looking up interface %q: %w", iface, err)
	}
	result.Driver = driverName(iface)

	// BPF objects are charged against the memlock rlimit on older kernels.
	// Removing it is the standard prelude for any loader.
	if err := rlimit.RemoveMemlock(); err != nil {
		return result, fmt.Errorf("removing memlock limit: %w", err)
	}

	prog, err := passProgram()
	if err != nil {
		return result, fmt.Errorf("building probe program: %w", err)
	}
	defer prog.Close()

	for _, mode := range []Mode{ModeOffload, ModeNative, ModeGeneric} {
		result.Modes = append(result.Modes, tryAttach(prog, dev.Index, mode))
	}

	// Modes were tried fastest-first, so the first success is the best one.
	for _, m := range result.Modes {
		if m.Supported {
			result.Best = m.Mode
			break
		}
	}
	return result, nil
}

// tryAttach performs a single attach/detach cycle and reports the outcome.
func tryAttach(prog *ebpf.Program, ifIndex int, mode Mode) ModeResult {
	res := ModeResult{Mode: mode}

	start := time.Now()
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: ifIndex,
		Flags:     mode.linkFlags(),
	})
	res.AttachDur = time.Since(start)

	if err != nil {
		res.Err = classifyAttachError(err)
		return res
	}

	// Detach immediately. Leaving a program attached after a diagnostic run
	// would be a nasty surprise on a production node.
	if cerr := l.Close(); cerr != nil {
		res.Err = fmt.Sprintf("attached but failed to detach: %v", cerr)
		return res
	}

	res.Supported = true
	return res
}

// classifyAttachError turns kernel errnos into something an operator can act
// on. "operation not supported" alone does not explain which of several very
// different causes applies.
func classifyAttachError(err error) string {
	switch {
	case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.EINVAL):
		return fmt.Sprintf("not supported by this driver (%v)", err)
	case errors.Is(err, unix.EBUSY):
		return fmt.Sprintf("another XDP program is already attached (%v)", err)
	case errors.Is(err, unix.ENOMEM):
		return fmt.Sprintf("out of memory, or too few queues for the CPU count (%v)", err)
	case errors.Is(err, unix.EPERM):
		return fmt.Sprintf("insufficient privileges, need CAP_NET_ADMIN and CAP_BPF (%v)", err)
	default:
		return err.Error()
	}
}

// driverName reads the driver backing an interface from sysfs. Best effort:
// the probe still works without it.
func driverName(iface string) string {
	target, err := os.Readlink("/sys/class/net/" + iface + "/device/driver")
	if err != nil {
		return ""
	}
	// The symlink points at .../drivers/<name>; we only want the last element.
	for i := len(target) - 1; i >= 0; i-- {
		if target[i] == '/' {
			return target[i+1:]
		}
	}
	return target
}
