package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

func xdpCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("xdp: no subcommand given (try 'edgectl xdp status')")
	}
	switch args[0] {
	case "load":
		return xdpLoad(args[1:])
	case "unload":
		return xdpUnload(args[1:])
	case "status":
		return xdpStatus(args[1:])
	case "stats":
		return xdpStats(ctx, args[1:])
	case "events":
		return xdpEvents(ctx, args[1:])
	case "config":
		return xdpConfig(args[1:])
	case "block":
		return xdpBlock(args[1:])
	case "unblock":
		return xdpUnblock(args[1:])
	case "blocklist":
		return xdpBlocklist(args[1:])
	case "ports":
		return xdpPorts(args[1:])
	case "panic":
		return xdpPanic(args[1:])
	default:
		return fmt.Errorf("xdp: unknown subcommand %q", args[0])
	}
}

// open connects to an already-running filter.
func open(fs *flag.FlagSet) (*xdp.Loader, error) {
	pin := fs.Lookup("pin").Value.String()
	return xdp.Open(pin)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("xdp "+name, flag.ExitOnError)
	fs.String("pin", xdp.DefaultPinPath, "pin directory of the loaded filter")
	return fs
}

// ---------------------------------------------------------------------------

func xdpLoad(args []string) error {
	fs := newFlagSet("load")
	iface := fs.String("i", "eth0", "interface to attach to")
	mode := fs.String("mode", "", "attach mode: native or generic (default: native, falling back)")
	strict := fs.Bool("strict", false, "fail instead of falling back to a slower mode")
	enforce := fs.Bool("enforce", false, "start enforcing immediately (default: dry-run)")
	_ = fs.Parse(args)

	l, err := xdp.Load(xdp.Options{
		Interface:  *iface,
		PinPath:    fs.Lookup("pin").Value.String(),
		Mode:       xdp.Mode(*mode),
		NoFallback: *strict,
	})
	if err != nil {
		return err
	}
	// Close only releases our file descriptors. The program stays attached
	// through its pinned link and the maps keep their contents.
	defer l.Close()

	fmt.Printf("attached to %s in %s mode\n", *iface, l.AttachedMode)

	cur, err := l.Config()
	if err != nil {
		return err
	}
	if *enforce && !cur.Enforce {
		cur.Enforce = true
		if err := l.SetConfig(cur); err != nil {
			return err
		}
		fmt.Println("mode: ENFORCE (dropping)")
	} else if cur.Enforce {
		fmt.Println("mode: ENFORCE (dropping) — carried over from the previous load")
	} else {
		fmt.Println("mode: dry-run — counting only, nothing is dropped")
		fmt.Println()
		fmt.Println("Watch 'edgectl xdp stats --watch' against real traffic before enforcing.")
	}
	return nil
}

func xdpUnload(args []string) error {
	fs := newFlagSet("unload")
	iface := fs.String("i", "eth0", "interface to detach from")
	purge := fs.Bool("purge", false, "also discard pinned state (blocklist, rate limits)")
	_ = fs.Parse(args)

	if err := xdp.Detach(*iface); err != nil {
		return err
	}
	fmt.Printf("detached from %s\n", *iface)

	if *purge {
		l, err := open(fs)
		if err != nil {
			return err
		}
		defer l.Close()
		if err := l.Unpin(); err != nil {
			return err
		}
		fmt.Println("pinned state discarded")
	}
	return nil
}

func xdpStatus(args []string) error {
	fs := newFlagSet("status")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	cfg, err := l.Config()
	if err != nil {
		return err
	}
	st, err := l.Stats()
	if err != nil {
		return err
	}
	blocked, err := l.Blocklist()
	if err != nil {
		return err
	}
	ports, err := l.Ports()
	if err != nil {
		return err
	}

	mode := "DRY-RUN (counting only)"
	if cfg.Enforce {
		mode = "ENFORCE (dropping)"
	}
	fmt.Println("Mode:      ", mode)
	fmt.Printf("SYN limit:  %s\n", limitDesc(cfg.SynRate, cfg.SynBurst))
	fmt.Printf("UDP limit:  %s\n", limitDesc(cfg.UDPRate, cfg.UDPBurst))
	fmt.Printf("Blocklist:  %d prefixes\n", len(blocked))
	fmt.Printf("Ports:      %d protected\n", len(ports))
	fmt.Println()
	printStats(st)
	return nil
}

func limitDesc(rate, burst uint32) string {
	if rate == 0 {
		return "disabled"
	}
	return fmt.Sprintf("%d/s per source, burst %d", rate, burst)
}

func xdpStats(ctx context.Context, args []string) error {
	fs := newFlagSet("stats")
	watch := fs.Duration("watch", 0, "repeat at this interval (e.g. 5s)")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	if *watch <= 0 {
		st, err := l.Stats()
		if err != nil {
			return err
		}
		printStats(st)
		return nil
	}

	prev, err := l.Stats()
	if err != nil {
		return err
	}
	tick := time.NewTicker(*watch)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			cur, err := l.Stats()
			if err != nil {
				return err
			}
			// Deltas, not totals: on a long-running filter the absolute
			// numbers stop telling you anything about right now.
			fmt.Printf("%s  pkts %+d  would-drop %+d  dropped %+d  syn-rate %+d  raknet-invalid %+d  blocklist %+d\n",
				time.Now().Format("15:04:05"),
				cur.PktsTotal-prev.PktsTotal,
				cur.WouldDrop-prev.WouldDrop,
				cur.PktsDropped-prev.PktsDropped,
				cur.SynRate-prev.SynRate,
				cur.RakNetInvalid-prev.RakNetInvalid,
				cur.BlocklistHit-prev.BlocklistHit,
			)
			prev = cur
		}
	}
}

func printStats(s xdp.Stats) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	row := func(label string, v uint64) { fmt.Fprintf(w, "%s\t%d\t\n", label, v) }

	row("packets total", s.PktsTotal)
	row("passed", s.PktsPassed)
	row("dropped (actual)", s.PktsDropped)
	row("would drop", s.WouldDrop)
	fmt.Fprintln(w, "\t\t")
	row("blocklist hits", s.BlocklistHit)
	row("malformed", s.Malformed)
	row("port closed", s.PortClosed)
	row("SYN rate limited", s.SynRate)
	row("UDP rate limited", s.UDPRate)
	row("RakNet invalid", s.RakNetInvalid)
	row("RakNet validated", s.RakNetValidated)
	fmt.Fprintln(w, "\t\t")
	row("IPv4", s.IPv4)
	row("IPv6", s.IPv6)
	row("non-IP", s.NonIP)
	row("samples lost", s.EventsLost)
	w.Flush()

	if s.PktsTotal > 0 {
		fmt.Printf("\ndrop rate: %.4f%%\n", s.DropRate()*100)
	}
}

func xdpEvents(ctx context.Context, args []string) error {
	fs := newFlagSet("events")
	onlyDrops := fs.Bool("drops", false, "show only packets judged drop-worthy")
	limit := fs.Int("n", 0, "stop after this many events (0 = unlimited)")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	events, errs, err := l.Events(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("%-12s %-40s %-7s %-6s %-9s %s\n",
		"TIME", "SOURCE", "DPORT", "PROTO", "VERDICT", "REASON")

	n := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errs:
			return err
		case ev, ok := <-events:
			if !ok {
				return nil
			}
			if *onlyDrops && !ev.Dropped {
				continue
			}
			verdict := "pass"
			if ev.Dropped {
				verdict = "DROP"
			}
			fmt.Printf("%-12s %-40s %-7d %-6s %-9s %s\n",
				ev.Time.Format("15:04:05.000"),
				netip.AddrPortFrom(ev.Source, ev.SPort).String(),
				ev.DPort, protoName(ev.Proto), verdict, ev.Why)

			n++
			if *limit > 0 && n >= *limit {
				return nil
			}
		}
	}
}

func protoName(p uint8) string {
	switch p {
	case xdp.ProtoTCP:
		return "tcp"
	case xdp.ProtoUDP:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmp6"
	default:
		return fmt.Sprint(p)
	}
}

func xdpConfig(args []string) error {
	fs := newFlagSet("config")
	enforce := fs.String("enforce", "", "true to drop, false for dry-run")
	synRate := fs.Int("syn-rate", -1, "SYNs per second per source (0 disables)")
	synBurst := fs.Int("syn-burst", -1, "SYN burst allowance per source")
	udpRate := fs.Int("udp-rate", -1, "UDP packets per second per source (0 disables)")
	udpBurst := fs.Int("udp-burst", -1, "UDP burst allowance per source")
	sample := fs.Int("sample-every", -1, "emit one in N pass samples (0 disables sampling)")
	samplePasses := fs.String("sample-passes", "", "true to sample accepted flows too")
	dropUnlisted := fs.String("drop-unlisted", "", "true to drop traffic to unprotected ports")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	cfg, err := l.Config()
	if err != nil {
		return err
	}

	changed := false
	setBool := func(s string, dst *bool) error {
		if s == "" {
			return nil
		}
		switch s {
		case "true", "yes", "on", "1":
			*dst = true
		case "false", "no", "off", "0":
			*dst = false
		default:
			return fmt.Errorf("expected true or false, got %q", s)
		}
		changed = true
		return nil
	}
	setU32 := func(v int, dst *uint32) {
		if v >= 0 {
			*dst = uint32(v)
			changed = true
		}
	}

	if err := setBool(*enforce, &cfg.Enforce); err != nil {
		return fmt.Errorf("-enforce: %w", err)
	}
	if err := setBool(*samplePasses, &cfg.SamplePasses); err != nil {
		return fmt.Errorf("-sample-passes: %w", err)
	}
	if err := setBool(*dropUnlisted, &cfg.DropUnlisted); err != nil {
		return fmt.Errorf("-drop-unlisted: %w", err)
	}
	setU32(*synRate, &cfg.SynRate)
	setU32(*synBurst, &cfg.SynBurst)
	setU32(*udpRate, &cfg.UDPRate)
	setU32(*udpBurst, &cfg.UDPBurst)
	setU32(*sample, &cfg.SampleEvery)

	if changed {
		// A burst smaller than the rate makes the limiter reject traffic that
		// is within its own configured rate. Almost always a typo.
		if cfg.SynRate > 0 && cfg.SynBurst < cfg.SynRate {
			fmt.Fprintf(os.Stderr,
				"warning: syn-burst (%d) is below syn-rate (%d); bursts of legitimate traffic will be limited\n",
				cfg.SynBurst, cfg.SynRate)
		}
		if cfg.UDPRate > 0 && cfg.UDPBurst < cfg.UDPRate {
			fmt.Fprintf(os.Stderr,
				"warning: udp-burst (%d) is below udp-rate (%d); bursts of legitimate traffic will be limited\n",
				cfg.UDPBurst, cfg.UDPRate)
		}
		if err := l.SetConfig(cfg); err != nil {
			return err
		}
	}

	mode := "dry-run"
	if cfg.Enforce {
		mode = "ENFORCE"
	}
	fmt.Printf("mode           %s\n", mode)
	fmt.Printf("syn            %s\n", limitDesc(cfg.SynRate, cfg.SynBurst))
	fmt.Printf("udp            %s\n", limitDesc(cfg.UDPRate, cfg.UDPBurst))
	fmt.Printf("sample-every   %d\n", cfg.SampleEvery)
	fmt.Printf("sample-passes  %t\n", cfg.SamplePasses)
	fmt.Printf("drop-unlisted  %t\n", cfg.DropUnlisted)
	return nil
}

// xdpPanic is the recovery path for exactly one situation: somebody is locked
// out of the machine by its own filter.
//
// It clears the blocklist and returns the filter to dry-run. Meant to be typed
// at a hoster console when SSH no longer answers, so it does the least
// surprising thing and says plainly what it did.
func xdpPanic(args []string) error {
	fs := newFlagSet("panic")
	keepMode := fs.Bool("keep-enforce", false, "clear the blocklist but stay in enforce mode")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	entries, err := l.Blocklist()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := l.Unblock(e.Prefix); err != nil {
			return fmt.Errorf("unblocking %s: %w", e.Prefix, err)
		}
	}
	fmt.Printf("blocklist cleared (%d entries removed)\n", len(entries))

	if *keepMode {
		fmt.Println("filter left in enforce mode as requested")
		return nil
	}

	cfg, err := l.Config()
	if err != nil {
		return err
	}
	cfg.Enforce = false
	if err := l.SetConfig(cfg); err != nil {
		return err
	}
	fmt.Println("filter set to dry-run; nothing is being dropped")
	fmt.Println()
	fmt.Println("Re-enable with: edgectl xdp config -enforce true")
	return nil
}

func xdpBlock(args []string) error {
	fs := newFlagSet("block")
	ttl := fs.Duration("ttl", 0, "expire after this long (0 = permanent)")
	force := fs.Bool("force", false, "block even the address you are connected from")
	_ = fs.Parse(args)

	if fs.NArg() != 1 {
		return errors.New("usage: edgectl xdp block <prefix|address> [-ttl 1h]")
	}
	prefix, err := parsePrefix(fs.Arg(0))
	if err != nil {
		return err
	}

	// The blocklist drops a source on every port, SSH included. Blocking the
	// address you are typing from ends the session and locks you out until
	// the TTL expires — so it has to be asked for explicitly.
	if !*force {
		if self, ok := sshClientAddr(); ok && prefix.Contains(self) {
			return fmt.Errorf(
				"%s covers %s, the address you are connected from.\n"+
					"Blocking it would drop this session on every port, SSH included.\n"+
					"Pass -force if you really mean it", prefix, self)
		}
	}

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	if err := l.Block(prefix, *ttl, xdp.ReasonBlocklist); err != nil {
		return err
	}
	if *ttl > 0 {
		fmt.Printf("blocked %s for %s\n", prefix, *ttl)
	} else {
		fmt.Printf("blocked %s permanently\n", prefix)
	}
	return nil
}

func xdpUnblock(args []string) error {
	fs := newFlagSet("unblock")
	_ = fs.Parse(args)

	if fs.NArg() != 1 {
		return errors.New("usage: edgectl xdp unblock <prefix|address>")
	}
	prefix, err := parsePrefix(fs.Arg(0))
	if err != nil {
		return err
	}

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	if err := l.Unblock(prefix); err != nil {
		return err
	}
	fmt.Printf("unblocked %s\n", prefix)
	return nil
}

func xdpBlocklist(args []string) error {
	fs := newFlagSet("blocklist")
	reap := fs.Bool("reap", false, "remove expired entries")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	if *reap {
		n, err := l.ReapExpired()
		if err != nil {
			return err
		}
		fmt.Printf("removed %d expired entries\n", n)
		return nil
	}

	entries, err := l.Blocklist()
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Println("blocklist is empty")
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Prefix.String() < entries[j].Prefix.String()
	})

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PREFIX\tEXPIRES\tREASON")
	for _, e := range entries {
		expiry := "never"
		switch {
		case e.Expired:
			expiry = "expired"
		case e.Expires > 0:
			expiry = e.Expires.Round(time.Second).String()
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", e.Prefix, expiry, xdp.ReasonName(e.Reason))
	}
	return w.Flush()
}

func xdpPorts(args []string) error {
	fs := newFlagSet("ports")
	set := fs.String("set", "", "add a policy: port/proto, e.g. 25565/tcp")
	del := fs.String("delete", "", "remove a policy: port/proto")
	raknet := fs.Bool("raknet", false, "validate RakNet framing on this port")
	synRate := fs.Bool("syn-rate", false, "apply the SYN limiter on this port")
	udpRate := fs.Bool("udp-rate", false, "apply the UDP limiter on this port")
	_ = fs.Parse(args)

	l, err := open(fs)
	if err != nil {
		return err
	}
	defer l.Close()

	switch {
	case *set != "":
		port, proto, err := parsePortProto(*set)
		if err != nil {
			return err
		}
		var flags uint32
		if *raknet {
			flags |= xdp.PortFlagRakNet
		}
		if *synRate {
			flags |= xdp.PortFlagSynRate
		}
		if *udpRate {
			flags |= xdp.PortFlagUDPRate
		}
		if err := l.SetPort(port, proto, flags); err != nil {
			return err
		}
		fmt.Printf("policy set for %s\n", *set)
		return nil

	case *del != "":
		port, proto, err := parsePortProto(*del)
		if err != nil {
			return err
		}
		if err := l.DeletePort(port, proto); err != nil {
			return err
		}
		fmt.Printf("policy removed for %s\n", *del)
		return nil
	}

	ports, err := l.Ports()
	if err != nil {
		return err
	}
	if len(ports) == 0 {
		fmt.Println("no protected ports configured")
		fmt.Println("(traffic to unlisted ports passes through to nftables)")
		return nil
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PORT\tPROTO\tPOLICY")
	for _, p := range ports {
		var pol []string
		if p.Flags&xdp.PortFlagRakNet != 0 {
			pol = append(pol, "raknet")
		}
		if p.Flags&xdp.PortFlagSynRate != 0 {
			pol = append(pol, "syn-rate")
		}
		if p.Flags&xdp.PortFlagUDPRate != 0 {
			pol = append(pol, "udp-rate")
		}
		if len(pol) == 0 {
			pol = []string{"none"}
		}
		fmt.Fprintf(w, "%d\t%s\t%v\n", p.Port, protoName(p.Proto), pol)
	}
	return w.Flush()
}

// parsePrefix accepts both a prefix and a bare address, treating the latter as
// a host route. Typing "/32" every time would be pure friction.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a prefix", s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parsePortProto(s string) (uint16, uint8, error) {
	var port int
	var proto string
	if _, err := fmt.Sscanf(s, "%d/%s", &port, &proto); err != nil {
		return 0, 0, fmt.Errorf("expected port/proto such as 25565/tcp, got %q", s)
	}
	if port < 1 || port > 65535 {
		return 0, 0, fmt.Errorf("port %d is out of range", port)
	}
	switch proto {
	case "tcp":
		return uint16(port), xdp.ProtoTCP, nil
	case "udp":
		return uint16(port), xdp.ProtoUDP, nil
	default:
		return 0, 0, fmt.Errorf("unknown protocol %q, expected tcp or udp", proto)
	}
}

// sshClientAddr returns the address of the current SSH session, if there is
// one. SSH_CLIENT is "<addr> <srcport> <dstport>".
func sshClientAddr() (netip.Addr, bool) {
	for _, key := range []string{"SSH_CLIENT", "SSH_CONNECTION"} {
		v := os.Getenv(key)
		if v == "" {
			continue
		}
		field, _, _ := strings.Cut(v, " ")
		if addr, err := netip.ParseAddr(field); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
