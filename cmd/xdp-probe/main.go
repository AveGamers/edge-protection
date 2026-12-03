// Command xdp-probe reports which XDP attach modes an interface supports.
//
// Run this before deploying a filter to a new node. The answer determines what
// performance to expect and whether the loader has to fall back.
//
// It attaches a program that returns XDP_PASS for every packet and detaches it
// again, so nothing is dropped. On virtio_net the attach reconfigures receive
// queues, which can cost a few packets — prefer a quiet moment on a busy node.
//
// Requires CAP_NET_ADMIN and CAP_BPF (in practice: root).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/AveGamers/edge-protection/internal/version"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

func main() {
	iface := flag.String("i", "eth0", "interface to probe")
	asJSON := flag.Bool("json", false, "emit JSON")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("xdp-probe", version.Get())
		return
	}

	result, err := xdp.Probe(*iface)
	if err != nil {
		fmt.Fprintln(os.Stderr, "xdp-probe:", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintln(os.Stderr, "xdp-probe:", err)
			os.Exit(1)
		}
		return
	}

	printReport(result)

	// A node with no working mode at all cannot run the filter. Signal that
	// clearly so install.sh can refuse to proceed.
	if result.Best == "" {
		os.Exit(1)
	}
}

func printReport(r xdp.ProbeResult) {
	fmt.Printf("Interface: %s", r.Interface)
	if r.Driver != "" {
		fmt.Printf("  (driver: %s)", r.Driver)
	}
	fmt.Println()
	fmt.Println()

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "MODE\tRESULT\tATTACH\tDETAIL")
	for _, m := range r.Modes {
		status := "not supported"
		if m.Supported {
			status = "OK"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.Mode, status, m.AttachDur.Round(1e5), m.Err)
	}
	w.Flush()
	fmt.Println()

	switch r.Best {
	case xdp.ModeNative, xdp.ModeOffload:
		fmt.Printf("Best available: %s — full XDP performance.\n", r.Best)
	case xdp.ModeGeneric:
		fmt.Println("Best available: generic (SKB mode).")
		fmt.Println()
		fmt.Println("The filter still runs ahead of netfilter and conntrack, so protection")
		fmt.Println("works — but packets are processed after sk_buff allocation, which costs")
		fmt.Println("most of XDP's speed advantage.")
		fmt.Println()
		fmt.Println("On virtio_net, a failed native attach is often caused by guest offloads.")
		fmt.Println("Worth retrying after: ethtool -K <iface> gro off lro off")
	default:
		fmt.Println("No XDP mode is available on this interface.")
		fmt.Println("Check that the kernel has BPF and XDP enabled and that you are root.")
	}
}
