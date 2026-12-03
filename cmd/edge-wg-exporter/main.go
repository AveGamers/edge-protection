// Command edge-wg-exporter serves WireGuard tunnel metrics for Prometheus.
//
// It is a separate process from edge-sentry on purpose. Reading WireGuard needs
// CAP_NET_ADMIN, and the admission proxy — which sits in the public data path —
// has no business holding a capability that can reconfigure the host network.
// Keeping the privileged read in its own small, single-purpose binary is the
// clean separation.
//
// It binds a private address (loopback by default) and exposes only tunnel
// status. No private-key material is ever read out: the wg package strips it.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/AveGamers/edge-protection/internal/metrics"
	"github.com/AveGamers/edge-protection/internal/version"
	"github.com/AveGamers/edge-protection/internal/wg"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:9102", "address for the /metrics endpoint (keep it private)")
	stale := flag.Duration("stale-after", wg.DefaultHandshakeStale,
		"how long without a handshake marks a peer unhealthy")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("edge-wg-exporter", version.Get())
		return
	}

	m, err := wg.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "edge-wg-exporter:", err)
		os.Exit(1)
	}
	defer m.Close()
	m.HandshakeStaleAfter = *stale

	// Fail fast on a misconfiguration: if we cannot read WireGuard at all,
	// exiting is better than serving a permanently-erroring endpoint that
	// looks alive to Prometheus.
	if _, err := m.Devices(); err != nil {
		fmt.Fprintln(os.Stderr, "edge-wg-exporter: cannot read WireGuard:", err)
		fmt.Fprintln(os.Stderr, "  (needs CAP_NET_ADMIN; is WireGuard loaded?)")
		os.Exit(1)
	}

	srv := metrics.NewServer(*addr, metrics.NewWGCollector(m))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "edge-wg-exporter listening on %s\n", *addr)
	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "edge-wg-exporter:", err)
		os.Exit(1)
	}
}
