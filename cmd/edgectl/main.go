// Command edgectl is the command line client for an edge node.
//
// It covers everything the web interface does, so an operator is never forced
// into a browser and the same operations can be scripted.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/AveGamers/edge-protection/internal/version"
)

const usage = `edgectl — control an edge-protection node

Usage:
  edgectl xdp <command> [flags]
  edgectl version

WireGuard commands:
  wg status   Interfaces, peers, handshakes and transfer
  wg genkey   Generate a key pair

XDP commands:
  load        Load and attach the filter (starts in dry-run)
  unload      Detach the filter; pinned state is kept unless --purge
  status      Attach mode, configuration and counters
  stats       Counters, optionally watched continuously
  events      Stream sampled flows
  config      Show or change the filter configuration
  block       Add a prefix to the blocklist
  unblock     Remove a prefix
  blocklist   List blocked prefixes
  ports       Show or set protected port policy
  panic       Clear the blocklist and return to dry-run (lockout recovery)

Run 'edgectl xdp <command> -h' for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "xdp":
		err = xdpCommand(ctx, os.Args[2:])
	case "wg":
		err = wgCommand(os.Args[2:])
	case "version", "--version", "-version":
		fmt.Println("edgectl", version.Get())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "edgectl: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "edgectl:", err)
		os.Exit(1)
	}
}
