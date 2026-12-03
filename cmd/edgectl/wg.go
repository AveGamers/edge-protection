package main

import (
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/AveGamers/edge-protection/internal/wg"
)

func wgCommand(args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	switch args[0] {
	case "status":
		return wgStatus(args[1:])
	case "genkey":
		return wgGenKey()
	default:
		return fmt.Errorf("wg: unknown subcommand %q (try status, genkey)", args[0])
	}
}

func wgStatus(args []string) error {
	asJSON := false
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		}
	}

	m, err := wg.New()
	if err != nil {
		return err
	}
	defer m.Close()

	devices, err := m.Devices()
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		fmt.Println("no WireGuard interfaces found")
		return nil
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(devices)
	}

	for _, d := range devices {
		health := "healthy"
		if !d.Healthy() {
			health = "DEGRADED"
		}
		fmt.Printf("interface %s  (%s)\n", d.Name, health)
		fmt.Printf("  public key : %s\n", d.PublicKey)
		fmt.Printf("  listen port: %d\n", d.ListenPort)
		fmt.Printf("  peers      : %d\n\n", len(d.Peers))

		if len(d.Peers) == 0 {
			continue
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "  PEER\tENDPOINT\tHANDSHAKE\tRX\tTX\tALLOWED IPS")
		for _, p := range d.Peers {
			shake := "never"
			if !p.LastHandshake.IsZero() {
				shake = fmt.Sprintf("%s ago", p.Since.Round(time.Second))
			}
			mark := "OK"
			if !p.Healthy {
				mark = "!!"
			}
			fmt.Fprintf(w, "  %s %s\t%s\t%s\t%s\t%s\t%v\n",
				mark, short(p.PublicKey), dash(p.Endpoint), shake,
				bytesHuman(p.RxBytes), bytesHuman(p.TxBytes), p.AllowedIPs)
		}
		w.Flush()
		fmt.Println()
	}
	return nil
}

func wgGenKey() error {
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		return err
	}
	// The private key is printed once, to a terminal, for the operator to place
	// into a config with 0600. It is never logged or stored by this tool.
	fmt.Printf("private key: %s\n", kp.Private)
	fmt.Printf("public key : %s\n", kp.Public)
	fmt.Fprintln(os.Stderr, "\nStore the private key with mode 0600 and never commit or log it.")
	return nil
}

func short(key string) string {
	if len(key) <= 12 {
		return key
	}
	return key[:9] + "…"
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func bytesHuman(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
