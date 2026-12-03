// Command edge-mcp is the Model Context Protocol adapter for edge-protection.
//
// It is a stdio MCP server an agent runtime launches as a subprocess. On start
// it logs in to edged's REST API with a service account and then exposes a
// handful of tools — read the traffic analysis and proposals, approve/reject/
// roll back a proposal — over newline-delimited JSON-RPC on stdin/stdout.
//
// It holds no privileges of its own: everything it can do, it does through the
// authenticated REST API, bound by that account's role and recorded in the same
// audit log. Give it a viewer account for read-only insight, an editor account
// to let an agent act on proposals.
//
// Configuration is via environment, so no secret ends up on a command line:
//
//	EDGE_API_URL       base URL of edged (default http://127.0.0.1:8080)
//	EDGE_API_USER      service account username (required)
//	EDGE_API_PASSWORD  service account password (required)
//	EDGE_API_TOTP      current TOTP code, only if the account has 2FA
package main

import (
	"fmt"
	"os"

	"github.com/AveGamers/edge-protection/internal/mcp"
	"github.com/AveGamers/edge-protection/internal/version"
)

func main() {
	base := envOr("EDGE_API_URL", "http://127.0.0.1:8080")
	user := os.Getenv("EDGE_API_USER")
	pass := os.Getenv("EDGE_API_PASSWORD")
	totp := os.Getenv("EDGE_API_TOTP")

	if user == "" || pass == "" {
		fmt.Fprintln(os.Stderr, "edge-mcp: EDGE_API_USER and EDGE_API_PASSWORD are required")
		os.Exit(2)
	}

	client, err := mcp.NewClient(base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "edge-mcp: client:", err)
		os.Exit(1)
	}
	if err := client.Login(user, pass, totp); err != nil {
		fmt.Fprintln(os.Stderr, "edge-mcp: login:", err)
		os.Exit(1)
	}

	srv := mcp.NewServer(client, version.Get().Version)
	if err := srv.Serve(os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "edge-mcp: serve:", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
