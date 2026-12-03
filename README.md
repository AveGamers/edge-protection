# edge-protection

Layer-7 DDoS protection for game and web applications. An edge node accepts
public traffic, filters it at the kernel and protocol level, and forwards only
the cleaned remainder to the actual servers.

The first target application is Minecraft (Java and Bedrock); the filter model is
designed to support further protocols.

> [!NOTE]
> **AI agents:** start with [`AGENTS.md`](AGENTS.md). To deploy, follow
> [`docs/deploy-guide.md`](docs/deploy-guide.md) step by step, including its API
> flow and checks. Known problems are in the
> [issues](https://github.com/AveGamers/edge-protection/issues) and the
> [wiki](https://github.com/AveGamers/edge-protection/wiki/Troubleshooting).
> Report anything wrong or unclear as an issue using the templates, and never
> include passwords, keys, tokens or cookies.

## Installation

Requirements: Debian or Ubuntu on x86_64 with systemd; for the XDP filter the
kernel must expose BTF (`/sys/kernel/btf/vmlinux`).

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/AveGamers/edge-protection/main/install.sh && sudo bash install.sh
```

Downloading first means a failed download can never run a partial script.
The installer installs the latest release (a pre-release if no stable release
exists yet). To pin a version, set `EDGE_VERSION`.

Later updates are offered in the dashboard (Settings → System) or run with
`sudo edge-update`. See [`docs/operations.md`](docs/operations.md#update-order).

For a complete walkthrough with a Minecraft server, see
[`docs/deploy-guide.md`](docs/deploy-guide.md).

The installer asks nothing and needs no confirmation. At the end it prints the
dashboard address (`https://<server IP>`, or the domain if `EDGE_DOMAIN` was
set), the admin user and a one-time password; the admin sets their own password
at first login. By IP the browser warns once about the certificate (internal
certificate) until a domain is set under Settings → Domain & certificates.

For unattended installs, set the optional environment variables:

```bash
sudo EDGE_DOMAIN=edge.example.com EDGE_ACME_EMAIL=admin@example.com bash install.sh
```

| Variable | Meaning |
|---|---|
| `EDGE_VERSION` | Pin a release tag to install (default: the latest release; also useful if the GitHub API rate limit blocks the lookup) |
| `EDGE_DOMAIN` | Dashboard hostname. The dashboard takes it over once at first start and owns it afterwards |
| `EDGE_TLS_MODE` | `acme` (default; Let's Encrypt, needs public DNS and ports 80/443) or `internal` (Caddy's local CA). Only relevant with `EDGE_DOMAIN` |
| `EDGE_ACME_EMAIL` | Contact address for ACME |
| `EDGE_ENABLE_OBSERVABILITY` | Install the Prometheus/Grafana/Loki stack (`y`/`n`) |
| `EDGE_ENABLE_PROTECTION` | Enable the protection features: threat feeds, CrowdSec (`y`/`n`, default `y`) |
| `EDGE_ADMIN_USER` | Name of the first admin account (default: `admin`) |

A fresh node detects its WAN interface (IPv4 default route) and the public
addresses on it. Behind NAT none are found; add the public address in the
dashboard under Settings → Node. Grafana is served at `/grafana` under every
dashboard address or domain.

The domain and certificate settings can be changed later under Settings → Domain & certificates.

The first login (one-time password, then the admin's own) opens a setup wizard
on fresh installs: Account (two-factor, recommended), Node, Domain &
certificates, Tunnel, Servers, Done. Domain and Tunnel are optional. Each step
is the regular settings page, so everything stays editable later. Skip the
wizard at any time ("Skip setup"); reopen it under Settings → Setup wizard.
Updated nodes never show it.

Update with `sudo edge-update`, remove with `sudo edge-uninstall`.

The web dashboard is multilingual (English and German). HTTP services are
served by the built-in Caddy with automatic HTTPS, and node settings are edited
under Settings → Node; see [`docs/operations.md`](docs/operations.md). Name, colour and logo can be set under Settings → Appearance.

## Architecture

```
Internet
   │
   ▼
 XDP @ NIC        L3/L4: blocklist, per-IP rate limits, flood drop,
   │              protocol sanity. Drops before conntrack or a
   │              socket is involved.
   ▼
 nftables         Stateful policy, NAT
   │
   ├─ edge-sentry     L7 admission: handshake parsing, host allowlist,
   │      │           status cache, rate limits, bot scoring.
   │      │           Suspicious addresses go back into the XDP blocklist.
   │      ▼
   │    gate          Minecraft proxy (unmodified, Apache-2.0)
   │
   └─ Caddy          HTTP services (automatic HTTPS, reverse proxy)
                      and the web UI
   │
   ▼
 Backends          via WireGuard or direct
```

Filtering ends at the edge. **How** the cleaned traffic reaches the backends is
independent of that: WireGuard is the default, but not mandatory.

### Why the split between kernel and userspace

XDP sees packets without TCP reassembly, so protocol filtering in the kernel
alone can be evaded with deliberately split or overlapping segments.
`edge-sentry` terminates TCP anyway and gets reassembly from the kernel, so it
is guaranteed to see the same byte stream as the application.

In short: XDP handles volumetric attacks and known attackers, userspace handles
protocol semantics.

## Components

| Binary | Purpose |
|---|---|
| `edged` | Control plane: configuration model, REST API, web UI, renders nftables/gate/Caddy/sentry |
| `edge-sentry` | Data plane: L7 admission in front of the proxy. Separate process so a control-plane failure does not take down the data path |
| `edgectl` | Local CLI: XDP filter status, WireGuard status and key generation, version |
| `xdp-probe` | Checks whether the kernel and NIC can load the XDP filter |
| `edge-wg-exporter` | Prometheus exporter for WireGuard tunnels |
| `edge-mcp` | MCP server that lets an AI assistant operate the API |

## Building

Requirements: Go 1.26+; for the XDP programs also clang/llvm and libbpf-dev.

```bash
make build     # binaries into bin/
make check     # formatting, vet, and tests (what CI runs)
make dist      # full release including BPF and web UI
make help      # all targets
```

BPF objects are compiled on the build host and embedded into the binary via
`go:embed`, so edge nodes need **no compiler**.

## Operations

Before any change that can affect reachability, take a backup and arm the
firewall watchdog; if you do not confirm in time, the firewall rolls back on
its own:

```bash
backup.sh
fw-guard.sh arm --timeout 300 --label "..."
# ... make the change, verify you can still connect ...
fw-guard.sh confirm
```

The node backs itself up daily to `/var/backups/edge-protection` (see
[Self-backups](docs/operations.md#self-backups)).

- [`docs/operations.md`](docs/operations.md): commit/confirm flow, `fw-guard`
  states, manual recovery with `rollback.sh`, backups, node settings, web
  proxy for HTTP services, XDP filter (blocklist,
  protection levels, port policies), edge-sentry, accepted residual risks.
- Settings → System: service status, logs, restarts and updates, see the
  [system page](docs/operations.md#system-page) section.
- [`docs/security-model.md`](docs/security-model.md): roles, sessions, login
  throttling, OIDC, Grafana SSO, never-block protection.

## Documentation

| | |
|---|---|
| [`docs/`](docs/) | Product documentation |
| [`AGENTS.md`](AGENTS.md) | Entry point for AI agents: where to start, safety rules, filing issues |
| [`docs/deploy-guide.md`](docs/deploy-guide.md) | Deploy the edge in front of a Minecraft server |
| [`docs/protection-features.md`](docs/protection-features.md) | Threat feeds, reputation, VPN/GeoIP blocking |
| [`docs/gdpr.md`](docs/gdpr.md) | Data protection concept (GDPR) |
| [`docs/dpa-template.md`](docs/dpa-template.md) | Data processing agreement template |
| [`docs/third-party.md`](docs/third-party.md) | Third-party components and licenses |

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Report vulnerabilities privately as
described in [`SECURITY.md`](SECURITY.md).

## License

edge-protection is licensed under the [AGPL-3.0](LICENSE). The BPF sources in
`bpf/` are dual-licensed **GPL-2.0-only OR MIT**. Third-party components and
their licenses are listed in [`docs/third-party.md`](docs/third-party.md).

Copyright (C) IT-WEHGEH / AveGamers.
