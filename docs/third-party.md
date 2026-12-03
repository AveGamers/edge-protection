# Third-Party Components and Licenses

This overview ships with the software. It deliberately separates components
that are **bundled or integrated** from those used only as a **reference**; no
code was taken from the latter.

## Bundled and integrated components

| Component | License | Usage |
|---|---|---|
| [gate](https://github.com/minekube/gate) | Apache-2.0 | Minecraft proxy behind `edge-sentry`. Used **unmodified**, not forked |
| [Caddy](https://github.com/caddyserver/caddy) | Apache-2.0 | TLS termination, ACME, web reverse proxy |
| [Prometheus](https://github.com/prometheus/prometheus) | Apache-2.0 | Metrics |
| [Grafana](https://github.com/grafana/grafana) | AGPL-3.0 | Dashboards. **Not modified and not linked**; run as a standalone service |
| [Loki](https://github.com/grafana/loki) | AGPL-3.0 | Log aggregation, also run as a standalone service |
| [cilium/ebpf](https://github.com/cilium/ebpf) | MIT | XDP loader and map access from Go |
| [wgctrl-go](https://github.com/WireGuard/wgctrl-go) | MIT | WireGuard management |
| [pquerna/otp](https://github.com/pquerna/otp) | Apache-2.0 | TOTP (two-factor) |
| [coreos/go-oidc](https://github.com/coreos/go-oidc) | Apache-2.0 | OIDC discovery and ID token verification (single sign-on) |
| [go-jose/go-jose](https://github.com/go-jose/go-jose) | Apache-2.0 | JWT/JWS handling (dependency of go-oidc) |
| [golang.org/x/oauth2](https://pkg.go.dev/golang.org/x/oauth2) | BSD-3-Clause | OAuth2 authorization code flow (single sign-on) |
| [prometheus/client_golang](https://github.com/prometheus/client_golang) | Apache-2.0 | Metrics exposition |
| [gopkg.in/yaml.v3](https://github.com/go-yaml/yaml) | MIT / Apache-2.0 | YAML configuration |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | BSD-3-Clause | Argon2id password hashing |

### Web UI (`web/`)

| Component | License | Usage |
|---|---|---|
| [React / react-dom](https://github.com/facebook/react) 18 | MIT | UI framework |
| [react-router](https://github.com/remix-run/react-router) 7 | MIT | Client-side routing |
| [Vite](https://github.com/vitejs/vite) 8 and `@vitejs/plugin-react` | MIT | Build tooling (dev only) |
| [TypeScript](https://github.com/microsoft/TypeScript) | Apache-2.0 | Build tooling (dev only) |

`edge-protection` itself is licensed under the **AGPL-3.0** (see `LICENSE`);
the BPF sources in `bpf/` are dual-licensed **GPL-2.0-only OR MIT**.
All integrated Go libraries use permissive licenses (MIT, Apache-2.0,
BSD-3-Clause) that are compatible with the AGPL-3.0. Apache-2.0 requires passing
on the license text and a notice of changes (here: no changes); both are
satisfied by this overview and the modules' `LICENSE` files.

### Note on the AGPL components

Grafana and Loki run as **unmodified, standalone processes** and are accessed
over HTTP. They are not linked with our code and are not modified.
(`edge-protection` itself is AGPL-3.0 anyway.)

Operators who do not want to rely on this interpretation can leave out the
observability stack; the data path works fully without it.

## Used as reference only

**No code was taken** from the following projects. They served as technical
reference for VarInt parsing under the BPF verifier, `bpf_timer`-based map
expiry, RakNet magic offsets, and rate-limit patterns.

| Project | License | Used for |
|---|---|---|
| [Outfluencer/Minecraft-XDP-eBPF](https://github.com/Outfluencer/Minecraft-XDP-eBPF) | BSD-3-Clause, BPF part GPL-2.0 | Minecraft packet validation in XDP |
| [gamemann/XDP-Firewall](https://github.com/gamemann/XDP-Firewall) | MIT | Rate-limit and map patterns |
| [Upioti/minecraft-bedrock-xdp-ebpf](https://github.com/Upioti/minecraft-bedrock-xdp-ebpf) | see repository | RakNet magic validation |
| [xdp-project/xdp-tutorial](https://github.com/xdp-project/xdp-tutorial) | GPL-2.0 / BSD | Test setup with veth and network namespaces |

**The GPL-2.0-licensed BPF code from Outfluencer's project was deliberately not
used.** Our XDP programs are written independently.

The BPF sources in `bpf/` are dual-licensed **GPL-2.0-only OR MIT** (SPDX
headers in each file) and carry the kernel license string `"Dual MIT/GPL"`,
which lets the program use `gpl_only` kernel helpers. Everything else in the
repository is AGPL-3.0.

## Data sources (Protection Features)

Threat feeds are fetched at runtime, not bundled; each source can be enabled or
disabled individually in the dashboard. Categories: **Blocklist** and
**Reputation** are enforced hard in the XDP filter, **VPN/Proxy** and **GeoIP**
softly in `edge-sentry` (where the username whitelist applies).

| Source | License / terms | Category | Key? |
|---|---|---|---|
| [FireHOL Level 1+2](https://github.com/firehol/blocklist-ipsets) | free, public-domain aggregation | Blocklist | no |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | free for own defense | Blocklist | no |
| [Tor Exit List](https://check.torproject.org/) | free | VPN/Proxy | no |
| [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) | MIT | VPN/Datacenter | no |
| [AbuseIPDB](https://www.abuseipdb.com/) | free tier (daily blacklist), API key | Reputation | yes |
| [CrowdSec](https://www.crowdsec.net/) | MIT (local agent/LAPI), bouncer key | Engine | yes |
| [DB-IP Lite Country](https://db-ip.com/db/download/ip-to-country-lite) | CC-BY-4.0 | GeoIP | no |

**DB-IP Lite** requires attribution. When the GeoIP block is used, the notice
"IP Geolocation by DB-IP (https://db-ip.com)" must be shown in the product
documentation or terms of use. The monthly database is downloaded automatically
for the current month (falling back to the previous month).

MaxMind GeoLite2 was deliberately **not** chosen: redistribution in a commercial
product is tied to account and EULA terms, while DB-IP Lite needs only
attribution.
