# Deploy edge-protection in front of a Minecraft server

Step-by-step guide for putting an edge node in front of a Java and/or Bedrock server. Everything here is also covered, in more detail, in [`operations.md`](operations.md). Where this guide and the code disagree, the code wins: please open an issue.

## What you need

- An **edge VPS**: Debian 13/12 or Ubuntu, x86_64, systemd, a public IPv4 address, and ideally a DNS name with A (and AAAA) records. For XDP the kernel must expose BTF (`/sys/kernel/btf/vmlinux`).
- The **backend server(s)** running Minecraft.
- Root on both machines.

Use a dedicated edge, not the game server itself. The edge filters traffic and the backend should stay out of its path.

Keep a way back:

- Keep the DNS TTL low (for example 300 seconds) before the switch.
- Be ready to point DNS straight at the backend again.
- Do not change firewall rules on the edge without confirming them (see below).

## Install

On the edge, as root:

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/AveGamers/edge-protection/main/install.sh
sudo bash install.sh
```

No version is needed: the installer takes the latest release (a pre-release if no stable release exists yet). `EDGE_VERSION=<tag>` pins one.

Optional variables (all in the README):

```bash
sudo EDGE_DOMAIN=edge.example.com EDGE_ACME_EMAIL=admin@example.com bash install.sh
```

The installer asks nothing. At the end it prints the dashboard address (`https://<server IP>`, or the domain), the admin user and a **one-time admin password**. That password appears only in the install output. Store it safely. Never paste it into an issue.

By IP the browser warns once about the certificate (internal certificate). That is expected until a domain is configured.

## Setup wizard

The first login opens the wizard. Each step is the regular settings page.

1. **Account.** Set your own password. Two-factor is recommended.
2. **Node.** Check the WAN interface and public addresses. Behind NAT none are detected: add the public address.
3. **Domain & certificates.** Optional. Set the dashboard domain and certificate mode.
4. **Tunnel.** Optional. Connect a backend over WireGuard (next section).
5. **Servers.** Define the Java and Bedrock services (below).
6. **Done.** **Finish** applies the firewall first. If the firewall changes, it must be **confirmed within 5 minutes**, otherwise it rolls back automatically. Check you can still reach the node and the dashboard, confirm, then choose Finish again.

"Skip setup" ends the wizard without applying. Reopen it under Settings → Setup wizard.

## Backend tunnel (WireGuard)

Tunnels → "Connect a backend" (wizard step 4):

1. Enter the address the backend reaches the edge at (its public IP or hostname), an interface name (for example `wg0`), the edge's tunnel address with network (default `10.66.N.1/24`; the backend gets the next address, for example `10.66.0.2`) and the listen port (default 51820).
2. edged creates the interface and shows the backend's WireGuard config **once**. It contains the backend's private key, which the edge does not keep. Never paste it into an issue or a log.
3. On the backend:

   ```bash
   apt install wireguard-tools
   # save the config as /etc/wireguard/edge.conf
   systemctl enable --now wg-quick@edge
   ```

4. Apply the firewall and confirm it. The tunnel port opens on the next apply.

Policy routing in one line: only replies from the backend's tunnel address go back through the edge (routing table 51820 plus `ip rule from <tunnel address>`), so players keep their real IP and the backend's own traffic keeps its normal route.

Check the tunnel from the edge with `edgectl wg status` (handshake should be recent).

## Java service

Under Servers, add a service:

| Field | Value |
|---|---|
| protocol | `minecraft-java` |
| listen | port 25565, address empty |
| hostnames | the DNS names players use, for example `mc.example.com` |
| endpoint host / port | the backend's tunnel address, for example `10.66.0.2`, port 25565 |
| transport | `wireguard` |
| tunnel | the interface name from the tunnel step, for example `wg0` |
| proxyProtocol | on |

Unlisted hostnames are rejected, and so is a connection by bare IP: list the IP as a hostname if players should connect that way. Check both with the probe below.

Then enable PROXY protocol on the backend:

- **Paper:** `proxies.proxy-protocol: true` in `config/paper-global.yml`.
- **Velocity / BungeeCord:** their own proxy-protocol option.

With `proxyProtocol` on, the backend **rejects connections without the PROXY header**. Enable both sides together, then restart the backend. Result when it works: the backend log shows the real player IP, not the tunnel address.

## Bedrock / Geyser

Add a second service:

| Field | Value |
|---|---|
| protocol | `minecraft-bedrock` |
| listen | port 19132 |
| endpoint host / port | the backend's tunnel address, port 19132 |
| transport | `wireguard`, tunnel `wg0` |

Bedrock forwarding is plain DNAT (UDP, and TCP of the same port). Backends of forwarded services must be IP addresses.

On Geyser (`config.yml`):

- `bedrock.address` **must be the backend's tunnel address** (for example `10.66.0.2`), not `0.0.0.0`. A wildcard UDP socket answers from the backend's normal route, the replies bypass the tunnel and players time out. This was verified in a real test.
- `transport: nethernet` (recommended). Current Bedrock clients (26.60 and later) join over NetherNet; RakNet is the legacy path. Use `both` only if older clients must still join over RakNet (see below).
- **Warning: set `signaling.advertise-addresses` to the edge's public IP or hostname and set `signaling.stun-discovery: false`.** With an empty list and STUN discovery on, Geyser asks public STUN servers for its own address and advertises it. Behind the edge that is the backend's real public address, so players connect to the origin directly, bypass the edge and expose it.
- Geyser 2.12 migrates an older config to `transport: nethernet`, `advertise-addresses: []` and `stun-discovery: true`. Re-check both settings after every Geyser upgrade. The log line `Running STUN discovery through ...` means discovery is on.
- Allow the Bedrock port for TCP and UDP on the backend.

Example (recommended nethernet setup):

```yaml
bedrock:
  address: 10.66.0.2        # the backend's tunnel address
  port: 19132
  transport: nethernet
  signaling:
    mode: builtin
    advertise-addresses: ["mc.example.com"]   # the edge's public hostname or IP
    stun-discovery: false
```

Example for `transport: both` (only for legacy RakNet clients). RakNet and the built-in signaling use the `minecraft-bedrock` service (UDP and TCP 19132). NetherNet UDP needs a second service:

| Service | Listen | Endpoint |
|---|---|---|
| `minecraft-bedrock` | 19132 | tunnel address, port 19132 |
| `udp` | 19133 | tunnel address, port 19133 |

Geyser lines that differ: `transport: both` and `webrtc-port: 19133`.

The XDP filter's Bedrock validation already lets NetherNet (STUN, DTLS) through on the Bedrock port, so raising the protection level does not break it.

The stock Bedrock Dedicated Server cannot bind to one address. List its port (19132) under "UDP ports of servers that listen on 0.0.0.0" when you create the tunnel (API: `"udpPorts": [19132]`); its replies then go through the tunnel. See [operations.md](operations.md#connect-a-backend-wireguard-tunnel) for adding it to an existing tunnel.

## Apply and confirm

After saving services in the dashboard:

1. **Services → Save & apply** activates the sentry and gate configuration.
2. Apply the firewall. It arms a rollback watchdog. **Confirm within 5 minutes** (a banner on every page asks for it), otherwise the firewall rolls back.
3. Verify (next section) before you change DNS.

## Verify

Run from a machine **outside** the edge (the repo's `deploy/` directory has the probes; they need only Python 3):

```bash
# allowed hostname: expect OK and the MOTD
python3 deploy/mc-probe.py mc.example.com --addr 203.0.113.10

# unknown hostname: expect REJECTED
python3 deploy/mc-probe.py evil.example.com --addr 203.0.113.10

# Geyser signaling through the edge: expect 404
curl -s -o /dev/null -w '%{http_code}\n' http://203.0.113.10:19132/

# Bedrock RakNet ping (only for transport both or raknet)
python3 deploy/bedrock-probe.py 203.0.113.10 --kind ping
```

Notes:

- `mc-probe.py` exits 0 on a valid reply and 1 on rejection or error.
- The `curl` check returns `404` when Geyser's built-in signaling is reachable through the edge. The edge forwards TCP of the Bedrock port to the backend, so a connection error or timeout means the TCP forward or Geyser signaling is not reachable.
- The Bedrock ping returns a Pong only when Geyser serves RakNet (transport `both` or `raknet`). With `nethernet` only, Geyser answers no RakNet ping. That is expected.
- A real join with a current Bedrock client is the final test.
- Join with a real client once. The backend log must show the real player IP.
- Dashboard Settings → System: all units active.
- On the edge: `systemctl --failed` must be empty.

When all checks pass, point DNS at the edge.

## Automating via the API (for agents)

The API is the same one the dashboard uses. Base URL: `https://<edge>` (dashboard address). Locally on the edge, edged listens on `http://127.0.0.1:8080`.

Flow:

1. `POST /api/login` with `{"username","password"}`. The reply contains `csrfToken`, `mustChangePassword` and a session cookie. If the account has two-factor, the reply is `{"needTOTP":true}` and you send `"totp"` as well.
2. Every mutating call (anything except GET) needs the header `X-CSRF-Token: <csrfToken>` plus the cookie.
3. First login: `mustChangePassword` is true. `POST /api/me/password` with `{"current","new"}` (at least 12 characters). This ends all sessions: log in again with the new password.

Routes used for a deployment (all admin unless noted):

| Call | Purpose |
|---|---|
| `GET /api/version` | Version, no login needed |
| `GET /api/services` | Whole node config (viewer) |
| `PUT /api/services` | Replace the `Services` array, other node fields are kept (editor) |
| `POST /api/wg/backends` | Create a tunnel, body `{"name","address","port","endpoint"}`, optional `"address6"`, `"udpPorts"` |
| `POST /api/services/validate` | Render and check without touching anything live (editor) |
| `POST /api/services/apply` | Apply sentry/gate/Caddy config |
| `POST /api/services/firewall/apply` | Apply the firewall; reply has `id` and the deadline |
| `GET /api/services/firewall/pending` | Is a firewall change waiting for confirm (viewer) |
| `POST /api/services/firewall/confirm` | Body `{"id": "<id from apply>"}`, within the window |
| `POST /api/setup/done` | Finish the wizard |
| `GET /api/system/units` | Unit states |

`POST /api/wg/backends` example body:

```json
{"name": "wg0", "address": "10.66.0.1/24", "port": 51820, "endpoint": "203.0.113.10"}
```

The reply has `publicKey`, `backendAddress` (for example `10.66.0.2`) and `backendConfig`. The backend config contains the backend's private key and is returned once. Save it straight to the backend. Never print it into logs or issues.

`PUT /api/services` takes the node object from `GET /api/services` with the `Services` array changed. Service fields are lower-case; node fields are upper-case. A Java and a Bedrock service:

```json
{
  "Services": [
    {
      "name": "survival",
      "enabled": true,
      "protocol": "minecraft-java",
      "listen": [{"port": 25565}],
      "hostnames": ["mc.example.com"],
      "endpoints": [
        {"name": "backend1", "host": "10.66.0.2", "port": 25565,
         "transport": "wireguard", "tunnel": "wg0", "proxyProtocol": true}
      ]
    },
    {
      "name": "survival-bedrock",
      "enabled": true,
      "protocol": "minecraft-bedrock",
      "listen": [{"port": 19132}],
      "endpoints": [
        {"name": "backend1", "host": "10.66.0.2", "port": 19132,
         "transport": "wireguard", "tunnel": "wg0", "proxyProtocol": false}
      ]
    }
  ]
}
```

`PUT /api/services` only saves. Call `POST /api/services/apply`, then the firewall apply and confirm. Names must be lowercase letters, digits and hyphens. The API reports validation errors in the response.

Other tools:

- `edgectl` runs on the edge and covers the XDP filter (`edgectl xdp ...`), WireGuard status and key generation (`edgectl wg status`, `edgectl wg genkey`) and `edgectl version`. It does not manage services.
- `edge-mcp` is a stdio MCP server. It logs in with a service account (`EDGE_API_URL`, `EDGE_API_USER`, `EDGE_API_PASSWORD`, optional `EDGE_API_TOTP`) and offers tools to read the traffic analysis, proposals, blocklist and filter status, and to approve, reject or roll back a proposal. It does not deploy services.

## Updates and rollback

- Updates are offered in the dashboard: admins see "Update available: vX" in the top status strip, which links to Settings → System. You can also run `sudo edge-update` (latest release, never a downgrade) or `sudo edge-update <version>` (a specific one, may go backwards). It verifies the checksum and rolls back automatically if its health check fails.
- Update order: skipping releases is fine unless a release names a minimum version. Then `edge-update` tells you which version to install first. See [`operations.md`](operations.md#update-order).
- Dashboard sessions survive an update or a planned edged restart. After a crash everyone signs in again.
- The update health check covers `edged`, its `/api/health`, and `gate` and `edge-sentry` when they ran before the update. If one fails, the update rolls back.

- Firewall rollback by hand: see [`operations.md`](operations.md#manual-recovery) (`rollback.sh`).
- Uninstall: `sudo edge-uninstall`.

## Known limitations

- IPv6 backends for forwarded services need the tunnel's optional IPv6 address and a second (IPv6) backend in the service.
- One backend connects to one edge this way (fixed routing table 51820 on the backend).
- IPv6 forwarding is turned on by edged only once a forwarded service has an IPv6 backend (with `accept_ra = 2` on the WAN).
- A UDP server on `0.0.0.0` (e.g. the Bedrock Dedicated Server) needs its port listed under the tunnel's UDP ports; it is then not reachable directly on the backend.
- Sessions do not survive an edged restart.
- DNAT matches the WAN interface and port, not a specific listen address.
- More accepted residual risks: [`operations.md`](operations.md#accepted-residual-risks).

## Reporting problems

Open a GitHub issue using the templates (bug report, deployment feedback, feature request). One problem per issue.

Include:

- Version: `edgectl version` on the edge, `GET /api/version`, or the dashboard sidebar footer.
- OS and environment (distribution, kernel, VPS provider type).
- Steps, expected result, actual result.
- A relevant excerpt of `journalctl -u <unit>` (for example `edged`, `edge-sentry`, `gate`).

**Never include** passwords, the one-time admin password, WireGuard private or preshared keys (the backend config contains them), session cookies, tokens or API credentials. Redact player IPs unless needed. Security issues go through [`SECURITY.md`](../SECURITY.md), not public issues.
