# Operations

Operator guide for firewall changes, the `fw-guard` watchdog, manual recovery, backups, node settings, the system page, domain and certificates, the web proxy, forwarded services (Bedrock, TCP, UDP), connecting a backend over WireGuard, the setup wizard, the XDP filter and edge-sentry on an edge node. All scripts run on the node as root.

## Firewall apply: commit/confirm

A bad firewall rule can lock you out of the node, so every firewall apply from edged follows a commit/confirm flow:

1. **Apply.** edged renders the ruleset to a per-apply staging file and validates it with `nft --check`. Unless an earlier apply is still pending, it then takes a backup (`backup.sh`), arms the watchdog (`fw-guard.sh arm`) and loads the ruleset live. The apply gets an **apply ID**, which is also stored in the guard file.
2. **Confirm within the window.** The change is live but unconfirmed. The default window is 5 minutes. The API deadline is a few seconds shorter than the watchdog's, so a confirm cannot race the rollback. Check that you can still reach the node, then confirm with that apply ID. On confirm, the exact applied ruleset is written to the boot file (`/etc/nftables.conf`) and the guard is disarmed. A confirm carrying an older apply ID is refused as stale.
3. **No confirm.** When the window passes, the watchdog restores the pinned backup. The boot file is only written on confirm, so a rollback leaves it untouched.

Failure handling:

- If loading the ruleset fails (or times out), the guard is **not** disarmed. The kernel may have applied the rules anyway, so the watchdog still restores the previous firewall when the window ends.
- While the watchdog holds an unconfirmed or failed change, new applies are refused until it is confirmed, rolled back or cleared.
- Guard state survives an edged restart. A second apply while one is pending keeps the original backup as the rollback target.
- If the backup cannot be restored (checked against the exact snapshot), the apply does not go live.

Manual use of the same mechanism before any risky change:

```bash
backup.sh
fw-guard.sh arm --timeout 300 --label "what I am doing"   # minimum 30 s
# ... make the change, verify you can still connect ...
fw-guard.sh confirm
fw-guard.sh status
```

## fw-guard states

`fw-guard.sh status` shows whether a guard is armed and the time left. The guard file is `/run/edge-protection/fwguard/fw-guard`. A systemd timer runs `fw-guard.sh check` every 30 seconds.

| State | Meaning | What to do |
|---|---|---|
| (no guard file) | Disarmed: confirmed, rolled back or never armed. | Nothing. |
| armed | Waiting for `confirm`. Rolls back when the deadline passes. | Confirm, or let it roll back. |
| `rolling-back` | The watchdog is restoring the pinned backup. The guard stays until it finishes, so nothing can confirm the change being rolled back. | Wait. On success the guard is removed. |
| `failed` | The watchdog's rollback failed. It is not retried automatically. | Repair the firewall by hand (see below), then `fw-guard.sh clear`. |
| `manual-rolling-back` | An operator `rollback.sh` is running and holds the guard. | Wait. |
| `manual-failed` | An operator restore failed. The watchdog still restores the pinned backup after the deadline. | Fix, then `fw-guard.sh clear`. |

A new `arm` is refused (exit 5) while any of these states is recorded.

`fw-guard.sh clear` removes the guard file and logs the event. Use it only after you have repaired the firewall by hand following a failed rollback. It does not touch the firewall.

Watchdog events are logged to the journal under `edge-fw-guard`.

## Manual recovery

```bash
rollback.sh                        # full rollback from the latest backup (or the pinned one, see below)
rollback.sh <BACKUP-DIR>           # a specific backup
rollback.sh --firewall-only        # emergency: restore only the firewall
```

- **Pinned backup.** While a guard is armed, `rollback.sh` without a directory uses the backup pinned in the guard, not `latest`. A backup taken while unconfirmed rules were live would otherwise restore exactly those rules. Pass a directory explicitly to override.
- Backup checksums (`SHA256SUMS`) are verified before anything is restored. A damaged backup aborts.
- The firewall restore is atomic: flush and restore run as one nft transaction, so a failed load never leaves the node without rules. The live ruleset is restored first, then `/etc/nftables.conf`. If the live ruleset cannot be loaded, the backup's boot config is used.
- Operator restores take the same lock as the watchdog, so the two cannot interleave. A successful restore removes the guard. A failed one leaves it in `manual-failed`.
- After a manual live firewall restore, `rollback.sh` sets XDP to dry-run (`edgectl xdp config -enforce false`), because the XDP port policies follow edged's firewall records and a restore does not roll those back. Re-apply and confirm the firewall in the dashboard, then run `systemctl restart edged` to restore the protection level. (The watchdog's own rollback does not change XDP.)
- A full rollback first saves the current state to `pre-rollback-<timestamp>` under the backup root, restores config and units, then restarts the services.

## Backups

`backup.sh [ROOT]` writes to a unique directory `<ROOT>/<UTC-timestamp>.<random>` (default root `/var/backups/edge-protection`), so two backups in the same second never overwrite each other. It also updates the `latest` symlink. The directory contains config, systemd units, runtime state, `MANIFEST.txt` and `SHA256SUMS`.

### Self-backups

The node backs itself up, no setup needed:

- **Schedule.** `edge-backup.timer` runs `backup.sh` daily, randomised by up to 1 hour. The timer is `Persistent=true`, so a run missed during downtime is caught up at boot. edged also runs `backup.sh` before every firewall apply.
- **Location.** `/var/backups/edge-protection/<UTC-timestamp>.<random>/` (mode 0700, root only). `latest` points at the newest snapshot.
- **Contents.** Besides the firewall, units and runtime state, each snapshot includes `/etc/edge-protection` and `/var/lib/edge-protection` (the dashboard state: users, `node.json`, branding, OIDC, proposals, protection settings). Paths are stored as `etc/<absolute path>` because `backup.sh` uses `cp --parents`, for example `<snapshot>/etc/var/lib/edge-protection/`.
- **Secrets.** Snapshots contain secrets: user password hashes, `web-secrets.json` with private keys, the OIDC secret, WireGuard keys and `install.env` with any deploy token. Keep them root-only and treat copies like the keys themselves.
- **Retention.** The newest `EDGE_BACKUP_KEEP` snapshots (default 30) are kept; older snapshot directories are deleted before each new backup, so a full disk gets room first. Other files in the backup root are untouched. The snapshot the firewall watchdog has pinned as its rollback target is never deleted, and nothing is deleted while a rollback holds the watchdog lock. A failed backup removes its partial snapshot. To change the count for every backup (the daily one and those before firewall applies), write it to `/etc/edge-protection/backup.conf`:

  ```bash
  echo EDGE_BACKUP_KEEP=60 > /etc/edge-protection/backup.conf
  ```
- **Pending firewall changes.** While a firewall change awaits confirmation, the daily backup skips its run, so unconfirmed rules never become `latest`.
- **Run one now.** `systemctl start edge-backup` (or `backup.sh`).
- **Uninstall.** `edge-uninstall` keeps `/var/backups`. `--purge-data` removes `/var/lib/edge-protection`, `/etc/edge-protection`, `/etc/gate` and `/var/log/edge-sentry`, not the backups.

Backups are not off-site by themselves: if the disk or node is lost, so are they. Copy them off the node regularly, from a trusted machine:

```bash
rsync -a root@edge:/var/backups/edge-protection/ ./edge-backups/
```

### Restore the dashboard state

`rollback.sh` restores the firewall, the files under `/etc` it always handled (gate, WireGuard, sysctl, Caddy sites) and the systemd units. It does not touch the dashboard state or the rest of `/etc/edge-protection`. To restore the state:

```bash
cd /var/backups/edge-protection/<snapshot>
sha256sum -c SHA256SUMS                  # must report only OK
systemctl stop edged
# replace, not overlay: files created after the snapshot (e.g. oidc.json) must go
rm -rf /var/lib/edge-protection /etc/edge-protection
cp -a etc/var/lib/edge-protection /var/lib/
cp -a etc/etc/edge-protection /etc/
systemctl start edged
```

Then re-apply the services and confirm the firewall in the dashboard.

The last output lines include a machine-readable line:

```
BACKUP_DIR=/var/backups/edge-protection/20260101T120000Z.AbC123
```

edged reads this line to pin exactly that snapshot as the watchdog's rollback target. Do not rely on `latest` in scripts that need a specific snapshot; use `BACKUP_DIR`.

## Node settings

**Settings → Node** in the dashboard (admin only; `PUT /api/node`) edits the node itself:

- node name, internet interface (WAN) and public addresses (a fresh node detects the WAN interface from the IPv4 default route and the public addresses on it; behind NAT none are found, so add the public address here)
- SSH ports and web ports (default 80 and 443; empty means none)
- admin networks and "keep SSH reachable from anywhere"

Admin networks are never blocked, and SSH is limited to them unless SSH is kept open. Bare addresses are saved as /32 or /128. A changed WAN interface must exist on the node.

The page warns before you save admin networks that do not include your current address, and before you remove the port the dashboard is served on. Saving can apply the firewall right away. A banner on every page then asks you to confirm the change; without a confirm the watchdog rolls it back (see above). Applying the firewall here opens or closes ports for every saved change, including service drafts saved by editors. It does not activate HTTP routes in Caddy: use **Services → Save & apply** for that. `PUT /api/services` changes only the service list.

## System page

**Settings → System** in the dashboard (admin only) lists the node's services in three groups:

- **Core:** `edged`, `edge-sentry`, `gate`, `caddy`, `edge-xdp`, `nftables`, `edge-fw-guard.timer`
- **Protection:** `crowdsec`
- **Monitoring:** `prometheus`, `prometheus-alertmanager`, `loki`, `alloy`, `grafana-server`, `edge-node-exporter`, `edge-wg-exporter`, `edge-latency-probe`

Each unit shows its state (running, failed, stopped or not installed) and since when it has been active.

- **Logs.** Each installed unit has a log view with the last journal lines.
- **Restart.** Each installed unit has a restart button that asks for confirmation. `nftables` and `edge-fw-guard.timer` cannot be restarted from the UI, because restarting `nftables` loads the boot ruleset and bypasses the fw-guard confirmation. Restarting `edge-sentry` or `gate` disconnects players. Restarting `edge-xdp` briefly leaves traffic unfiltered.
- **Version and updates.** The Version card shows the installed version and checks for the latest release with `edge-update --check`, which prints `<current> <latest>`. **Update** starts `edge-update <version>` as a transient systemd unit named `edge-update` (via `systemd-run`, outside edged). The page shows the live log (`journalctl -u edge-update`). edge-update verifies the checksum and rolls back automatically if the health check fails.
- **Audit.** Restarts and updates are written to the audit log.

API (all admin only):

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/system/units` | List units with their state |
| GET | `/api/system/units/{unit}/logs?lines=N` | Last journal lines of a unit |
| POST | `/api/system/units/{unit}/restart` | Restart a unit |
| GET | `/api/system/update` | Version information; add `?check=1` to query the release source |
| POST | `/api/system/update` | Start an update, body `{"version": "..."}` |

## Domain and certificates

**Settings → Domain & certificates** (admin only) manages the dashboard domain, the ACME account, DNS accounts and uploaded certificates. Saving applies immediately: edged renders the complete Caddy config to `/etc/edge-protection/caddy/edge.caddy` (the main `/etc/caddy/Caddyfile` only imports it) and reloads Caddy. If Caddy refuses the config, the previous settings and secrets are restored and the error is shown.

- **Dashboard domain.** Optional. Its certificate mode is set like the mode of an HTTP service (below). The dashboard also answers every HTTPS request no other site claims, by IP in particular (`https://<IP>`), with an internal certificate, so a missing domain or one that does not resolve yet cannot lock the admin out. The browser shows a certificate warning there. Caddy issues these on-demand certificates only for IP addresses (edged's `/api/caddy/ask`).
- **ACME account.** Email and CA. The CA is `default` (Caddy's Let's Encrypt, with ZeroSSL as fallback), `letsencrypt`, `letsencrypt-staging`, `zerossl`, `google`, `buypass`, or a custom directory URL. CAs that require external account binding also need the EAB key ID and HMAC key.
- **DNS accounts.** Provider credentials for the DNS challenge. 22 providers are built in: acmedns, azure, bunny, cloudflare, desec, digitalocean, duckdns, gandi, godaddy, googleclouddns, hetzner, inwx, ionos, linode, namecheap, netcup, ovh, porkbun, powerdns, rfc2136, route53 and vultr.
- **Uploaded certificates.** PEM chain and private key. edged checks that the key matches the certificate. The page shows the names and expiry date.
- **Secrets.** EAB HMAC keys, DNS credentials and private keys are stored in `/var/lib/edge-protection/web-secrets.json` (0600, root). The API never returns them; the UI only shows "stored". The rendered Caddy config and certificate files in `/etc/edge-protection/caddy/certs` (named by content hash, unused files removed) are 0600, owned by the `caddy` user (Alloy is in the `caddy` group for the access log and must not read them). Backups include the rendered config, certificate files and `web-secrets.json`, so protect them like the keys themselves (see [Self-backups](#self-backups)).

Certificate modes are set per site (the dashboard and each HTTP service):

| Mode | Use when | Requirements |
|---|---|---|
| Automatic | Public DNS points at the node | ACME with HTTP/TLS-ALPN challenge; ports 80 and 443 open. No wildcards. |
| DNS challenge | Wildcards, or no inbound 80/443 | A DNS account that covers the zone |
| Uploaded certificate | You issue the certificate yourself | Must cover all hostnames of the site |
| Internal CA | Private names without public DNS | Caddy's local CA; browsers trust it only after the CA certificate is imported |

Wildcard hostnames (`*.example.net`) work with DNS challenge, uploaded certificate and internal CA, not with automatic.

**Upgrade from older installs.** On first start after the update, edged takes over the dashboard domain and ACME email from the old installer settings (`EDGE_SITE` and `/etc/caddy/tls.import`), once. Nodes installed with `EDGE_TLS_MODE=http` are now served over HTTPS on their IP with an internal certificate, so the browser shows a warning once. Until the first Services apply after the update, the HTTP services stay as last applied (the old `/etc/edge-protection/caddy-sites.caddy` is imported), so saved but unapplied drafts never go live.

**Caddy admin API.** The rendered config holds DNS credentials and the EAB key, so Caddy's admin API listens on `/run/caddy/admin.sock`, reachable only by the `caddy` user and root, instead of `localhost:2019`. The ACME account is written into each site, because the global options live in the static `/etc/caddy/Caddyfile`.

**Caddy build.** Releases ship their own Caddy binary with the module versions pinned in `deploy/caddy/modules.txt` (built with `make caddy`, which also runs `TestCaddyAdapts` against it). The installer puts it at `/usr/local/bin/caddy` with its own unit, `deploy/systemd/caddy.service`, which replaces the distribution unit. The `caddy` user and certificate storage are unchanged.

## Appearance

**Settings → Appearance** (admin only) changes how the dashboard looks.

- **Name.** Shown in the browser tab, the header and on the sign-in page. Up to 40 characters.
- **Accent colour.** `#rrggbb`. The text on buttons switches between black and white automatically for contrast.
- **Sign-in text.** A short text on the sign-in page. Up to 300 characters, line breaks are kept.
- **Logo.** PNG, JPEG, WebP or ICO, up to 256 KiB. The type is detected from the content. SVG is refused because it could run script. The logo is used in the header, on the sign-in page and as the favicon. Without a logo the built-in mark and favicon are used.

The settings are public (`GET /api/branding`, `GET /api/branding/logo`), because the sign-in page needs them. Changes are admin-only, CSRF-protected and recorded in the audit log. They are stored in `branding.json` and `branding-logo` in the state directory (`/var/lib/edge-protection` by default).

## Web proxy (HTTP services)

A service with protocol `http`, created under **Services**, is served by the built-in Caddy. Each service has its own certificate mode (see [Domain and certificates](#domain-and-certificates)).

- **Hostnames.** At least one is required. Wildcards need a DNS challenge, an uploaded certificate or the internal CA. With automatic certificates each hostname must resolve to the node.
- **Listen port.** 443 is standard HTTPS, 80 is plain HTTP, any other port serves HTTPS on that port. Listen addresses must be empty, so the service binds to all addresses.
- **Backends.** Round-robin load balancing with passive health checks (`fail_duration` 30s). Backends get the client address in `X-Forwarded-For` and `X-Real-IP`. PROXY protocol is not supported for HTTP backends.
- **Backend TLS.** A backend can be reached over HTTPS (**Backend uses HTTPS**). **Skip certificate check** turns off verification, for self-signed backends. All backends of one service share these settings.
- **Rendering.** edged renders the complete config to `/etc/edge-protection/caddy/edge.caddy`. **Services → Preview** shows the rendered Caddy sites.
- **Apply.** edged runs `caddy validate`, writes the file, reloads Caddy gracefully and checks that Caddy is still active. On failure it restores the previous file, and the error includes Caddy's journal reason. Domain & certificates changes use the HTTP services of the last Services apply, never unapplied drafts.
- **Hostname conflicts.** A hostname the dashboard already uses is rejected by Caddy on reload ("ambiguous site definition"), and the apply rolls back.
- **Logs.** Requests are written to `/var/log/caddy/access.log`, which CrowdSec and Loki already read.

## Forwarded services

Services with protocol `minecraft-bedrock`, `tcp` or `udp` are DNAT-forwarded to their backends.

- **Bedrock.** A `minecraft-bedrock` service is forwarded on both UDP and TCP of its listen port to the same backends. TCP and UDP from one client hash to the same backend (jhash over the source address with a fixed seed). Where the edge itself uses the TCP port (SSH, web, or a `minecraft-java`/`http` listener, e.g. Java and Bedrock sharing 25565 with external signaling), only UDP is forwarded.
- **Plain TCP.** A `tcp` service is forwarded to its backends. It used to be accepted on input only.
- **Backends.** Backends of forwarded services must be IP addresses, and a forwarded service has exactly one listen port.
- **Direct transport.** DNAT keeps the client address, so a `direct` backend must accept traffic from any source on that port and send its replies back through the edge.
- **Port collisions.** A forwarded TCP port may not be the SSH port, a web (Caddy) port or a `minecraft-java` or `http` listen port.

### Geyser behind the edge

Current Bedrock clients (26.60, October 2026, and later) join over NetherNet (WebRTC). RakNet is the legacy path. Geyser's built-in signaling uses TCP on the Bedrock port; gameplay uses UDP on the same port. To run Geyser behind the edge:

- Set `transport: nethernet` (recommended). Use `both` only if older clients must still join over RakNet. Then `webrtc-port` needs its own `udp` service on the edge.
- **Warning: set `signaling.advertise-addresses` to the edge's public address or hostname and `signaling.stun-discovery: false`.** With an empty list and STUN discovery on, Geyser asks public STUN servers for its own address and advertises it. Behind the edge that is the backend's real public address: players connect to the origin directly, bypass the edge and expose it.
- Geyser 2.12 migrates an older config to `transport: nethernet`, `advertise-addresses: []` and `stun-discovery: true`. Re-check both settings after every upgrade. The log line `Running STUN discovery through ...` means discovery is on.
- Allow the Bedrock port for TCP and UDP on the backend.
- Set `bedrock.address` to the backend's tunnel address (see the deploy guide).
- The XDP Bedrock validation already lets NetherNet (STUN, DTLS) through on the Bedrock port (see [Bedrock validation](#bedrock-validation)), so a higher protection level does not break it.
- No masquerade is needed: the backend sees the real client IP and must route replies back through the tunnel.

### Connect a backend (WireGuard tunnel)

Tunnels → "Connect a backend" (also wizard step 4) sets up a WireGuard tunnel to a backend:

1. Enter the address the backend reaches this node at, the interface name, the edge's tunnel address with network (default `10.66.N.1/24`; the backend gets the next address) and the listen port.
2. edged creates the interface and shows the backend's WireGuard config once. It contains the backend's private key, which the edge does not keep.
3. On the backend: `apt install wireguard-tools`, save the config as `/etc/wireguard/edge.conf`, run `systemctl enable --now wg-quick@edge`.
4. Under Servers, use the backend's tunnel address as the backend and pick the tunnel interface the wizard created (the result names it).

The firewall opens the tunnel port on the next apply.

UDP servers on the backend (Geyser, voice) must listen on the backend's tunnel address, not `0.0.0.0`. A wildcard UDP socket answers from the public address, which bypasses the tunnel, so the replies never reach players. TCP servers are unaffected. Servers that cannot bind to one address, such as the stock Bedrock Dedicated Server, work when their port is listed under "UDP ports of servers that listen on 0.0.0.0" in the tunnel form (API: `udpPorts`). The backend config then adds `ip rule add ipproto udp sport <port> table 51820`, so replies from that port go through the tunnel with the tunnel address as source. That port is then no longer reachable directly on the backend. For an existing tunnel, add to `[Interface]` of `/etc/wireguard/edge.conf` on the backend:

```ini
PostUp = ip rule add ipproto udp sport 19132 table 51820
PreDown = ip rule del ipproto udp sport 19132 table 51820
```

then `systemctl restart wg-quick@edge`.

Routing on the backend: only traffic from the backend's tunnel address (replies to players) goes back through the edge, by policy routing (routing table 51820 plus `ip rule from <tunnel address>`). Players keep their real IP and the backend's own traffic keeps its normal route. This works with strict reverse-path filtering.

Limits:

- IPv6: add an IPv6 tunnel network in the form (optional, e.g. `fd66::1/64`; API `address6`). The backend gets the next address, its config adds `ip -6 rule from <address>` and `::/0`. Add the backend's IPv6 tunnel address as a second backend of a forwarded service: each family is DNAT-forwarded to its own backends, so IPv6 players reach it with their real address. Java needs none of this: the sentry accepts IPv6 players and passes their address via PROXY.
- The table number 51820 is fixed, so one backend connects to one edge this way. For a second edge, change the table and the interface name by hand.
- edged refuses a tunnel network that overlaps an address on the node or another tunnel, a listen port another tunnel uses, and an interface name that already exists outside `/etc/wireguard`.

## Setup wizard

On a fresh install the first login opens the wizard: Account (two-factor, recommended), Node, Domain & certificates (optional), Tunnel (optional), Servers, Done. Each step is the regular settings page, so everything stays editable later.

- Skip it at any time with "Skip setup"; reopen it under Settings → Setup wizard.
- The installer creates `/var/lib/edge-protection/setup-pending`. Finishing or skipping removes it. Updated nodes never have it and never see the wizard.
- **Finish** applies the firewall first, so tunnel ports and node settings reach it. If the firewall changes, confirm it and choose Finish again. **Skip setup** ends the wizard without applying.

## Installer and kernel settings

- The installer installs `/etc/sysctl.d/99-edge-protection.conf` (IPv4 forwarding for the DNAT to backends, plus network tuning) and loads `nf_conntrack` at boot, so its timeout settings apply.
- IPv6 forwarding is off until a forwarded service has an IPv6 backend. Then edged writes `/etc/sysctl.d/98-edge-protection-ipv6.conf` and loads it: first `net.ipv6.conf.<wan>.accept_ra = 2`, then `net.ipv6.conf.all.forwarding = 1`. With forwarding on, the kernel ignores router advertisements unless `accept_ra` is 2, and many VPS get their IPv6 default route from them. edged only ever turns it on; removing the IPv6 backends does not turn it off (empty the file and reboot to undo). If your network setup handles router advertisements in userspace (for example systemd-networkd with `IPv6AcceptRA=`), check that the IPv6 default route stays after enabling.

## XDP filter

### Blocklist

Threat feeds, edge-sentry, proposals and operators all write to the same blocklist.

- **Never shortened.** A block never shortens an existing entry for the same prefix: if the existing entry lasts at least as long (permanent counts as longest), nothing is written. Entries for other prefixes are untouched.
- **Expiry.** An expired entry stops matching immediately; edged removes expired entries every minute.
- **Feed entries.** A manual unblock of a feed entry is re-added by the next feed refresh. To exempt a range permanently, add it to the threat-feed allowlist.
- **Allowlist and never-block.** Blocks that overlap the threat-feed allowlist or a never-block range are removed when the allowlist is saved and after every feed batch. This includes manual blocks.

### Configuration writers

The protection level (posture), the adaptive sampler and the API write the XDP config through one serialised update, so they do not undo each other. `PUT /api/xdp/config` changes only the fields in the request and never the sampler fields (`sampleEvery`, `samplePasses`).

### Protection levels

Each level sets the per-source limits below (`dry-run` only counts what would be dropped):

| Level | SYN rate / burst | UDP rate / burst |
|---|---|---|
| Engaged | 60 / 120 | 600 / 1800 |
| Enforced | 30 / 60 | 300 / 900 |
| Aggressive | 10 / 20 | 150 / 450 |

UDP limits are sized so one active player passes at the strictest level (a Bedrock client sends tens of packets per second, Simple Voice Chat about 50 while speaking). `DropUnlisted` stays off at every level.

### Port policies

edged derives the XDP port policies itself; they do not come from `xdp.conf` once the node has a firewall record.

- **Sources.** The firewall records (live, pending and rollback-target rulesets) and the services snapshot written by Services Apply (`services-applied.json`, Java listeners only). Several sources are merged, so a port stays covered while any of them forwards it.
- **Per service type.** Minecraft Java and TCP get a SYN limit; Bedrock gets Bedrock validation and a UDP limit on UDP, and a plain entry on TCP of the same port (a SYN limit would share the per-source bucket and cap it right before the player's UDP handshake); UDP gets a UDP limit; HTTP gets a plain entry. Disabled services get nothing.
- **Exempt.** SSH, web and tunnel ports get a plain entry with no limiter, so throttling can never cut the way back in. Bedrock validation is set only when every ruleset using the port asks for it.
- **Additive sync.** Applies and startup only add policies or relax existing ones; they never tighten a port that may still carry old traffic. New ports get Bedrock validation only when a firewall record exists.
- **Strict sync.** Policies not in the derived set are removed, and full flags are set, only after a firewall confirm or an apply that left the live firewall unchanged.
- **Startup.** edged forces dry-run, syncs the port policies, and restores the saved protection level only if the sync succeeded. On failure the filter stays in dry-run and the error is logged.

`xdp-bootstrap.sh` always boots XDP in dry-run (`ENFORCE` no longer exists in `xdp.conf`). Once `firewall-active.json` exists it skips `PORTS` from `xdp.conf`.

### Bedrock validation

The Bedrock filter on UDP accepts two kinds of traffic:

- **RakNet.** Offline messages carrying the RakNet magic, and every connected datagram (valid bit `0x80` set), including ACK and NACK. Earlier builds dropped ACK/NACK under enforcement, which broke Bedrock gameplay.
- **NetherNet (WebRTC).** STUN packets with the magic cookie, DTLS 1.0/1.2 records (version byte `0xfe`) and DTLS 1.3 unified headers.

Everything else is dropped under enforcement.

### Reload and updates

`systemctl reload edge-xdp` swaps in the installed program atomically and keeps the maps, so the blocklist survives. Start and reload leave the filter in dry-run and try-restart edged, which reopens the maps, resyncs the port policies and restores the protection level. `install-node.sh` uses reload-or-restart, so an update always runs the installed program.

Do not restart `edge-xdp` while a firewall change awaits confirmation: edged restarts, and the change rolls back.

### Update order

Updates are tested from the previous release. Skipping releases is fine unless a release declares a minimum version in `deploy/min-upgrade-from`. If the installed version is older, `edge-update` refuses and names the order, for example "Update to X first: edge-update X, then edge-update Y". `--force` skips this check.

`edge-update` without a version never downgrades: if the installed version is newer than the latest release, it does nothing. An explicit version may go backwards.

edged checks for a new release in the background every 6 hours. Admins then see "Update available: vX" in the dashboard's top status strip, linking to Settings → System. Nothing is installed automatically: an admin confirms the update. It rolls back automatically if the health check fails.

Minimum version to upgrade from:

| Installed | Upgrade path |
|---|---|
| v0.2.0-rc2 and later | Any later release |
| Older (v0.1.x, GitLab-era) | Reinstall; upgrading is not supported |

## edge-sentry

- **Auto-block.** Only `malformed` verdicts count toward an automatic block and are reported to CrowdSec. Unknown host, rate and connection limits, timeouts and connect-and-close do not.
- **IPv6.** Offences are counted and blocked per /64, unless that /64 overlaps a never-block prefix; then the single address is used.
- **Shutdown.** On stop, live sessions are closed at once; `TimeoutStopSec=15`.
- **Route reload.** `systemctl reload edge-sentry` (SIGHUP) re-reads the route table without dropping players. Other settings need a restart; a reload that changes them is logged and only the routes apply.
- **Services Apply.** An unchanged config on a running unit is left alone, and a route-only change reloads the sentry instead of restarting it. The result lists units under `restarted` and `reloaded`.

### Offline message

Each Minecraft Java service can have an offline message (`offlineMessage`, at most 1024 characters, `§` colour codes; Services page in the dashboard). Players see it when the backend is unreachable or closes the connection before sending anything.

## Latency probe

`edge-latency-probe` samples the TCP state of the Java sessions. To also
sample the round-trip time through the tunnel, put the address to ping (for
example the origin's WireGuard IP) into `/etc/edge-protection/latency-probe.env`
as `EDGE_WG_TARGET=10.200.0.2` and restart the unit. Without it the
`edge_probe_wg_rtt_ms` metric is not exported.

## Accepted residual risks

- `edgectl` writes the XDP config without edged's in-process lock.
- Rolling back a proposal may delete an identical manual ban that existed before it.
- An expired more-specific block can shadow a broader one until the reaper runs (at most one minute).
- On kernels before 6.13 the blocklist ignores no-overwrite writes, so an equal-value permanent entry can still be overwritten.
- Apply skips a config that is byte-identical to one staged on disk by hand.
- With overlapping wildcard hostnames in two Java services, the offline message may not match the service the gate picks.
- Port policy tightening (new limits, Bedrock validation on reused ports) takes effect only at the next firewall confirm.
- Relaxing works the same way: a TCP port reassigned from a Java or TCP service to Bedrock keeps its SYN limit until the next firewall confirm.
- Load-balancing weights above the 128-slot limit pass a services save and fail at firewall apply.
- A node whose confirmed firewall opens only TCP 80 for the web (an explicit web port list without 443) loses the dashboard after the upgrade to HTTPS-only; open 443 under Node settings or by SSH.
- A full rollback restores the rendered Caddy files, but edged renders Caddy from its saved settings at the next start; the web settings themselves are not rolled back.
- Caddy's own errors can echo a malformed DNS credential; they show up in the Caddy log (admins only).
- The Bedrock filter drops DTLS 1.3 plaintext ACKs and TURN ChannelData; neither has been seen from Bedrock clients so far.
- DNAT matches only the WAN interface and port, not a specific listen address.
- Operator-added XDP port entries outside the derived set are removed at firewall confirm.
- The per-source UDP budget is shared across ports and across all players behind one NAT.
- An automatic update rollback to a release from before saved protection levels existed leaves XDP in dry-run; re-enable enforcement by hand.
- After an update rollback, `update.sh` checks health, not the running release version.
- DNS provider credentials are checked only when Caddy issues a certificate. Errors appear in the Caddy log (System page → caddy → Logs).
- Hetzner and vultr DNS options are passed as the directive argument, because the parser of those module versions is buggy.
