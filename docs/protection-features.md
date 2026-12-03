# Protection Features: Operator Guide

Protection Features extend the edge protection with external threat sources:
curated blocklists, IP reputation, VPN/proxy detection, and GeoIP country
blocking. Everything is configured in the dashboard under **Protection Features**
(admin only).

> On first start everything is **disabled**. Nothing is blocked until you enable
> a source.

## How enforcement works

Sources are not all enforced the same way:

- **Blocklists and reputation** (Spamhaus, FireHOL, AbuseIPDB, CrowdSec) are
  dropped **hard in the kernel filter (XDP)**. These addresses never reach the
  server.
- **VPN/proxy and GeoIP** are checked **softly at login (edge-sentry)**. A
  legitimate player can be affected here, so the **username whitelist** applies:
  a whitelisted name gets through despite a VPN or country match.

This gives the most important operating rule:

| Whitelist | Applies to | Example |
|---|---|---|
| **IP / CIDR** | all feeds (hard and soft) | your own office IP, monitoring |
| **Minecraft username** | VPN/proxy/GeoIP only (login) | regular player using a VPN |

A username **cannot** lift a pure IP-blocklist block: the player is dropped in
the kernel before their name is known. For those cases use the IP/CIDR
whitelist.

## Setting up sources

Each source has a switch and, where needed, a key. After saving, the feeds are
loaded in the background; "Update now" forces an immediate run. The update
interval (default 6 h) is configurable.

### No key required (usable immediately)

FireHOL Level 1 + 2, Spamhaus DROP, Tor exit, X4BNet VPN + datacenter: just
switch them on.

### AbuseIPDB (API key)

1. Create a free account at https://www.abuseipdb.com/.
2. Generate a key under *Account -> API*.
3. Enter it in the dashboard under AbuseIPDB and enable the source.

The free tier provides a daily blacklist at confidence 90 and above.

### CrowdSec (bouncer key, local service)

CrowdSec runs as a local agent on the edge and reports addresses it has
identified as malicious from log behavior (SSH brute force, HTTP scans, ...).

**Installation** (once, as root on the edge):

```bash
curl -s https://install.crowdsec.net | sh
apt-get install -y crowdsec        # agent + LAPI only, NO firewall bouncer
```

If `edged` already occupies port 8080, move the LAPI to 8081:

```bash
sed -i 's#listen_uri:.*#listen_uri: 127.0.0.1:8081#' /etc/crowdsec/config.yaml
sed -i 's#url:.*#url: http://127.0.0.1:8081#' /etc/crowdsec/local_api_credentials.yaml
systemctl restart crowdsec
```

Register a bouncer and print its key:

```bash
cscli bouncers add edge-protection -o raw
```

Enter the following in the dashboard under CrowdSec:
- **Bouncer key**: the output from above
- **LAPI URL**: `http://127.0.0.1:8081/v1/decisions` (or `:8080` if you did not
  move it)

> Do **not** install `crowdsec-firewall-bouncer`. edge-protection manages the
> firewall itself; the threatfeed provider reads the CrowdSec decisions and
> writes them into the XDP filter.

**CrowdSec learns from edge-sentry.** Beyond SSH and HTTP, CrowdSec evaluates
Minecraft L7 behavior: `edge-sentry` writes hostile verdicts (scans on raw IPs,
floods, malformed handshakes) to `/var/log/edge-sentry/events.log`, which
CrowdSec parses and correlates. Repeat offenders are banned and shared with the
kernel filter through the bouncer. The required rules are in `deploy/crowdsec/`
(acquisition, parser, scenario); copy them to `/etc/crowdsec/`, then run
`systemctl reload crowdsec`. A soft VPN rejection is deliberately **not** fed in:
it is a policy decision, not an attack.

### GeoIP country block

Uses the free DB-IP Lite database (automatic monthly download, no sign-up). Enter
the countries to block as ISO codes (e.g. `RU, CN, KP`) and enable the source. A
country block is coarse and also affects travelers and mobile networks: maintain
the username whitelist for known players.

While the GeoIP block is active, the attribution notice **"IP Geolocation by
DB-IP (https://db-ip.com)"** must be displayed (CC-BY-4.0).

## Maintaining the whitelist

- **IP/CIDR**: one per line, `203.0.113.5` or `198.51.100.0/24`. Subtracted from
  all feeds; a feed range that contains one of these addresses is skipped
  entirely.
- **Usernames**: one per line, case-insensitive. Overrides a VPN/proxy/GeoIP
  block at login.

## Troubleshooting

- **A source shows "Error"**: usually a missing or wrong key (AbuseIPDB 401,
  CrowdSec 403) or the local LAPI is not running (`systemctl status crowdsec`).
- **A player is blocked despite the whitelist**: is their IP on a *hard*
  blocklist? Then the username does not apply; whitelist the IP.
- **Nothing is blocked**: the master switch "Enable threat feeds" must be on, and
  at least one source enabled.
