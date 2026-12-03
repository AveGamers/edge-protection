#!/usr/bin/env bash
#
# edge-protection — node installer (versioned, part of the release package)
#
# Called by the public bootstrap (install.sh) after download + verification,
# but can also run directly from an unpacked release:
#
#   cd edge-protection-<version> && sudo bash deploy/install-node.sh
#
# Sets up everything that can be automated: system packages, users, binaries,
# directories, XDP filter, control plane (edged) with dashboard, and optionally
# observability and protection features. It asks nothing: domain, certificates,
# tunnels and services are set up in the dashboard, reachable at https://<IP>.
#
# Idempotent: safe to run repeatedly.

set -Eeuo pipefail
# The caller's umask must not decide file modes: services run as their own users.
umask 022

# --- Context ---------------------------------------------------------------
DEPLOY_DIR="$(cd "$(dirname "$0")" && pwd)"
RELEASE_DIR="${RELEASE_DIR:-$(cd "${DEPLOY_DIR}/.." && pwd)}"
BIN_SRC="${RELEASE_DIR}/bin"

EDGE_DOMAIN="${EDGE_DOMAIN:-}"
EDGE_ACME_EMAIL="${EDGE_ACME_EMAIL:-}"
EDGE_ADMIN_USER="${EDGE_ADMIN_USER:-admin}"
EDGE_ENABLE_OBSERVABILITY="${EDGE_ENABLE_OBSERVABILITY:-y}"
EDGE_ENABLE_PROTECTION="${EDGE_ENABLE_PROTECTION:-y}"
# Optional, for unattended installs: a dashboard domain (EDGE_DOMAIN) gets an
# ACME certificate (acme) or one from Caddy's local CA (internal). edged takes
# it over at its first start; afterwards the dashboard owns it.
EDGE_TLS_MODE="${EDGE_TLS_MODE:-acme}"
GATE_DEFAULT_VERSION=0.68.25
GATE_DEFAULT_SHA256=14e7d08502a1a7cfbab9254a86b41a3e6e38b1303215b5417a0c9886d541d570
GATE_VERSION="${GATE_VERSION:-$GATE_DEFAULT_VERSION}"

# Release source for later updates (passed through by install.sh): github
# (default) or gitlab (needs EDGE_GITLAB_URL + EDGE_PROJECT_ID explicitly).
EDGE_GITLAB_URL="${EDGE_GITLAB_URL:-}"
EDGE_PROJECT_ID="${EDGE_PROJECT_ID:-}"
EDGE_RELEASE_SOURCE="${EDGE_RELEASE_SOURCE:-$([ -n "$EDGE_GITLAB_URL" ] && echo gitlab || echo github)}"
EDGE_GITHUB_REPO="${EDGE_GITHUB_REPO:-AveGamers/edge-protection}"
EDGE_DEPLOY_TOKEN="${EDGE_DEPLOY_TOKEN:-}"
EDGE_DEPLOY_TOKEN_USER="${EDGE_DEPLOY_TOKEN_USER:-}"

STATE_DIR=/var/lib/edge-protection
CONF_DIR=/etc/edge-protection

# --- Output ---------------------------------------------------------------
say()  { printf '\n\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m+\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m!\033[0m %s\n' "$*" >&2; }
die()  {
  printf '\n\033[1;31mERROR:\033[0m %s\n' "$*" >&2
  # The admin exists by now and a re-run creates none, so its password must not get lost.
  [ -z "${ADMIN_PW:-}" ] || printf "  Admin '%s', one-time password: %s\n" "$EDGE_ADMIN_USER" "$ADMIN_PW" >&2
  exit 1
}
trap 'die "Aborted at line ${LINENO}."' ERR
trap 'die "Interrupted."' INT TERM

yes_like() { case "${1,,}" in j|ja|y|yes|1|true) return 0;; *) return 1;; esac; }

# --- Preconditions --------------------------------------------------------
preflight() {
  say "Preconditions"
  [ "$(id -u)" = 0 ] || die "Must run as root."
  [ -x "${BIN_SRC}/edged" ] || die "Binaries not found under ${BIN_SRC} (broken release?)."
  [ -r /sys/kernel/btf/vmlinux ] || warn "No kernel BTF: the XDP filter will not load."
  ok "Release ${RELEASE_DIR}"
}

# --- System packages ----------------------------------------------------------
# apt_retry CMD...: runs CMD, retrying for up to 10 minutes while it fails.
apt_retry() {
  for _ in $(seq 60); do "$@" && return 0; sleep 10; done
  "$@"
}

packages() {
  say "System packages"
  export DEBIAN_FRONTEND=noninteractive
  # A fresh VPS runs unattended-upgrades right after boot; wait for its dpkg
  # lock instead of failing, and keep config files we wrote on a retry instead
  # of a conffile prompt. Exported, so every later apt call inherits it.
  APT_CONFIG=$(mktemp)
  printf '%s\n' 'DPkg::Lock::Timeout "600";' 'Dpkg::Options { "--force-confdef"; "--force-confold"; };' > "$APT_CONFIG"
  export APT_CONFIG
  # Older installers left this keyring 0600 (umask 077); apt cannot read it
  # and every update would abort before the observability step repairs it.
  [ -f /etc/apt/keyrings/grafana.gpg ] && chmod 0644 /etc/apt/keyrings/grafana.gpg
  # The lock timeout covers neither the package-list lock nor dpkg itself, so
  # these two retry while apt-daily or unattended-upgrades run.
  # Finishes packages an interrupted earlier run left unpacked.
  apt_retry dpkg --configure -a --force-confdef --force-confold >/dev/null || warn "dpkg --configure -a failed"
  apt_retry apt-get update -qq
  apt-get install -y -qq nftables wireguard-tools iproute2 ca-certificates curl gnupg jq >/dev/null
  systemctl enable --now nftables >/dev/null 2>&1 || true
  ok "nftables, wireguard-tools, base tools"
}

# --- Users ----------------------------------------------------------------
sysuser() { id "$1" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$1"; }
users() {
  say "System users"
  local u
  for u in edge-sentry gate node-exporter edge-wg-exporter; do sysuser "$u"; done
  ok "edge-sentry, gate, node-exporter, edge-wg-exporter"
}

# --- Binaries + directories ---------------------------------------------
binaries() {
  say "Binaries + directories"
  local b
  for b in edged edge-sentry edgectl xdp-probe edge-wg-exporter edge-mcp; do
    [ -f "${BIN_SRC}/${b}" ] && install -D -m 0755 "${BIN_SRC}/${b}" "/usr/local/sbin/${b}"
  done
  install -D -m 0755 "${DEPLOY_DIR}/xdp-bootstrap.sh" /usr/local/sbin/xdp-bootstrap.sh
  install -D -m 0755 "${DEPLOY_DIR}/fw-guard.sh"      /usr/local/sbin/fw-guard.sh
  install -D -m 0755 "${DEPLOY_DIR}/backup.sh"        /usr/local/sbin/backup.sh
  install -D -m 0755 "${DEPLOY_DIR}/rollback.sh"      /usr/local/sbin/rollback.sh
  install -D -m 0755 "${DEPLOY_DIR}/latency-probe.py" /usr/local/sbin/edge-latency-probe
  # edged renders the Alertmanager config from this template when alerts change.
  install -D -m 0644 "${DEPLOY_DIR}/alertmanager/alertmanager.yml" /usr/local/share/edge-protection/alertmanager.yml
  # Lifecycle scripts for operations.
  [ -f "${DEPLOY_DIR}/update.sh" ]    && install -D -m 0755 "${DEPLOY_DIR}/update.sh"    /usr/local/sbin/edge-update
  [ -f "${DEPLOY_DIR}/uninstall.sh" ] && install -D -m 0755 "${DEPLOY_DIR}/uninstall.sh" /usr/local/sbin/edge-uninstall
  mkdir -p "$STATE_DIR" /var/backups/edge-protection
  chmod 700 "$STATE_DIR"
  # install -d also repairs the mode of directories an earlier run created too tight.
  install -d -m 0755 "$CONF_DIR" /etc/gate
  ok "Binaries + lifecycle scripts installed to /usr/local/sbin, directories created"
}

# save_env writes the install parameters (including the deploy token) for later
# updates. Mode 0600 because the token is inside.
save_env() {
  local old
  old=$(umask)
  umask 077
  # %q quoting: edge-update sources this file, so values must stay data.
  kv() { printf '%s=%q\n' "$1" "$2"; }
  {
    echo "# Written by install-node.sh, read by edge-update. May contain a deploy"
    echo "# token; do not loosen the 0600 file mode."
    kv EDGE_RELEASE_SOURCE "$EDGE_RELEASE_SOURCE"
    kv EDGE_GITHUB_REPO "$EDGE_GITHUB_REPO"
    if [ "$EDGE_RELEASE_SOURCE" = gitlab ]; then
      kv EDGE_GITLAB_URL "$EDGE_GITLAB_URL"
      kv EDGE_PROJECT_ID "$EDGE_PROJECT_ID"
      kv EDGE_DEPLOY_TOKEN "$EDGE_DEPLOY_TOKEN"
      kv EDGE_DEPLOY_TOKEN_USER "$EDGE_DEPLOY_TOKEN_USER"
    fi
    kv EDGE_DOMAIN "$EDGE_DOMAIN"
    kv EDGE_ACME_EMAIL "$EDGE_ACME_EMAIL"
    kv EDGE_TLS_MODE "$EDGE_TLS_MODE"
    kv EDGE_ADMIN_USER "$EDGE_ADMIN_USER"
    kv EDGE_ENABLE_OBSERVABILITY "$EDGE_ENABLE_OBSERVABILITY"
    kv EDGE_ENABLE_PROTECTION "$EDGE_ENABLE_PROTECTION"
    kv GATE_VERSION "$GATE_VERSION"
  } > "${CONF_DIR}/install.env"
  chmod 600 "${CONF_DIR}/install.env"
  umask "$old"
}

# --- systemd units ---------------------------------------------------------
units() {
  say "systemd units"
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edged.service"            /etc/systemd/system/edged.service
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edge-sentry.service"      /etc/systemd/system/edge-sentry.service
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edge-xdp.service"         /etc/systemd/system/edge-xdp.service
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edge-fw-guard.service"    /etc/systemd/system/edge-fw-guard.service
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edge-fw-guard.timer"      /etc/systemd/system/edge-fw-guard.timer
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edge-backup.service"      /etc/systemd/system/edge-backup.service
  install -D -m 0644 "${DEPLOY_DIR}/systemd/edge-backup.timer"        /etc/systemd/system/edge-backup.timer
  systemctl daemon-reload
  ok "Units installed"
}

# --- XDP configuration (detect interface) --------------------------------
xdp_conf() {
  say "XDP filter"
  local iface
  iface="$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')"
  [ -n "$iface" ] || iface=eth0
  if [ ! -f "${CONF_DIR}/xdp.conf" ]; then
    install -D -m 0644 "${DEPLOY_DIR}/xdp.conf.example" "${CONF_DIR}/xdp.conf"
    sed -i "s/^IFACE=.*/IFACE=\"${iface}\"/" "${CONF_DIR}/xdp.conf" 2>/dev/null || true
  fi
  ok "Interface ${iface} (filter starts in safe dry-run mode)"
}

# --- edge-sentry initial configuration ---------------------------------------
sentry_conf() {
  say "edge-sentry initial configuration"
  if [ ! -f "${CONF_DIR}/sentry.yml" ] && [ -f "${DEPLOY_DIR}/sentry.yml.example" ]; then
    install -D -m 0640 -o root -g edge-sentry "${DEPLOY_DIR}/sentry.yml.example" "${CONF_DIR}/sentry.yml"
    ok "sentry.yml from template (tunable in the dashboard)"
  else
    ok "sentry.yml exists, left untouched"
  fi
}

# --- First admin ---------------------------------------------------------
first_admin() {
  say "Admin"
  if [ ! -s "${STATE_DIR}/users.json" ]; then
    ADMIN_PW=$(/usr/local/sbin/edged --state "$STATE_DIR" --init-admin "$EDGE_ADMIN_USER" | sed -n 's/^One-time password: //p')
    [ -n "$ADMIN_PW" ] || die "Creating the first admin failed."
    : > "${STATE_DIR}/setup-pending"  # the dashboard opens its setup wizard
    ok "Admin '${EDGE_ADMIN_USER}' created (one-time password at the end)"
  else
    ok "Users already exist, no new admin"
  fi
}

# --- Optional modules ------------------------------------------------------
# grafana_sso_config serves Grafana under the /grafana sub-path with auth.proxy,
# so it sits behind the same edged login (headers X-WEBAUTH-USER/-ROLE).
grafana_sso_config() {
  [ -f /etc/grafana/grafana.ini ] || return 0
  # root_url only shapes share links (redirects are relative). Grafana Live takes
  # any origin, as the dashboard address can change; edged admits same-origin only.
  python3 - "$(dashboard_url)/grafana/" <<'PY' || true
import re, sys
root_url = sys.argv[1]; path = '/etc/grafana/grafana.ini'
src = open(path).read()
def setkey(section, key, val, text):
    # Up to the next section header line: values may hold '[' (IPv6 URLs).
    m = re.compile(r'(^\[' + re.escape(section) + r'\][^\n]*\n(?:(?!\[)[^\n]*(?:\n|$))*)', re.M).search(text)
    if not m:
        return text.rstrip() + f'\n\n[{section}]\n{key} = {val}\n'
    block = m.group(1)
    kpat = re.compile(r'(?m)^;?\s*' + re.escape(key) + r'\s*=.*$')
    line = f'{key} = {val}'
    block2 = kpat.sub(line, block, count=1) if kpat.search(block) else block.rstrip() + '\n' + line + '\n'
    return text[:m.start(1)] + block2 + text[m.end(1):]
for section, key, val in [
    ('server','root_url', root_url),
    ('live','allowed_origins','*'),
    ('server','serve_from_sub_path','true'),
    ('auth.proxy','enabled','true'),
    ('auth.proxy','header_name','X-WEBAUTH-USER'),
    ('auth.proxy','header_property','username'),
    ('auth.proxy','auto_sign_up','true'),
    ('auth.proxy','whitelist','127.0.0.1'),
    ('auth.proxy','headers','Role:X-WEBAUTH-ROLE Name:X-WEBAUTH-NAME'),
    ('auth','disable_login_form','true'),
    ('auth.basic','enabled','false'),
    ('server','http_addr','127.0.0.1'),
    ('security','allow_embedding','true'),
]:
    src = setkey(section, key, val, src)
open(path,'w').write(src)
PY
}

observability() {
  yes_like "$EDGE_ENABLE_OBSERVABILITY" || { warn "Observability skipped (EDGE_ENABLE_OBSERVABILITY)"; return 0; }
  say "Observability (Prometheus/Grafana/Loki/Alloy)"
  [ -x "${DEPLOY_DIR}/monitoring-setup.sh" ] && ( cd "$DEPLOY_DIR" && bash monitoring-setup.sh ) || warn "Prometheus setup (monitoring-setup.sh) failed"
  # The service user must be able to read the Alertmanager config (contains secrets, hence 0640).
  if [ -f /etc/prometheus/alertmanager.yml ]; then
    chown root:prometheus /etc/prometheus/alertmanager.yml 2>/dev/null || true
    chmod 0640 /etc/prometheus/alertmanager.yml 2>/dev/null || true
    systemctl restart prometheus-alertmanager 2>/dev/null || true
  fi

  # Loki + Alloy + Grafana (Grafana APT repo)
  if ! command -v loki >/dev/null 2>&1 || ! command -v alloy >/dev/null 2>&1; then
    install -m 0755 -d /etc/apt/keyrings
    # Downloaded first: a failed fetch must not truncate a working keyring.
    local key
    key=$(curl -fsSL https://apt.grafana.com/gpg.key) && printf '%s\n' "$key" | gpg --batch --yes --dearmor -o /etc/apt/keyrings/grafana.gpg 2>/dev/null || true
    chmod 0644 /etc/apt/keyrings/grafana.gpg 2>/dev/null || true # apt reads it unprivileged
    echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
    apt-get update -qq && apt-get install -y -qq loki alloy grafana >/dev/null || warn "Loki/Alloy/Grafana installation incomplete"
  fi
  [ -f "${DEPLOY_DIR}/loki/config.yml" ]    && install -D -m 0644 "${DEPLOY_DIR}/loki/config.yml"    /etc/loki/config.yml
  [ -f "${DEPLOY_DIR}/alloy/config.alloy" ] && install -D -m 0644 "${DEPLOY_DIR}/alloy/config.alloy" /etc/alloy/config.alloy
  # Provision both datasources: without prometheus.yml ALL metric panels stay empty.
  for ds in loki prometheus; do
    [ -f "${DEPLOY_DIR}/grafana/provisioning/datasources/${ds}.yml" ] \
      && install -D -m 0644 "${DEPLOY_DIR}/grafana/provisioning/datasources/${ds}.yml" "/etc/grafana/provisioning/datasources/${ds}.yml"
  done

  # Dashboard provider + the versioned dashboards. Without them a fresh node has
  # no panels at all. The provider (edge.yml) loads the JSONs from /etc/grafana/dashboards.
  if [ -f "${DEPLOY_DIR}/grafana/provisioning/dashboards/edge.yml" ]; then
    install -D -m 0644 "${DEPLOY_DIR}/grafana/provisioning/dashboards/edge.yml" /etc/grafana/provisioning/dashboards/edge.yml
    for dash in "${DEPLOY_DIR}"/grafana/dashboards/*.json; do
      [ -f "$dash" ] && install -D -m 0644 "$dash" "/etc/grafana/dashboards/$(basename "$dash")"
    done
  fi

  # Loki data directory (the package creates no loki group, so use the primary group).
  if id loki >/dev/null 2>&1; then
    mkdir -p /var/lib/loki/chunks /var/lib/loki/rules /var/lib/loki/compactor
    chown -R loki:"$(id -gn loki)" /var/lib/loki
  fi
  # Alloy needs read access to the journal (and the Caddy/edge-sentry logs).
  usermod -aG systemd-journal alloy 2>/dev/null || true
  id caddy >/dev/null 2>&1 && usermod -aG caddy alloy 2>/dev/null || true

  grafana_sso_config

  systemctl daemon-reload
  systemctl enable loki alloy grafana-server >/dev/null 2>&1 || true
  systemctl restart loki 2>/dev/null || warn "loki not started"
  systemctl restart alloy 2>/dev/null || warn "alloy not started"
  systemctl restart grafana-server 2>/dev/null || warn "grafana not started"
  local u down=""
  for u in prometheus prometheus-alertmanager edge-node-exporter loki alloy grafana-server; do systemctl is-active -q "$u" || down="$down $u"; done
  if [ -z "$down" ]; then ok "Observability active (Prometheus/Alertmanager/node exporter/Grafana/Loki/Alloy)"
  else warn "Observability incomplete, not running:${down}; run the installer again to retry"; fi
}

protection() {
  yes_like "$EDGE_ENABLE_PROTECTION" || { warn "Protection skipped (EDGE_ENABLE_PROTECTION)"; return 0; }
  say "Protection features (CrowdSec preparation)"
  if ! command -v cscli >/dev/null 2>&1; then
    curl -s https://install.crowdsec.net | sh >/dev/null 2>&1 || warn "CrowdSec repo setup failed"
    apt-get install -y -qq crowdsec >/dev/null 2>&1 || warn "CrowdSec installation failed"
  fi
  if command -v cscli >/dev/null 2>&1; then
    # LAPI on 8081 (edged uses 8080)
    sed -i 's#listen_uri:.*#listen_uri: 127.0.0.1:8081#' /etc/crowdsec/config.yaml 2>/dev/null || true
    sed -i 's#url:.*#url: http://127.0.0.1:8081#' /etc/crowdsec/local_api_credentials.yaml 2>/dev/null || true
    for f in "${DEPLOY_DIR}"/crowdsec/parsers/*.yaml;   do [ -f "$f" ] && install -D -m 0644 "$f" "/etc/crowdsec/parsers/s01-parse/$(basename "$f")"; done
    for f in "${DEPLOY_DIR}"/crowdsec/scenarios/*.yaml; do [ -f "$f" ] && install -D -m 0644 "$f" "/etc/crowdsec/scenarios/$(basename "$f")"; done
    for f in "${DEPLOY_DIR}"/crowdsec/acquis.d/*.yaml;  do [ -f "$f" ] && install -D -m 0644 "$f" "/etc/crowdsec/acquis.d/$(basename "$f")"; done
    systemctl restart crowdsec >/dev/null 2>&1 || true
    ok "CrowdSec (LAPI 8081, parsers/scenarios); the dashboard sets up the bouncer on enrollment"
  fi
  [ -f "${DEPLOY_DIR}/logrotate/edge-sentry" ] && install -D -m 0644 "${DEPLOY_DIR}/logrotate/edge-sentry" /etc/logrotate.d/edge-sentry
}

# --- Dashboard frontend (Caddy) --------------------------------------------
frontend() {
  say "Web front (Caddy)"
  # The release ships Caddy with the DNS modules (bin/caddy); its unit replaces
  # the distribution one but keeps the user, so existing certificates stay.
  if ! id caddy >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy
  fi
  [ -x "${BIN_SRC}/caddy" ] || die "This release has no bin/caddy (build it with 'make caddy')."
  install -m 0755 "${BIN_SRC}/caddy" /usr/local/bin/caddy
  install -D -m 0644 "${DEPLOY_DIR}/systemd/caddy.service" /etc/systemd/system/caddy.service
  install -D -m 0644 "${DEPLOY_DIR}/caddy/Caddyfile" /etc/caddy/Caddyfile
  # 0750 explicitly: Alloy reads the log through the caddy group, others must not.
  mkdir -p /var/log/caddy "${CONF_DIR}/caddy/certs" && chown caddy:caddy /var/log/caddy && chmod 0750 /var/log/caddy
  id alloy >/dev/null 2>&1 && usermod -aG caddy alloy
  # Credentials and keys: caddy only, not its group (Alloy reads the access log through it).
  chown -R caddy:caddy "${CONF_DIR}/caddy" && chmod 0700 "${CONF_DIR}/caddy" "${CONF_DIR}/caddy/certs"

  # edged renders the sites from the web settings. A domain given here is taken
  # over by edged once, at its first start, from this legacy override.
  local tls_import=""
  case "$EDGE_TLS_MODE" in
    acme) [ -n "$EDGE_ACME_EMAIL" ] && tls_import="tls ${EDGE_ACME_EMAIL}" ;;
    internal) tls_import="tls internal" ;;
  esac
  printf '%s\n' "$tls_import" > /etc/caddy/tls.import
  mkdir -p /etc/systemd/system/caddy.service.d
  printf '[Service]\nEnvironment=EDGE_SITE=%s\n' "$EDGE_DOMAIN" > /etc/systemd/system/caddy.service.d/override.conf
  systemctl daemon-reload
  systemctl enable caddy >/dev/null 2>&1 || true
  # restart: a running Caddy must switch to the shipped binary and unit.
  systemctl restart caddy
  ok "Caddy running; edged renders its config at start"
}

# --- gate (Minecraft proxy, third-party binary from minekube) ---------------------
gate_proxy() {
  say "gate (Minecraft proxy ${GATE_VERSION})"
  if [ ! -x /usr/local/bin/gate ]; then
    local base asset sum work
    base="https://github.com/minekube/gate/releases/download/v${GATE_VERSION}"
    asset="gate_${GATE_VERSION}_linux_amd64"
    work=$(mktemp -d)
    curl -fsSL -o "${work}/${asset}" "${base}/${asset}" || { rm -rf "$work"; die "gate download failed."; }
    # The default version is pinned to a known digest; another version is
    # checked against the checksums file of its release.
    if [ "$GATE_VERSION" = "$GATE_DEFAULT_VERSION" ]; then
      sum="$GATE_DEFAULT_SHA256"
    else
      sum=$(curl -fsSL "${base}/checksums.txt" | awk -v a="$asset" '$2 == a {print $1}') || true
    fi
    [ -n "$sum" ] && echo "${sum}  ${work}/${asset}" | sha256sum -c --quiet - \
      || { rm -rf "$work"; die "gate checksum verification failed (version ${GATE_VERSION})."; }
    install -m 0755 "${work}/${asset}" /usr/local/bin/gate
    rm -rf "$work"
    ok "gate ${GATE_VERSION} installed to /usr/local/bin/gate"
  else
    ok "gate already installed"
  fi
  install -d -o gate -g gate /opt/gate
  [ -f /etc/gate/config.yml ] || install -D -m 0644 "${DEPLOY_DIR}/gate/config.yml.example" /etc/gate/config.yml
  install -D -m 0644 "${DEPLOY_DIR}/systemd/gate.service" /etc/systemd/system/gate.service
  systemctl daemon-reload
  systemctl enable gate >/dev/null 2>&1 || true
  systemctl restart gate  # load the new binary/config (see the edged note)
  sleep 1
  systemctl is-active --quiet gate && ok "gate running (routes come from the dashboard)" || warn "gate inactive: check 'journalctl -u gate'"
}

# --- edge-sentry (L7 admission, in front of gate) ----------------------------------
start_sentry() {
  say "edge-sentry"
  systemctl enable edge-sentry >/dev/null 2>&1 || true
  systemctl restart edge-sentry >/dev/null 2>&1 || true  # load the new binary
  sleep 1
  if systemctl is-active --quiet edge-sentry; then
    ok "edge-sentry running (:25565 → gate)"
  else
    warn "edge-sentry inactive: needs the license gate (edged) + a valid sentry.yml. Check 'journalctl -u edge-sentry'."
  fi
}

# --- Start + health check ---------------------------------------------------
start_core() {
  say "Starting core services"
  # Load the WireGuard kernel module at boot: the tunnel editor creates
  # interfaces via `ip link add type wireguard`, and edged (ProtectKernelModules)
  # cannot load the module itself.
  echo wireguard > /etc/modules-load.d/wireguard.conf
  modprobe wireguard 2>/dev/null || true
  # Forwarding for the DNAT to backends, plus network tuning. conntrack loads at
  # boot before systemd-sysctl, so its timeout keys apply too.
  echo nf_conntrack > /etc/modules-load.d/edge-protection.conf
  modprobe nf_conntrack 2>/dev/null || true
  install -D -m 0644 "${DEPLOY_DIR}/sysctl/99-edge-protection.conf" /etc/sysctl.d/99-edge-protection.conf
  # edged fills this once a forwarded service has an IPv6 backend; its sandbox may write only this file.
  [ -e /etc/sysctl.d/98-edge-protection-ipv6.conf ] ||
    echo "# Managed by edged: IPv6 forwarding, written once a forwarded service has an IPv6 backend." > /etc/sysctl.d/98-edge-protection-ipv6.conf
  sysctl -q -p /etc/sysctl.d/99-edge-protection.conf || warn "Some kernel settings did not apply: check 'sysctl -p /etc/sysctl.d/99-edge-protection.conf'."
  # The dashboard is always HTTPS now; drop the plain-HTTP cookie drop-in of
  # older installs so session cookies carry the Secure flag again.
  rm -f /etc/systemd/system/edged.service.d/cookies.conf
  systemctl daemon-reload
  # reload-or-restart: an update must swap the attached program for the
  # installed one; enable --now would leave the old one running.
  systemctl enable edge-xdp.service >/dev/null 2>&1 || true
  systemctl reload-or-restart edge-xdp.service >/dev/null 2>&1 || warn "edge-xdp not started (BTF/interface?)"
  # Firewall watchdog: without the running timer, a guard armed via
  # fw-guard.sh arm would never be checked or rolled back.
  systemctl enable --now edge-fw-guard.timer >/dev/null 2>&1 || warn "edge-fw-guard.timer not started"
  systemctl enable --now edge-backup.timer >/dev/null 2>&1 || warn "edge-backup.timer not started"
  # restart, not just enable --now: an already running edged would otherwise not
  # load the new binary. On a fresh install restart == start.
  systemctl enable edged.service >/dev/null 2>&1 || true
  systemctl restart edged.service
  sleep 2
  systemctl is-active --quiet edged && ok "edged running" || die "edged does not start: check 'journalctl -u edged'."
  # API health check (edged binds 127.0.0.1:8080)
  if curl -fsS -o /dev/null "http://127.0.0.1:8080/api/health" 2>/dev/null; then
    ok "Control-plane API reachable (127.0.0.1:8080)"
  else
    warn "API health not confirmed (maybe a different health path); service is running anyway."
  fi
}

# dashboard_url prints where the browser reaches the dashboard: the domain set
# in the dashboard, else the one given here, else the default route's address.
dashboard_url() {
  local host=""
  if [ -s "${STATE_DIR}/node.json" ]; then
    # The dashboard owns the domain once edged has run, an empty one included.
    host="$(jq -r '.Web.domain // empty' "${STATE_DIR}/node.json" 2>/dev/null)" || true
  else
    host="$EDGE_DOMAIN"
  fi
  [ -n "$host" ] || host="$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)" || true
  [ -n "$host" ] || host="$(hostname -I 2>/dev/null | awk '{print $1}')" || true
  case "$host" in *:*) host="[${host}]" ;; esac
  echo "https://${host:-<server-ip>}"
}

summary() {
  say "Installation complete (${EDGE_VERSION:-unknown})"
  echo
  printf '  Open      \033[1m%s\033[0m\n' "$(dashboard_url)"
  if [ -n "${ADMIN_PW:-}" ]; then
    printf '  User      \033[1m%s\033[0m\n' "$EDGE_ADMIN_USER"
    printf '  Password  \033[1m%s\033[0m  (one-time, you set your own at first login)\n' "$ADMIN_PW"
  else
    echo "  Log in with your existing account."
  fi
  cat <<'EOF'

  Behind NAT, use the public address instead. By IP the browser warns once
  about the certificate: it is the node's own until you set a domain. Everything else is set up in the dashboard:
  domain and certificates, tunnels, services.
EOF
}

main() {
  printf '\n\033[1;36medge-protection\033[0m — node installer\n'
  preflight
  packages
  users
  binaries
  save_env
  units
  xdp_conf
  sentry_conf
  observability
  protection
  first_admin
  frontend
  start_core
  gate_proxy
  start_sentry
  summary
}

main "$@"
