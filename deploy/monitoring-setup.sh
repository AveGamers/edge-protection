#!/usr/bin/env bash
#
# edge-protection — set up the observability stack.
#
# Installs the core (Prometheus, node_exporter, Alertmanager) from the Ubuntu
# repos and writes the configuration. Grafana and Loki are NOT set up here:
# Grafana belongs behind the edged SSO, and Loki is optional and enabled
# separately.
#
# Binds everything to loopback. These metrics are attack feedback and must not
# be exposed to the internet.
#
# Idempotent: running it again only updates the configuration.
#
# Prerequisites:
#   - edge-sentry already exports on 127.0.0.1:9101 (metrics field set in
#     sentry.yml).
#   - DISCORD_WEBHOOK_URL in the environment or in /etc/edge-protection/monitoring.env,
#     otherwise Alertmanager has no working target.
#
set -euo pipefail

REPO_DEPLOY="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="/etc/edge-protection/monitoring.env"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: must run as root." >&2
    exit 1
fi

# Load the Discord webhook from the environment file if not set.
# Read as data, never sourced: edged writes this file from user input.
if [[ -z "${DISCORD_WEBHOOK_URL:-}" && -f "$ENV_FILE" ]]; then
    DISCORD_WEBHOOK_URL="$(sed -n 's/^DISCORD_WEBHOOK_URL=//p' "$ENV_FILE" | tail -n 1)"
    # Older installs wrote the value double-quoted, edged writes it single-quoted.
    DISCORD_WEBHOOK_URL="${DISCORD_WEBHOOK_URL#[\"\']}"
    DISCORD_WEBHOOK_URL="${DISCORD_WEBHOOK_URL%[\"\']}"
fi

echo "[1/5] Packages"
export DEBIAN_FRONTEND=noninteractive
# Retries while apt-daily holds the package-list lock. apt-get update can exit 0
# after a failed fetch, so success means the packages below are actually known.
refreshed=0
for _ in $(seq 30); do
    apt-get update -qq && apt-cache show prometheus prometheus-alertmanager >/dev/null 2>&1 && { refreshed=1; break; }
    sleep 10
done
[[ $refreshed == 1 ]] || { echo "ERROR: apt-get update kept failing for 5 minutes (network, mirror or a broken apt source)." >&2; exit 1; }
apt-get install -y -qq --no-install-recommends \
    prometheus \
    prometheus-node-exporter \
    prometheus-alertmanager

echo "[2/5] Prometheus configuration"
install -D -m 0644 "${REPO_DEPLOY}/prometheus/prometheus.yml" /etc/prometheus/prometheus.yml
install -D -m 0644 "${REPO_DEPLOY}/prometheus/alerts.yml"     /etc/prometheus/alerts.yml
# Keep retention tight: 7 days or 2 GB, whichever comes first. The node has
# limited space and needs no months of raw data.
mkdir -p /etc/systemd/system/prometheus.service.d
cat > /etc/systemd/system/prometheus.service.d/override.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/bin/prometheus \
    --config.file=/etc/prometheus/prometheus.yml \
    --storage.tsdb.path=/var/lib/prometheus/metrics2 \
    --storage.tsdb.retention.time=7d \
    --storage.tsdb.retention.size=2GB \
    --web.listen-address=127.0.0.1:9090 \
    --web.enable-lifecycle
UNIT

echo "[3/5] node_exporter + WireGuard exporter on loopback"
# The apt service listens on all interfaces by default; move it to loopback.
if ! id node-exporter >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin node-exporter || true
fi
install -D -m 0644 "${REPO_DEPLOY}/systemd/edge-node-exporter.service" \
    /etc/systemd/system/edge-node-exporter.service
systemctl disable --now prometheus-node-exporter 2>/dev/null || true

# WireGuard exporter: separate service with CAP_NET_ADMIN. The binary must be at
# /usr/local/sbin/edge-wg-exporter (comes from the build).
if [[ -x /usr/local/sbin/edge-wg-exporter ]]; then
    if ! id edge-wg-exporter >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin edge-wg-exporter || true
    fi
    install -D -m 0644 "${REPO_DEPLOY}/systemd/edge-wg-exporter.service" \
        /etc/systemd/system/edge-wg-exporter.service
else
    echo "  Note: /usr/local/sbin/edge-wg-exporter missing, WireGuard metrics skipped." >&2
fi

# Latency probe: only reads socket state, runs with DynamicUser.
if [[ -x /usr/local/sbin/edge-latency-probe ]]; then
    install -D -m 0644 "${REPO_DEPLOY}/systemd/edge-latency-probe.service" \
        /etc/systemd/system/edge-latency-probe.service
fi

echo "[4/5] Alertmanager with Discord"
if [[ -z "${DISCORD_WEBHOOK_URL:-}" ]]; then
    echo "  WARNING: DISCORD_WEBHOOK_URL not set. Alertmanager will be configured," >&2
    echo "           but notifications go nowhere until the URL is set in" >&2
    echo "           ${ENV_FILE}." >&2
fi
# Insert the webhook into the configuration. The URL never lands in the repo.
# Plain string replacement (not sed): "&" and "|" are common in URLs.
webhook="${DISCORD_WEBHOOK_URL:-https://discord.invalid/placeholder}"
tmpl="$(cat "${REPO_DEPLOY}/alertmanager/alertmanager.yml")"
rendered="$(mktemp)"
printf '%s\n' "${tmpl//'${DISCORD_WEBHOOK_URL}'/"$webhook"}" > "$rendered"
if command -v amtool >/dev/null 2>&1 && ! amtool check-config "$rendered" >/dev/null; then
    rm -f "$rendered"
    echo "ERROR: rendered alertmanager.yml is invalid; existing file is kept." >&2
    exit 1
fi
cat "$rendered" > /etc/prometheus/alertmanager.yml
rm -f "$rendered"
# Alertmanager runs as user prometheus and must read the file; 0640 keeps the
# Discord webhook out of world-readable mode while group prometheus gets read
# access. Without the chown the file is root:root and the service dies with
# "permission denied".
chown root:prometheus /etc/prometheus/alertmanager.yml
chmod 0640 /etc/prometheus/alertmanager.yml
mkdir -p /etc/systemd/system/prometheus-alertmanager.service.d
# --cluster.listen-address= disables HA gossip: a node needs no cluster, port
# 9094 would otherwise be open on all interfaces, and at boot the service dies
# while no private IP (wg0) exists yet.
cat > /etc/systemd/system/prometheus-alertmanager.service.d/override.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/bin/prometheus-alertmanager \
    --config.file=/etc/prometheus/alertmanager.yml \
    --storage.path=/var/lib/prometheus/alertmanager \
    --web.listen-address=127.0.0.1:9093 \
    --cluster.listen-address=
UNIT

echo "[5/5] Starting services"
systemctl daemon-reload
systemctl enable edge-node-exporter.service prometheus.service prometheus-alertmanager.service
# restart, not just enable --now: the apt package already starts the services on
# install, and enable --now leaves a running service untouched, so the
# ExecStart override would never take effect.
# reset-failed: without the override the packaged alertmanager crash-loops into
# systemd's start limit right after install, and the restart would be refused.
systemctl reset-failed edge-node-exporter.service prometheus.service prometheus-alertmanager.service 2>/dev/null || true
systemctl restart edge-node-exporter.service
systemctl restart prometheus.service
systemctl restart prometheus-alertmanager.service
if [[ -x /usr/local/sbin/edge-wg-exporter ]]; then
    systemctl enable edge-wg-exporter.service
    systemctl restart edge-wg-exporter.service
fi
if [[ -x /usr/local/sbin/edge-latency-probe ]]; then
    systemctl enable edge-latency-probe.service
    systemctl restart edge-latency-probe.service
fi

echo
echo "Done. Targets:"
echo "  Prometheus    http://127.0.0.1:9090"
echo "  Alertmanager  http://127.0.0.1:9093"
echo "  node_exporter http://127.0.0.1:9100"
echo "  edge-sentry   http://127.0.0.1:9101/metrics"
echo
echo "Check:    curl -s http://127.0.0.1:9090/-/healthy"
echo "Targets:  curl -s http://127.0.0.1:9090/api/v1/targets | grep -o '\"health\":\"[a-z]*\"'"
