#!/usr/bin/env bash
#
# edge-protection — uninstall (installed as /usr/local/sbin/edge-uninstall)
#
#   edge-uninstall                    # remove edge-protection, keep data + third-party packages
#   edge-uninstall --purge-data       # also remove state/config (users, node.json)
#   edge-uninstall --purge-packages   # also remove the third-party services installed via apt
#   edge-uninstall --yes              # no confirmation prompt
#
# Stops the edge services and removes units/binaries/release files. By default
# the operational data (so a reinstall picks up seamlessly) and the shared
# third-party services (Prometheus/Grafana/Loki/Alloy/CrowdSec/Caddy) are kept;
# only the --purge-* flags remove them.

set -Eeuo pipefail

say()  { printf '\n\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m+\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m!\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "Must run as root."

PURGE_DATA=0; PURGE_PKGS=0; ASSUME_YES=0
for a in "$@"; do case "$a" in
  --purge-data) PURGE_DATA=1 ;;
  --purge-packages) PURGE_PKGS=1 ;;
  --yes|-y) ASSUME_YES=1 ;;
  *) die "Unknown option: $a" ;;
esac; done

if [ "$ASSUME_YES" != 1 ]; then
  printf 'Uninstall edge-protection'
  [ "$PURGE_DATA" = 1 ] && printf ' + delete operational data'
  [ "$PURGE_PKGS" = 1 ] && printf ' + remove third-party packages'
  printf '? [y/N]: '
  read -r ans </dev/tty || true
  case "${ans,,}" in j|ja|y|yes) : ;; *) die "Aborted." ;; esac
fi

say "Stopping edge services"
EDGE_UNITS=(edge-sentry gate edged edge-xdp edge-fw-guard.timer edge-fw-guard edge-backup.timer edge-backup edge-node-exporter edge-wg-exporter)
for u in "${EDGE_UNITS[@]}"; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
ok "stopped/disabled"

say "Removing units + binaries"
for u in "${EDGE_UNITS[@]}"; do rm -f "/etc/systemd/system/${u}.service" "/etc/systemd/system/${u}"; done
rm -f /etc/systemd/system/edge-fw-guard.timer /etc/systemd/system/edge-backup.timer
systemctl daemon-reload
for b in edged edge-sentry edgectl xdp-probe edge-wg-exporter edge-mcp gate \
         xdp-bootstrap.sh fw-guard.sh backup.sh rollback.sh edge-update; do
  rm -f "/usr/local/sbin/${b}" "/usr/local/bin/${b}"
done
rm -rf /opt/edge-protection /opt/gate
# release pinned XDP maps
rm -rf /sys/fs/bpf/edge-protection 2>/dev/null || true
ok "Units, binaries, release files removed"

if [ "$PURGE_DATA" = 1 ]; then
  say "Deleting operational data"
  rm -rf /var/lib/edge-protection /etc/edge-protection /etc/gate /var/log/edge-sentry
  ok "State + config removed"
else
  ok "Operational data kept (/var/lib/edge-protection, /etc/edge-protection); use --purge-data to delete"
fi

if [ "$PURGE_PKGS" = 1 ]; then
  say "Removing third-party services (apt)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get remove -y -qq crowdsec loki alloy grafana prometheus prometheus-node-exporter prometheus-alertmanager caddy >/dev/null 2>&1 || true
  ok "Third-party packages removed"
else
  ok "Third-party services (Prometheus/Grafana/Loki/Alloy/CrowdSec/Caddy) kept; use --purge-packages to remove"
fi

# Finally, remove this script itself.
rm -f /usr/local/sbin/edge-uninstall
say "edge-protection uninstalled."
