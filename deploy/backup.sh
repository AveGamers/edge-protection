#!/usr/bin/env bash
#
# edge-protection — full backup of an edge node's current state.
#
# Runs ON the edge node. Saves all configuration and runtime state needed to
# restore the current setup, and writes a manifest report with checksums.
#
# Usage:
#   ./backup.sh [TARGET_DIR]
#
# Default target: /var/backups/edge-protection/<UTC-timestamp>
# Keeps the newest EDGE_BACKUP_KEEP snapshots (default 30, set it in
# /etc/edge-protection/backup.conf) and deletes older ones, never the one the
# firewall watchdog has pinned as its rollback target.
#
set -euo pipefail

BACKUP_ROOT="${1:-/var/backups/edge-protection}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
GUARD_DIR="${EDGE_GUARD_DIR:-/run/edge-protection/fwguard}" # override: tests only

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: must run as root (reads /etc/wireguard and private keys)." >&2
    exit 1
fi
# shellcheck disable=SC1091
[[ -f /etc/edge-protection/backup.conf ]] && . /etc/edge-protection/backup.conf
# While a firewall change awaits confirmation the live rules are unconfirmed:
# a scheduled snapshot of them must not become "latest".
if [[ "${EDGE_BACKUP_SCHEDULED:-}" == 1 && -f "${GUARD_DIR}/fw-guard" ]]; then
    echo "A firewall change awaits confirmation; scheduled backup skipped."
    exit 0
fi

# Exclusive, unique directory: two backups in the same second must never
# write into (and overwrite) the same snapshot.
mkdir -p "${BACKUP_ROOT}"
DEST="$(mktemp -d "${BACKUP_ROOT}/${TS}.XXXXXX")"
# A failed run (disk full) must not leave a partial snapshot behind.
trap 'rm -rf -- "$DEST"' ERR

# Retention runs first, so a nearly full disk gets room before the copy. Only
# under the watchdog's lock (a rollback holds it while it reads a snapshot),
# and never the snapshot the watchdog pinned.
KEEP="${EDGE_BACKUP_KEEP:-30}"
prune() {
    [[ "$KEEP" =~ ^[0-9]+$ ]] && (( KEEP > 0 )) || return 0
    mkdir -p "$GUARD_DIR"
    exec 8>"${GUARD_DIR}/.lock"
    if ! flock -n 8; then
        echo "Watchdog lock busy; old snapshots are kept this time."
        exec 8>&-
        return 0
    fi
    local pinned="" snaps i
    [[ -f "${GUARD_DIR}/fw-guard" ]] && pinned="$(sed -n "s/^backup='\(.*\)'\$/\1/p" "${GUARD_DIR}/fw-guard" | tail -n 1)"
    mapfile -t snaps < <(find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 -type d -name '20[0-9][0-9][01][0-9][0-3][0-9]T*Z.*' ! -path "$DEST" | sort)
    for ((i = 0; i < ${#snaps[@]} - (KEEP - 1); i++)); do
        [[ -n "$pinned" && "$(readlink -f "${snaps[$i]}")" == "$(readlink -f "$pinned")" ]] && continue
        rm -rf -- "${snaps[$i]}"
    done
    exec 8>&-
}
prune

mkdir -p "${DEST}"/{etc,state,systemd}
chmod 700 "${BACKUP_ROOT}" "${DEST}"

log() { printf '  %-42s %s\n' "$1" "$2"; }

echo "edge-protection backup -> ${DEST}"
echo

# ---------------------------------------------------------------------------
# Configuration files
#
# Missing paths are not an error: a fresh node lacks some of them. The
# manifest records what was actually saved.
# ---------------------------------------------------------------------------
echo "[1/5] Configuration"
for src in \
    /etc/nftables.conf \
    /etc/gate \
    /etc/wireguard \
    /etc/fail2ban \
    /etc/sysctl.conf \
    /etc/sysctl.d \
    /etc/caddy \
    /etc/edge-protection \
    /var/lib/edge-protection \
    /etc/ssh/sshd_config \
    /etc/ssh/sshd_config.d \
    /root/.ssh/authorized_keys
do
    if [[ -e "$src" ]]; then
        # --parents keeps the path structure under etc/ so rollback.sh can
        # restore without special cases.
        cp -a --parents "$src" "${DEST}/etc/" 2>/dev/null || true
        log "$src" "saved"
    else
        log "$src" "-- not present"
    fi
done

# ---------------------------------------------------------------------------
# systemd units
# ---------------------------------------------------------------------------
echo
echo "[2/5] systemd units"
for unit in gate edged edge-sentry caddy prometheus grafana-server loki alloy; do
    for path in "/etc/systemd/system/${unit}.service" "/lib/systemd/system/${unit}.service"; do
        if [[ -f "$path" ]]; then
            cp -a "$path" "${DEST}/systemd/"
            log "$path" "saved"
        fi
    done
done
systemctl list-unit-files --type=service --no-pager --no-legend \
    > "${DEST}/systemd/unit-files.txt" 2>/dev/null || true
systemctl list-units --type=service --state=running --no-pager --no-legend \
    > "${DEST}/systemd/running.txt" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Runtime state
#
# This part cannot be reconstructed from /etc and makes the difference when
# debugging a rollback.
# ---------------------------------------------------------------------------
echo
echo "[3/5] Runtime state"
capture() {
    local name="$1"; shift
    if "$@" > "${DEST}/state/${name}" 2>&1; then
        log "$name" "captured"
    else
        log "$name" "-- failed"
    fi
}

capture nft-ruleset.nft      nft list ruleset
capture iptables-save.txt    iptables-save
capture ip6tables-save.txt   ip6tables-save
capture ip-addr.txt          ip -d addr show
capture ip-route4.txt        ip -4 route show table all
capture ip-route6.txt        ip -6 route show table all
capture ip-rule.txt          ip rule show
capture ip-link-stats.txt    ip -s -d link show
capture sysctl-all.txt       sysctl -a
capture listening.txt        ss -tulpnH
capture dpkg-list.txt        dpkg -l
capture uname.txt            uname -a
capture os-release.txt       cat /etc/os-release
WAN_IF=$( { ip -o route get 1.1.1.1 2>/dev/null || true; } | sed -n 's/.* dev \([^ ]*\).*/\1/p')
WAN_IF=${WAN_IF:-eth0}
capture "ethtool-${WAN_IF}-k.txt" ethtool -k "$WAN_IF"
capture "ethtool-${WAN_IF}-i.txt" ethtool -i "$WAN_IF"
capture bpf-progs.txt        bpftool prog show
capture bpf-maps.txt         bpftool map show

# WireGuard: 'wg show' hides private keys, 'wg showconf' does not. The config
# files are already in the backup, so only the status dump is taken here.
capture wg-show.txt          wg show

# ---------------------------------------------------------------------------
# Manifest
#
# Must be created BEFORE the checksums, otherwise it is not covered itself.
# ---------------------------------------------------------------------------
echo
echo "[4/5] Manifest"
cat > "${DEST}/MANIFEST.txt" <<EOF
edge-protection backup
======================
Timestamp (UTC)   : ${TS}
Hostname          : $(hostname)
Kernel            : $(uname -r)
OS                : $(. /etc/os-release && echo "${PRETTY_NAME}")
Uptime            : $(uptime -p 2>/dev/null || true)
Created by        : ${SUDO_USER:-${USER:-root}}

Restore           : deploy/rollback.sh ${DEST}
Verify            : cd ${DEST} && sha256sum -c SHA256SUMS

Contents
--------
etc/      Configuration files with preserved path structure
systemd/  Unit files and unit listings
state/    Runtime state (firewall, routing, sysctl, packages) - diagnostics only
EOF
log "MANIFEST.txt" "written"

echo
echo "[5/5] Integrity"
# Checksums over everything saved, so a later rollback is verifiable.
# Symlinks are skipped on purpose (-type f); their targets are saved separately.
( cd "${DEST}" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS )
log "SHA256SUMS" "$(wc -l < "${DEST}/SHA256SUMS") files"

# Symlink to the newest backup so rollback.sh finds the latest state without
# an argument.
ln -sfn "${DEST}" "${BACKUP_ROOT}/latest"
trap - ERR


echo
echo "Done: ${DEST}"
# Machine-readable: edged pins exactly this snapshot (not "latest", which a
# concurrent backup could move) as the watchdog's rollback target.
echo "BACKUP_DIR=${DEST}"
echo "Size: $(du -sh "${DEST}" | cut -f1)"
