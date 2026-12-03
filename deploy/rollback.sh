#!/usr/bin/env bash
#
# edge-protection — one-step restore of a backup made by backup.sh.
#
# Runs ON the edge node. Restores configuration and systemd units, reloads the
# firewall and restarts the affected services.
#
# Usage:
#   ./rollback.sh                 # newest backup
#   ./rollback.sh <BACKUP-DIR>    # specific backup
#   ./rollback.sh --firewall-only # reset only nftables (emergency)
#
set -euo pipefail

BACKUP_ROOT="/var/backups/edge-protection"
FIREWALL_ONLY=0
FROM_WATCHDOG=0
SRC=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --firewall-only) FIREWALL_ONLY=1; shift ;;
        --from-watchdog) FROM_WATCHDOG=1; shift ;;  # fw-guard already holds its lock
        -h|--help)       sed -n '2,12p' "$0"; exit 0 ;;
        *)               SRC="$1"; shift ;;
    esac
done

SRC_EXPLICIT=0
[[ -n "$SRC" ]] && SRC_EXPLICIT=1

GUARD_DIR="/run/edge-protection/fwguard"
GUARD_HELD=0
# An operator-initiated restore holds the watchdog's lock for the whole run, so
# the guard can neither fire during nor undo it. The watchdog itself calls in
# with --from-watchdog while holding that lock.
lock_guard() {
    [[ $FROM_WATCHDOG -eq 1 || $GUARD_HELD -eq 1 ]] && return 0
    mkdir -p "$GUARD_DIR"
    exec 9>"${GUARD_DIR}/.lock"
    flock 9
    GUARD_HELD=1
}
if [[ $EUID -eq 0 ]]; then
    lock_guard
fi
# Without an explicit directory, an armed guard's pinned snapshot wins over
# "latest": a backup taken while unconfirmed rules were live would otherwise
# restore exactly those rules.
if [[ $SRC_EXPLICIT -eq 0 && -f "${GUARD_DIR}/fw-guard" ]]; then
    SRC="$(sed -n "s/^backup='\(.*\)'\$/\1/p" "${GUARD_DIR}/fw-guard" | tail -n 1)"
fi
SRC="${SRC:-${BACKUP_ROOT}/latest}"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: must run as root." >&2
    exit 1
fi
if [[ ! -d "$SRC" ]]; then
    echo "ERROR: backup directory not found: $SRC" >&2
    echo "Available:" >&2
    mapfile -t _backups < <(find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 ! -name latest -printf '%f\n' 2>/dev/null | sort)
    if [[ ${#_backups[@]} -gt 0 ]]; then printf '  %s\n' "${_backups[@]}" >&2; else echo "  (none)" >&2; fi
    exit 1
fi

SRC="$(readlink -f "$SRC")"
echo "Rolling back from: ${SRC}"

# ---------------------------------------------------------------------------
# Verify integrity before restoring anything.
# Restoring a corrupted backup is worse than none.
# ---------------------------------------------------------------------------
if [[ -f "${SRC}/SHA256SUMS" ]]; then
    echo -n "Checksums... "
    if ( cd "$SRC" && sha256sum -c --quiet SHA256SUMS ); then
        echo "ok"
    else
        echo "FAILED" >&2
        echo "Backup is corrupted. Aborting." >&2
        exit 1
    fi
else
    echo "WARNING: no SHA256SUMS in the backup, integrity not verified." >&2
fi

# ---------------------------------------------------------------------------
# Emergency path: firewall only. This is what the watchdog calls when the
# control connection is lost.
# ---------------------------------------------------------------------------
restore_firewall() {
    local ruleset="${SRC}/state/nft-ruleset.nft"
    local conf="${SRC}/etc/etc/nftables.conf"
    # The live ruleset comes first: regaining access must not depend on /etc
    # being writable. The boot file follows, and its failure is reported only.
    if restore_live "$ruleset" "$conf"; then
        xdp_dry_run
        # The live rules are back either way; a boot file that could not be
        # repaired is still a failure, so the watchdog keeps its failed state
        # and the next reboot does not start from a broken config unnoticed.
        restore_boot "$conf"
        return
    fi
    return 1
}

# restore_boot rewrites /etc/nftables.conf in place (same inode): edged sees
# this file through a systemd bind mount, which a replaced inode would detach.
restore_boot() {
    local conf="$1" snap
    if [[ -L "$conf" ]]; then
        echo "  ERROR: boot config in the backup is a symlink; not restored" >&2
        return 1
    fi
    if [[ ! -f "$conf" ]]; then
        # Only fine if the node never had a boot config either.
        if [[ -e /etc/nftables.conf ]]; then
            echo "  ERROR: backup contains no boot config" >&2
            return 1
        fi
        return 0
    fi
    # Read fully before truncating the target, in case both are the same file.
    if snap="$(mktemp)" && cat "$conf" > "$snap" &&
       cat "$snap" > /etc/nftables.conf && chmod 0755 /etc/nftables.conf; then
        rm -f "$snap"
        echo "  /etc/nftables.conf restored"
    else
        rm -f "$snap"
        echo "  ERROR: /etc/nftables.conf could not be restored; runtime firewall is restored" >&2
        return 1
    fi
}

restore_live() {
    local ruleset="$1" conf="$2"

    # The runtime dump is authoritative: it also contains dynamically created
    # tables such as f2b-table that are not in /etc/nftables.conf.
    # Flush and restore run as ONE nft transaction: if loading fails, the
    # flush is not committed either and the node is never left without rules.
    # Runs inside an `if`, where errexit is off: every step is checked, and nft
    # only ever sees a completely written transaction.
    local tx
    if [[ -s "$ruleset" ]] && tx="$(mktemp)"; then
        if { echo "flush ruleset" && cat "$ruleset"; } > "$tx" &&
           nft -c -f "$tx" 2>/dev/null && nft -f "$tx"; then
            rm -f "$tx"
            echo "  Runtime ruleset restored"
            return 0
        fi
        rm -f "$tx"
        echo "  WARNING: runtime ruleset not loadable, using /etc/nftables.conf" >&2
    fi

    # Fallback: the SELECTED backup's boot config (not the node's current one),
    # also as one flush+load transaction, so the unconfirmed rules are replaced
    # completely or not at all.
    if [[ -f "$conf" && ! -L "$conf" ]] && tx="$(mktemp)"; then
        if { echo "flush ruleset" && cat "$conf"; } > "$tx" && nft -f "$tx"; then
            rm -f "$tx"
            echo "  Boot config from the backup loaded"
            return 0
        fi
        rm -f "$tx"
    fi
    echo "  ERROR: no firewall could be restored" >&2
    return 1
}

clear_guard() {
    [[ $FROM_WATCHDOG -eq 1 ]] && return 0
    rm -f "${GUARD_DIR}/fw-guard"
}
# While restoring, an armed guard is marked so nothing can confirm the change
# being rolled back; a failed restore leaves it marked failed.
mark_guard() {
    [[ $FROM_WATCHDOG -eq 1 ]] && return 0
    [[ -f "${GUARD_DIR}/fw-guard" ]] && echo "state='$1'" >> "${GUARD_DIR}/fw-guard"
    return 0
}
# Called once the live rules are restored. The XDP port policies follow
# edged's firewall records, which a manual restore does not roll back; a stricter policy (RakNet) could then drop the
# restored forwards. Dry-run until the firewall is re-applied from edged.
xdp_dry_run() {
    [[ $FROM_WATCHDOG -eq 1 ]] && return 0
    [[ -x /usr/local/sbin/edgectl ]] || return 0
    if /usr/local/sbin/edgectl xdp config -pin "${EDGE_XDP_PIN:-/sys/fs/bpf/edge-protection}" -enforce false >/dev/null; then
        echo "XDP set to dry-run. Re-apply and confirm the firewall in the dashboard, then run 'systemctl restart edged' to restore the protection level."
    else
        echo "WARNING: could not set XDP to dry-run; restored forwards may still be dropped (edgectl xdp config -enforce false)" >&2
    fi
}
locked_restore() {
    lock_guard
    mark_guard manual-rolling-back
    if restore_firewall; then
        clear_guard
    else
        mark_guard manual-failed
        echo "ERROR: firewall restore incomplete; watchdog state 'failed' (run fw-guard.sh clear after repair)" >&2
        exit 1
    fi
}

if [[ $FIREWALL_ONLY -eq 1 ]]; then
    echo
    echo "[Emergency] Firewall only"
    locked_restore
    echo "Done."
    exit 0
fi

# ---------------------------------------------------------------------------
# Full rollback
# ---------------------------------------------------------------------------
# Validate before changing anything, so a backup that cannot restore the boot
# firewall never leaves files and services half rolled back.
boot_snapshot="${SRC}/etc/etc/nftables.conf"
if [[ -L "$boot_snapshot" ]] || { [[ -e /etc/nftables.conf ]] && [[ ! -f "$boot_snapshot" ]]; }; then
    echo "ERROR: backup contains no usable boot firewall (${boot_snapshot}); nothing changed." >&2
    exit 1
fi
if [[ -f "$boot_snapshot" ]] && ! nft -c -f "$boot_snapshot" >/dev/null 2>&1; then
    echo "ERROR: boot firewall in the backup is invalid (nft --check); nothing changed." >&2
    exit 1
fi
echo
echo "[1/4] Safety copy of the current state"
# Save the current state before overwriting so the rollback itself can be
# rolled back.
PRE="${BACKUP_ROOT}/pre-rollback-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$PRE"
chmod 700 "$PRE"
nft list ruleset > "${PRE}/nft-ruleset.nft" 2>/dev/null || true
for p in /etc/nftables.conf /etc/gate /etc/wireguard /etc/sysctl.d /etc/fail2ban /etc/edge-protection/caddy-sites.caddy /etc/edge-protection/caddy; do
    [[ -e "$p" ]] && cp -a --parents "$p" "$PRE/" 2>/dev/null || true
done
echo "  -> ${PRE}"

echo
echo "[2/4] Restoring configuration"
if [[ -d "${SRC}/etc/etc" ]]; then
    # cp -a --parents kept the full path structure under etc/, so the content
    # lives under etc/etc/.
    # Everything except nftables.conf: the boot firewall is only written by the
    # locked firewall restore below, never ahead of it.
    # /etc/edge-protection is in the backup since self-backups, but a rollback
    # restores only its Caddy files, as before; the rest is restored by hand.
    tar -C "${SRC}/etc/etc" --exclude=./nftables.conf --exclude=./edge-protection -cf - . | tar -C /etc -xpf -
    for p in caddy-sites.caddy caddy; do
        if [[ -e "${SRC}/etc/etc/edge-protection/$p" ]]; then
            mkdir -p /etc/edge-protection
            cp -a "${SRC}/etc/etc/edge-protection/$p" /etc/edge-protection/
        fi
    done
    # The web proxy sites did not exist at backup time: drop newer ones.
    if [[ ! -e "${SRC}/etc/etc/edge-protection/caddy-sites.caddy" ]]; then
        rm -f /etc/edge-protection/caddy-sites.caddy
    fi
    echo "  /etc restored"
fi
if [[ -d "${SRC}/etc/root/.ssh" ]]; then
    cp -a "${SRC}/etc/root/.ssh/." /root/.ssh/
    chmod 700 /root/.ssh
    chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true
    echo "  /root/.ssh restored"
fi

echo
echo "[3/4] Restoring systemd units"
shopt -s nullglob
for unit in "${SRC}"/systemd/*.service; do
    install -m 0644 "$unit" "/etc/systemd/system/$(basename "$unit")"
    echo "  $(basename "$unit")"
done
shopt -u nullglob
systemctl daemon-reload

echo
echo "[4/4] Reloading services"
locked_restore
flock -u 9 2>/dev/null || true
sysctl --system >/dev/null 2>&1 && echo "  sysctl reloaded"

for svc in gate edge-sentry edged caddy fail2ban; do
    if systemctl is-enabled --quiet "$svc" 2>/dev/null; then
        systemctl restart "$svc" && echo "  $svc restarted" \
            || echo "  WARNING: $svc could not be started" >&2
    fi
done

# Re-sync WireGuard in case the configuration changed.
if [[ -f /etc/wireguard/wg0.conf ]] && ip link show wg0 >/dev/null 2>&1; then
    wg syncconf wg0 <(wg-quick strip wg0) 2>/dev/null \
        && echo "  wg0 synchronized" \
        || echo "  WARNING: wg0 not synchronized" >&2
fi

echo
echo "Rollback complete."
echo "Previous state saved under: ${PRE}"
