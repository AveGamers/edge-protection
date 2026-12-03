#!/usr/bin/env bash
#
# edge-protection — firewall watchdog using the commit/confirm pattern.
#
# Protects against lockouts when changing firewall or XDP rules: a timer is
# armed before a risky change. If the confirmation does not arrive (typically
# because your own SSH connection died from the change), the firewall rolls
# back to the last backup automatically.
#
# Flow:
#   fw-guard.sh arm --timeout 300     # arm the timer, 5 minutes
#   <make the risky change>
#   <verify the connection still works>
#   fw-guard.sh confirm               # disarm the timer
#
# If 'confirm' is not called in time, 'check' (run by the systemd timer every
# 30 seconds) rolls the firewall back.
#
#   fw-guard.sh clear                 # after a failed rollback, once the
#                                     # firewall has been repaired by hand
#
set -euo pipefail

STATE_DIR="/run/edge-protection/fwguard"
GUARD_FILE="${STATE_DIR}/fw-guard"
ROLLBACK="/usr/local/sbin/rollback.sh"
BACKUP_ROOT="/var/backups/edge-protection"
DEFAULT_TIMEOUT=300

usage() {
    sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

need_root() {
    [[ $EUID -eq 0 ]] || { echo "ERROR: must run as root." >&2; exit 1; }
}

# Log visibly via journalctl so a triggered watchdog can be traced later; by
# definition it fires when nobody is watching.
notify() {
    local level="$1"; shift
    logger -t edge-fw-guard -p "daemon.${level}" -- "$*" 2>/dev/null || true
    echo "$*"
}

cmd_arm() {
    local timeout="${DEFAULT_TIMEOUT}" label="" pin_backup="" apply_id=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --timeout) timeout="$2"; shift 2 ;;
            --label)   label="$2";   shift 2 ;;
            --locked)  GUARD_LOCKED=1; shift ;;
            --backup)  pin_backup="$2"; shift 2 ;;
            --id)      apply_id="$2"; shift 2 ;;
            *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
    done

    [[ "$timeout" =~ ^[0-9]+$ ]] || { echo "ERROR: --timeout needs seconds." >&2; exit 1; }
    (( timeout >= 30 )) || { echo "ERROR: --timeout must be at least 30s." >&2; exit 1; }
    lock_state

    local deadline=$(( $(date +%s) + timeout ))
    # Pin the rollback target at the first arm. A re-arm keeps it, and a later
    # backup moving "latest" must not change what an expired guard restores.
    local backup=""
    if [[ -f "${GUARD_FILE}" ]] && grep -q "^state=" "${GUARD_FILE}"; then
        echo "A rollback is in progress or failed; not arming." >&2
        exit 5
    fi
    if [[ -f "${GUARD_FILE}" ]]; then
        backup="$(sed -n "s/^backup='\(.*\)'\$/\1/p" "${GUARD_FILE}")"
    fi
    [[ -n "$backup" ]] || backup="${pin_backup}"
    [[ -n "$backup" ]] || backup="$(readlink -f "${BACKUP_ROOT}/latest" 2>/dev/null || true)"
    backup="${backup//\'/}"
    # Values are evaluated via 'source' when read, hence single quotes and
    # escaping for embedded apostrophes.
    local q_label="${label:-unnamed}"
    q_label="${q_label//\'/\'\\\'\'}"
    cat > "${GUARD_FILE}" <<EOF
deadline=${deadline}
armed_at='$(date -u +%Y-%m-%dT%H:%M:%SZ)'
timeout=${timeout}
label='${q_label}'
armed_by='${SUDO_USER:-${USER:-root}}'
backup='${backup}'
apply_id='${apply_id//[^A-Za-z0-9]/}'
EOF
    chmod 600 "${GUARD_FILE}"

    notify notice "Watchdog armed (${timeout}s, '${label:-unnamed}'), expires $(date -d "@${deadline}" '+%H:%M:%S')"
    echo "Confirm with: fw-guard.sh confirm"
}

# lock_state serialises arm, confirm and check, so a confirm can never race a
# rollback that check has already started.
lock_state() {
    mkdir -p "${STATE_DIR}"
    chmod 700 "${STATE_DIR}"
    # --locked: the caller (edged) already holds the lock across backup, arm
    # and the live load, so a manual rollback cannot interleave with them.
    [[ "${GUARD_LOCKED:-0}" == "1" ]] && return 0
    exec 9>"${STATE_DIR}/.lock"
    flock 9
}

# confirm [--persist <applied-ruleset> <boot-config>]: with --persist the boot
# config is written under the same lock, after the guard is verified as live,
# so persisting and disarming can never interleave with a rollback.
cmd_confirm() {
    local src="" dst=""
    if [[ "${1:-}" == "--locked" ]]; then
        GUARD_LOCKED=1; shift   # the caller holds the lock (edged, mid-apply)
    fi
    local want_id=""
    if [[ "${1:-}" == "--id" ]]; then
        want_id="${2:?--id needs a value}"; shift 2
    fi
    if [[ "${1:-}" == "--persist" ]]; then
        src="${2:?--persist needs a source}" dst="${3:?--persist needs a target}"
    fi
    lock_state
    if [[ ! -f "${GUARD_FILE}" ]]; then
        echo "No watchdog armed (already confirmed or rolled back)." >&2
        return 3
    fi
    # shellcheck disable=SC1090
    source "${GUARD_FILE}"
    if (( $(date +%s) >= ${deadline:-0} )) || [[ "${state:-armed}" != "armed" ]]; then
        echo "Watchdog expired; the rollback takes precedence." >&2
        return 4
    fi
    # A confirm for a specific apply must find exactly that apply armed, not
    # a replacement guard someone armed in the meantime.
    if [[ -n "$want_id" && "${apply_id:-}" != "$want_id" ]]; then
        echo "The armed watchdog belongs to a different change." >&2
        return 6
    fi
    if [[ -n "$src" ]]; then
        # In place (same inode): edged sees the boot config via a bind mount.
        cat "$src" > "$dst" || { echo "Writing ${dst} failed; still armed." >&2; return 5; }
    fi
    rm -f "${GUARD_FILE}"
    notify notice "Watchdog confirmed and disarmed ('${label:-unnamed}')"
}

cmd_status() {
    if [[ ! -f "${GUARD_FILE}" ]]; then
        echo "Status   : disarmed"
        return 0
    fi
    # shellcheck disable=SC1090
    source "${GUARD_FILE}"
    local left=$(( deadline - $(date +%s) ))
    echo "Status   : ARMED"
    echo "Label    : ${label:-unnamed}"
    echo "Armed    : ${armed_at:-?} by ${armed_by:-?}"
    if (( left > 0 )); then
        echo "Left     : ${left}s"
    else
        echo "Left     : EXPIRED (rollback on the next check)"
    fi
}

# Called by the systemd timer. Must be cheap and do nothing in the normal case.
cmd_check() {
    [[ -f "${GUARD_FILE}" ]] || exit 0
    lock_state
    [[ -f "${GUARD_FILE}" ]] || exit 0

    # shellcheck disable=SC1090
    source "${GUARD_FILE}"
    local now; now=$(date +%s)
    (( now >= ${deadline:-0} )) || exit 0
    # The watchdog's own failed rollback is not retried every 30 seconds; it
    # needs an operator. A failed or interrupted OPERATOR restore (or an
    # interrupted watchdog run, seen here under the lock) still gets the
    # pinned backup.
    [[ "${state:-armed}" == "failed" ]] && exit 0

    notify err "Watchdog expired ('${label:-unnamed}', armed since ${armed_at:-?}) - rolling the firewall back"

    # The guard file stays until the rollback has finished, so nothing (edged,
    # a confirm) can mistake a rollback in progress for a settled firewall.
    echo "state='rolling-back'" >> "${GUARD_FILE}"

    if [[ -x "${ROLLBACK}" ]] && "${ROLLBACK}" --firewall-only --from-watchdog ${backup:+"$backup"}; then
        rm -f "${GUARD_FILE}"
        notify err "Firewall restored from backup"
    else
        echo "state='failed'" >> "${GUARD_FILE}"
        notify err "ROLLBACK FAILED - manual intervention required, then: fw-guard.sh clear"
        exit 1
    fi
}

# Operator acknowledgement after fixing a failed rollback by hand.
cmd_clear() {
    lock_state
    rm -f "${GUARD_FILE}"
    notify notice "Watchdog state cleared by operator"
}

case "${1:-}" in
    arm)     need_root; shift; cmd_arm "$@" ;;
    confirm) need_root; shift; cmd_confirm "$@" ;;
    status)  cmd_status ;;
    check)   need_root; cmd_check ;;
    clear)   need_root; cmd_clear ;;
    -h|--help|"") usage 0 ;;
    *) echo "Unknown command: $1" >&2; usage 1 ;;
esac
