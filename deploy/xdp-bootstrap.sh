#!/usr/bin/env bash
#
# edge-protection — load and configure the XDP filter.
#
# Called by edge-xdp.service at boot.
#
# Why this script exists: the pinned maps live in bpffs and are gone after a
# reboot. The filter then starts with an empty configuration, i.e. in dry-run
# with the limiters off. That is the safe behavior, but it means port policy and
# limits must be set again after every restart.
#
# edged later syncs the port policies from the service registry and restores
# the saved protection level; this file only bridges the time until then.
#
set -euo pipefail

CONF="${EDGE_XDP_CONF:-/etc/edge-protection/xdp.conf}"
EDGECTL="${EDGECTL:-/usr/local/sbin/edgectl}"
PIN="${EDGE_XDP_PIN:-/sys/fs/bpf/edge-protection}"

# Defaults if the config file is missing or omits values.
IFACE="eth0"
MODE=""                 # empty = native with fallback
SYN_RATE=0
SYN_BURST=0
UDP_RATE=0
UDP_BURST=0
SAMPLE_EVERY=0
SAMPLE_PASSES="false"
DROP_UNLISTED="false"
# Lines of the form "PORT/PROTO FLAG[,FLAG...]"
PORTS=()

if [[ -f "$CONF" ]]; then
    # shellcheck disable=SC1090
    source "$CONF"
else
    echo "Note: $CONF missing, using defaults (dry-run, no limiters)." >&2
fi

# Port policies from the config only bridge a node whose firewall edged has
# never applied. Once it has, edged restores the policies from its records;
# writing possibly stale entries here would overwrite them.
STATE_DIR="${EDGE_STATE_DIR:-/var/lib/edge-protection}"
if [[ -e "$STATE_DIR/firewall-active.json" ]]; then
    echo "Port policies are managed by edged; skipping PORTS from $CONF"
    PORTS=()
fi

# Validate everything before touching the live filter, so a typo cannot leave
# it half reconfigured.
for var in SYN_RATE SYN_BURST UDP_RATE UDP_BURST SAMPLE_EVERY; do
    if ! [[ "${!var}" =~ ^(0|[1-9][0-9]{0,9})$ ]] || (( ${!var} > 4294967295 )); then
        echo "ERROR: $var='${!var}' in $CONF is not a decimal number from 0 to 4294967295" >&2
        exit 1
    fi
done
for var in SAMPLE_PASSES DROP_UNLISTED; do
    [[ "${!var}" == true || "${!var}" == false ]] || { echo "ERROR: $var='${!var}' in $CONF must be true or false" >&2; exit 1; }
done
for entry in "${PORTS[@]:-}"; do
    [[ -z "$entry" ]] && continue
    read -r portproto flags <<<"$entry"
    if ! [[ "$portproto" =~ ^([1-9][0-9]{0,4})/(tcp|udp)$ ]] || (( BASH_REMATCH[1] > 65535 )); then
        echo "ERROR: port entry '$entry' in $CONF is not PORT/tcp or PORT/udp with PORT 1-65535" >&2
        exit 1
    fi
done

echo "Loading XDP filter on ${IFACE}"
load_args=(-i "$IFACE")
[[ -n "$MODE" ]] && load_args+=(-mode "$MODE")
"$EDGECTL" xdp load "${load_args[@]}"
# A warm restart reuses the pinned config, possibly enforcing. Drop to dry-run
# before the (possibly stale) port policies below are written.
"$EDGECTL" xdp config -enforce false

# The pinned maps belong to root. edge-sentry runs as its own user and must read
# them, otherwise: "permission denied", no XDP metrics (empty Grafana panels)
# and no kernel-level blocking from the sentry. Hence group edge-sentry plus
# group permissions on the pin directory and maps.
if getent group edge-sentry >/dev/null 2>&1; then
    # Traverse permission on the bpffs mount, otherwise edge-sentry cannot reach
    # the subdirectory at all (o+x = traverse, not list).
    chmod o+x "$(dirname "$PIN")" 2>/dev/null || true
    # Do not swallow silently: if chgrp fails (CAP_CHOWN missing in the unit),
    # the sentry runs without XDP, and that should show up in the journal.
    chgrp -R edge-sentry "$PIN" \
        || echo "WARNING: chgrp on ${PIN} failed - edge-sentry gets no XDP access" >&2
    chmod 0750 "$PIN" 2>/dev/null || true
    # 0660: the sentry opens the maps read-write (it pushes suspicious addresses
    # into the blocklist itself), so the group permission must include write.
    find "$PIN" -maxdepth 1 -type f -exec chmod 0660 {} + 2>/dev/null || true
fi


# Set the port policy. Clearing first would be wrong here: a failure in the
# middle of the rebuild would leave ports unprotected.
for entry in "${PORTS[@]:-}"; do
    [[ -z "$entry" ]] && continue
    read -r portproto flags <<<"$entry"
    args=(-set "$portproto")
    IFS=',' read -ra flaglist <<<"${flags:-}"
    for f in "${flaglist[@]}"; do
        case "$f" in
            raknet)   args+=(-raknet)   ;;
            syn-rate) args+=(-syn-rate) ;;
            udp-rate) args+=(-udp-rate) ;;
            "")       ;;
            *) echo "WARNING: unknown port flag '$f' for $portproto" >&2 ;;
        esac
    done
    "$EDGECTL" xdp ports "${args[@]}"
done

# Limits last, once the port policy is in place. The filter always boots in
# dry-run: the port policies here may be stale, and edged restores the saved
# protection level only after syncing them from the registry.
"$EDGECTL" xdp config \
    -syn-rate "$SYN_RATE" -syn-burst "$SYN_BURST" \
    -udp-rate "$UDP_RATE" -udp-burst "$UDP_BURST" \
    -sample-every "$SAMPLE_EVERY" \
    -sample-passes "$SAMPLE_PASSES" \
    -drop-unlisted "$DROP_UNLISTED" \
    -enforce false
