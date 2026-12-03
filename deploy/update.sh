#!/usr/bin/env bash
#
# edge-protection — update (installed as /usr/local/sbin/edge-update)
#
#   edge-update            # update to the latest version
#   edge-update v0.2.0     # update to a specific version
#   edge-update --force    # reinstall even if already current
#   edge-update --check    # print "<current> <latest>" and exit (used by the web UI)
#
# Downloads the target version from the release source recorded in install.env
# (GitHub releases by default, or a GitLab package registry), verifies the
# checksum, applies it through the versioned node installer and then checks health. If the health check fails, it rolls back to
# the previous release automatically.

set -Eeuo pipefail
# The caller's umask must not decide file modes: services run as their own users.
umask 022

ENV_FILE="${EDGE_ENV_FILE:-/etc/edge-protection/install.env}"
STAGE_ROOT=$(realpath -m "${EDGE_STAGE_ROOT:-/opt/edge-protection/releases}") # override: tests only
PKG=edge-protection

say()  { printf '\n\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m+\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m!\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || [ "${EDGE_ALLOW_NONROOT:-}" = 1 ] || die "Must run as root."
[ -r "$ENV_FILE" ] || die "${ENV_FILE} missing: this node was not set up by the installer."
# shellcheck disable=SC1090
. "$ENV_FILE"
# Old install.env files only carry the GitLab variables: treat them as gitlab.
if [ -z "${EDGE_RELEASE_SOURCE:-}" ]; then
  if [ -n "${EDGE_GITLAB_URL:-}" ]; then EDGE_RELEASE_SOURCE=gitlab; else EDGE_RELEASE_SOURCE=github; fi
fi
EDGE_GITHUB_REPO="${EDGE_GITHUB_REPO:-AveGamers/edge-protection}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Tokens reach curl through a 0600 header file, never as arguments. A GitHub
# token is only sent to the API: release downloads redirect to another host.
hdr="${work}/auth-header"
API_AUTH=(); DL_AUTH=()
case "$EDGE_RELEASE_SOURCE" in
  github)
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      (umask 077; printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN" > "$hdr")
      API_AUTH=(--header "@${hdr}")
    fi
    LATEST_URL="https://api.github.com/repos/${EDGE_GITHUB_REPO}/releases/latest"
    # releases/latest ignores pre-releases; while there is no stable release
    # the newest release of any kind is the latest.
    LIST_URL="https://api.github.com/repos/${EDGE_GITHUB_REPO}/releases?per_page=10"
    asset_base() { echo "https://github.com/${EDGE_GITHUB_REPO}/releases/download/$1"; }
    ;;
  gitlab)
    [ -n "${EDGE_GITLAB_URL:-}" ] && [ -n "${EDGE_PROJECT_ID:-}" ] && [ -n "${EDGE_DEPLOY_TOKEN:-}" ] ||
      die "gitlab source needs EDGE_GITLAB_URL, EDGE_PROJECT_ID and EDGE_DEPLOY_TOKEN in ${ENV_FILE}."
    REG="${EDGE_GITLAB_URL%/}/api/v4/projects/${EDGE_PROJECT_ID}/packages/generic/${PKG}"
    LATEST_URL="${REG}/latest/version.txt"
    asset_base() { echo "${REG}/$1"; }
    case "$EDGE_DEPLOY_TOKEN" in
      glpat-*|glptt-*) (umask 077; printf 'PRIVATE-TOKEN: %s\n' "$EDGE_DEPLOY_TOKEN" > "$hdr") ;;
      *)               (umask 077; printf 'Deploy-Token: %s\n' "$EDGE_DEPLOY_TOKEN" > "$hdr") ;;
    esac
    API_AUTH=(--header "@${hdr}"); DL_AUTH=("${API_AUTH[@]}")
    ;;
  *) die "EDGE_RELEASE_SOURCE must be github or gitlab (got '${EDGE_RELEASE_SOURCE}')." ;;
esac

latest_version() {
  local out code
  code=$(curl -sSL -o "${work}/latest.json" -w '%{http_code}' --connect-timeout 20 --max-time 60 "${API_AUTH[@]}" "$LATEST_URL") || code=000
  # Only "no stable release" (404) falls back to the list; any other failure
  # must not quietly pick a pre-release over an existing stable one.
  if [ "$code" = 404 ] && [ -n "${LIST_URL:-}" ]; then
    out=$(curl -fsSL --connect-timeout 20 --max-time 60 "${API_AUTH[@]}" "$LIST_URL") ||
      { warn "Release lookup failed (rate limit?). Pass the version as an argument."; return 1; }
  elif [ "$code" = 200 ]; then
    out=$(cat "${work}/latest.json")
  else
    warn "Release lookup failed (HTTP ${code}; rate limit?). Pass the version as an argument."
    return 1
  fi
  if [ "$EDGE_RELEASE_SOURCE" = github ]; then
    if command -v jq >/dev/null 2>&1; then
      out=$(printf '%s' "$out" | jq -r 'if type == "array" then ([.[] | select(.draft | not)][0].tag_name) else .tag_name end // empty')
    else
      out=$(grep -m1 '"tag_name"' <<<"$out" | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')
    fi
  fi
  printf '%s' "$out" | tr -d ' \t\r\n'
}

# ver_lt A B: true if release A is older than B. v1.2.3 ranks above v1.2.3-rc1.
ver_lt() {
  local a=${1#v} b=${2#v}
  local ab=${a%%-*} bb=${b%%-*} as="" bs=""
  [ "$ab" != "$a" ] && as=${a#*-}
  [ "$bb" != "$b" ] && bs=${b#*-}
  if [ "$ab" != "$bb" ]; then
    [ "$(printf '%s\n%s\n' "$ab" "$bb" | sort -V | head -1)" = "$ab" ]
    return
  fi
  [ "$as" = "$bs" ] && return 1
  [ -z "$as" ] && return 1
  [ -z "$bs" ] && return 0
  [ "$(printf '%s\n%s\n' "$as" "$bs" | sort -V | head -1)" = "$as" ]
}

FORCE=0; TARGET=""; CHECK=0
for a in "$@"; do case "$a" in --force) FORCE=1 ;; --check) CHECK=1 ;; -*) : ;; *) TARGET="$a" ;; esac; done

LOOKED_UP=0
if [ -z "$TARGET" ]; then
  LOOKED_UP=1
  TARGET=$(latest_version) || true
  [ -n "$TARGET" ] || die "Cannot determine the target version. Pass the version as an argument."
fi
[[ "$TARGET" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "Invalid version '${TARGET}'."

CURRENT=""
[ -f "${STAGE_ROOT}/current/VERSION" ] && CURRENT=$(tr -d ' \t\r\n' < "${STAGE_ROOT}/current/VERSION")
# The running build is the truth (the dashboard compares against it too); the
# release record can be stale after a manual install.
RUNNING=$(curl -fsS --max-time 3 http://127.0.0.1:8080/api/version 2>/dev/null | sed -n 's/.*"version":"\([^"]*\)".*/\1/p') || true
[[ "$RUNNING" =~ ^v[0-9][A-Za-z0-9._-]*$ ]] && CURRENT=$RUNNING
if [ "$CHECK" = 1 ]; then
  printf '%s %s\n' "${CURRENT:--}" "$TARGET"
  exit 0
fi
# One update at a time, whether started from the dashboard or over SSH.
exec 7>/run/edge-update.lock
flock -n 7 || die "Another update is already running."
if [ "$TARGET" = "$CURRENT" ] && [ "$FORCE" = 0 ]; then
  ok "Already on ${TARGET}, nothing to do (--force reinstalls)."
  exit 0
fi
# Never downgrade by accident: only an explicit version may go backwards.
if [ "$LOOKED_UP" = 1 ] && [ -n "$CURRENT" ] && ver_lt "$TARGET" "$CURRENT"; then
  ok "${CURRENT} is newer than the latest release ${TARGET}, nothing to do."
  exit 0
fi

run_installer() { # RELEASE_DIR VERSION
  EDGE_VERSION="$2" \
  EDGE_DOMAIN="${EDGE_DOMAIN:-}" EDGE_ACME_EMAIL="${EDGE_ACME_EMAIL:-}" \
  EDGE_TLS_MODE="${EDGE_TLS_MODE:-acme}" \
  EDGE_ENABLE_OBSERVABILITY="${EDGE_ENABLE_OBSERVABILITY:-y}" \
  EDGE_ENABLE_PROTECTION="${EDGE_ENABLE_PROTECTION:-y}" \
  EDGE_ADMIN_USER="${EDGE_ADMIN_USER:-admin}" \
  GATE_VERSION="${GATE_VERSION:-}" \
  EDGE_RELEASE_SOURCE="$EDGE_RELEASE_SOURCE" EDGE_GITHUB_REPO="$EDGE_GITHUB_REPO" \
  EDGE_GITLAB_URL="${EDGE_GITLAB_URL:-}" EDGE_PROJECT_ID="${EDGE_PROJECT_ID:-}" \
  EDGE_DEPLOY_TOKEN="${EDGE_DEPLOY_TOKEN:-}" EDGE_DEPLOY_TOKEN_USER="${EDGE_DEPLOY_TOKEN_USER:-}" \
  RELEASE_DIR="$1" bash "$1/deploy/install-node.sh"
}

# publish SRC VERSION: copies an installed release into its own directory and
# atomically points current at it. The '@' suffix cannot occur in a tag, so a
# release directory never collides with another tag's. Keeps the new and the
# previous release, removes older ones.
publish() {
  local src="$1" ver="$2" prev="" dir tmp
  [ -L "${STAGE_ROOT}/current" ] && prev=$(readlink -f "${STAGE_ROOT}/current")
  mkdir -p "$STAGE_ROOT"
  dir="${STAGE_ROOT}/${PKG}-${ver}@$(date -u +%Y%m%dT%H%M%SZ)-$$"
  tmp=$(mktemp -d "${STAGE_ROOT}/.publish.XXXXXX") || return 1
  cp -a "$src" "${tmp}/r" && mv "${tmp}/r" "$dir" || { rm -rf "$tmp"; return 1; }
  ln -sfn "$dir" "${tmp}/current" && mv -T "${tmp}/current" "${STAGE_ROOT}/current" || { rm -rf "$tmp"; return 1; }
  rm -rf "$tmp"
  local d
  for d in "${STAGE_ROOT}/${PKG}-"*; do
    [ -d "$d" ] || continue
    [ "$(readlink -f "$d")" = "$(readlink -f "$dir")" ] && continue
    [ -n "$prev" ] && [ "$(readlink -f "$d")" = "$prev" ] && continue
    rm -rf "$d"
  done
  return 0
}

healthcheck() {
  sleep 3
  systemctl is-active --quiet edged || return 1
  curl -fsS -o /dev/null "http://127.0.0.1:8080/api/health" || return 1
  # The data path too: a crash-looping gate or sentry drops every Java player.
  # Only units that ran before the update count, so a node that was already
  # broken can still take the release that fixes it.
  local u
  for u in $DATA_PATH_UNITS; do
    systemctl is-active --quiet "$u" || { warn "$u is not running"; return 1; }
  done
  return 0
}

say "Update ${CURRENT:-?} -> ${TARGET}"
base=$(asset_base "$TARGET")
tar="${PKG}-${TARGET}.tar.gz"
# A stalled server must not keep the update unit alive forever: give up below 1 KiB/s for a minute.
CURL_LIMITS=(--connect-timeout 20 --speed-limit 1024 --speed-time 60)
curl -fSL --progress-bar "${CURL_LIMITS[@]}" "${DL_AUTH[@]}" -o "${work}/${tar}" "${base}/${tar}" || die "Download failed."
curl -fsSL "${CURL_LIMITS[@]}" "${DL_AUTH[@]}" -o "${work}/${tar}.sha256" "${base}/${tar}.sha256" || die "Checksum download failed."
# Exactly one record, for exactly this archive.
mapfile -t sumlines < "${work}/${tar}.sha256"
[ "${#sumlines[@]}" -eq 1 ] && read -r sum name <<<"${sumlines[0]}" &&
  [ "$name" = "$tar" ] && [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || die "Malformed checksum file."
echo "${sum}  ${work}/${tar}" | sha256sum -c --quiet - >/dev/null 2>&1 || die "Checksum mismatch, aborting."
ok "Checksum verified"
mkdir -p "${work}/x"
tar xzf "${work}/${tar}" -C "${work}/x"
STAGED="${work}/x/${PKG}-${TARGET}"
[ -f "${STAGED}/deploy/install-node.sh" ] || die "Unpacked release looks wrong: deploy/install-node.sh missing."
# A release can require a minimum installed version; older nodes go through
# that version first, so every migration step runs in order.
if [ -f "${STAGED}/deploy/min-upgrade-from" ] && [ -n "$CURRENT" ] && [ "$FORCE" = 0 ]; then
  MIN=$(tr -d ' \t\r\n' < "${STAGED}/deploy/min-upgrade-from")
  if [ -n "$MIN" ] && ver_lt "$CURRENT" "$MIN"; then
    die "${TARGET} cannot be installed over ${CURRENT}. Update to ${MIN} first: edge-update ${MIN}, then edge-update ${TARGET}."
  fi
fi
DATA_PATH_UNITS=""
for u in gate edge-sentry; do
  systemctl is-active --quiet "$u" && DATA_PATH_UNITS="$DATA_PATH_UNITS $u"
done
PREV_DIR=""
[ -L "${STAGE_ROOT}/current" ] && PREV_DIR=$(readlink -f "${STAGE_ROOT}/current")

# The verified copy is installed from the temp dir; the release root and the
# current symlink change only once it is installed, healthy and published.
if run_installer "$STAGED" "$TARGET" && healthcheck && publish "$STAGED" "$TARGET"; then
  ok "Update to ${TARGET} succeeded and is healthy."
  exit 0
fi

warn "Health check failed after update, rolling back."
if [ -n "$PREV_DIR" ] && [ -d "$PREV_DIR" ]; then
  # Older installers only start edge-xdp if it is inactive, so the attached
  # program is swapped back explicitly. Older XDP units do not restart edged,
  # which restores the saved protection level, so that comes last.
  if run_installer "$PREV_DIR" "${CURRENT:-previous}"; then
    systemctl reload-or-restart edge-xdp.service || warn "edge-xdp did not reload after rollback (XDP unavailable?)."
    if systemctl restart edged.service && healthcheck; then
      die "Update failed, but rollback to ${CURRENT:-predecessor} succeeded."
    fi
  fi
  die "Update AND rollback unhealthy: manual intervention required (journalctl -u edged -u gate -u edge-sentry)."
fi
die "Update failed and no previous release is available for rollback."
