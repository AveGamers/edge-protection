#!/usr/bin/env bash
#
# edge-protection bootstrap installer
#
#   curl -fsSLo install.sh https://raw.githubusercontent.com/AveGamers/edge-protection/main/install.sh && sudo bash install.sh
#
# Downloads a release, verifies its checksum, unpacks it to
# /opt/edge-protection/releases and runs the versioned node installer
# (deploy/install-node.sh). Safe to re-run: it installs/repairs the chosen version.
# It asks nothing: at the end it prints the dashboard address and a one-time
# admin password, and everything else is set up in the dashboard.
#
# Optional environment:
#   EDGE_VERSION               release tag (default: latest)
#   EDGE_DOMAIN                dashboard hostname, taken over by the dashboard
#   EDGE_TLS_MODE              acme (default) | internal, for EDGE_DOMAIN
#   EDGE_ACME_EMAIL            ACME contact
#   EDGE_ENABLE_OBSERVABILITY  y|n (default y)
#   EDGE_ENABLE_PROTECTION     y|n (default y)
#   EDGE_ADMIN_USER            first admin account (default admin)
#   EDGE_RELEASE_SOURCE        github (default) | gitlab
#   EDGE_GITHUB_REPO           default AveGamers/edge-protection (GITHUB_TOKEN optional)
#   EDGE_GITLAB_URL, EDGE_PROJECT_ID, EDGE_DEPLOY_TOKEN   required for gitlab
#   EDGE_STAGE_ROOT            release directory (default /opt/edge-protection/releases)

set -Eeuo pipefail
# The caller's umask must not decide file modes: services run as their own users.
umask 022

PKG=edge-protection

say()  { printf '\n\033[1;36m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m+\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33m!\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# Tokens go to curl through a 0600 header file, never as arguments, so they do
# not show up in process listings. A GitHub token is only sent to the API:
# release downloads redirect to another host.
resolve_source() {
  SOURCE="${EDGE_RELEASE_SOURCE:-github}"
  API_AUTH=(); DL_AUTH=()
  local hdr="${TMPD}/auth-header"
  case "$SOURCE" in
    github)
      REPO="${EDGE_GITHUB_REPO:-AveGamers/edge-protection}"
      if [ -n "${GITHUB_TOKEN:-}" ]; then
        (umask 077; printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN" > "$hdr")
        API_AUTH=(--header "@${hdr}")
      fi
      ;;
    gitlab)
      [ -n "${EDGE_GITLAB_URL:-}" ] && [ -n "${EDGE_PROJECT_ID:-}" ] && [ -n "${EDGE_DEPLOY_TOKEN:-}" ] ||
        die "EDGE_RELEASE_SOURCE=gitlab needs EDGE_GITLAB_URL, EDGE_PROJECT_ID and EDGE_DEPLOY_TOKEN."
      REG="${EDGE_GITLAB_URL%/}/api/v4/projects/${EDGE_PROJECT_ID}/packages/generic/${PKG}"
      case "$EDGE_DEPLOY_TOKEN" in
        glpat-*|glptt-*) (umask 077; printf 'PRIVATE-TOKEN: %s\n' "$EDGE_DEPLOY_TOKEN" > "$hdr") ;;
        *)               (umask 077; printf 'Deploy-Token: %s\n' "$EDGE_DEPLOY_TOKEN" > "$hdr") ;;
      esac
      API_AUTH=(--header "@${hdr}"); DL_AUTH=("${API_AUTH[@]}")
      ;;
    *) die "EDGE_RELEASE_SOURCE must be github or gitlab (got '${SOURCE}')." ;;
  esac
}

latest_version() {
  local out=""
  if [ "$SOURCE" = github ]; then
    # releases/latest ignores pre-releases; while there is no stable release
    # the newest release of any kind is the latest.
    local code
    code=$(curl -sSL -o "${TMPD}/latest.json" -w '%{http_code}' "${API_AUTH[@]}" "https://api.github.com/repos/${REPO}/releases/latest") || code=000
    # Only "no stable release" (404) falls back to the list of all releases.
    if [ "$code" = 404 ]; then
      out=$(curl -fsSL "${API_AUTH[@]}" "https://api.github.com/repos/${REPO}/releases?per_page=10") ||
        { warn "GitHub API request failed (rate limit?). Set EDGE_VERSION=vX.Y.Z to skip the lookup."; return 1; }
    elif [ "$code" = 200 ]; then
      out=$(cat "${TMPD}/latest.json")
    else
      warn "GitHub API request failed (HTTP ${code}; rate limit?). Set EDGE_VERSION=vX.Y.Z to skip the lookup."
      return 1
    fi
    if command -v jq >/dev/null 2>&1; then
      out=$(printf '%s' "$out" | jq -r 'if type == "array" then ([.[] | select(.draft | not)][0].tag_name) else .tag_name end // empty')
    else
      out=$(grep -m1 '"tag_name"' <<<"$out" | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')
    fi
  else
    out=$(curl -fsSL "${API_AUTH[@]}" "${REG}/latest/version.txt" 2>/dev/null) || return 1
  fi
  printf '%s' "$out" | tr -d ' \t\r\n'
}

asset_base() { # VERSION
  if [ "$SOURCE" = github ]; then echo "https://github.com/${REPO}/releases/download/$1"
  else echo "${REG}/$1"; fi
}

preflight() {
  say "Preflight"
  [ "$(id -u)" = 0 ] || [ "${EDGE_ALLOW_NONROOT:-}" = 1 ] || die "Must run as root (sudo bash install.sh)."
  [ "$(uname -s)" = Linux ] || die "Linux only."
  [ "$(uname -m)" = x86_64 ] || die "x86_64 only (got $(uname -m))."
  command -v apt-get >/dev/null 2>&1 || die "apt-get not found: Debian/Ubuntu is required."
  command -v systemctl >/dev/null 2>&1 || die "systemd is required."
  command -v curl >/dev/null 2>&1 || die "curl is required."
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required."
  [ -e /sys/kernel/btf/vmlinux ] || warn "No /sys/kernel/btf/vmlinux: the XDP/eBPF filter may not load on this kernel."
  ok "root, Linux x86_64, apt, systemd"
}

configure() {
  EDGE_TLS_MODE="${EDGE_TLS_MODE:-acme}"
  case "$EDGE_TLS_MODE" in
    acme|internal|http) ;;
    *) die "EDGE_TLS_MODE must be acme or internal (got '${EDGE_TLS_MODE}')." ;;
  esac
  if [ -n "${EDGE_DOMAIN:-}" ]; then
    [[ "$EDGE_DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$ ]] ||
      die "EDGE_DOMAIN '${EDGE_DOMAIN}' is not a valid hostname."
  fi
  if [ -n "${EDGE_ACME_EMAIL:-}" ]; then
    [[ "$EDGE_ACME_EMAIL" == ?*@?* ]] || die "EDGE_ACME_EMAIL must contain '@'."
  fi
  EDGE_ENABLE_OBSERVABILITY="${EDGE_ENABLE_OBSERVABILITY:-y}"
  EDGE_ENABLE_PROTECTION="${EDGE_ENABLE_PROTECTION:-y}"
  EDGE_ADMIN_USER="${EDGE_ADMIN_USER:-admin}"
  [[ "$EDGE_ADMIN_USER" =~ ^[A-Za-z0-9._-]+$ ]] || die "EDGE_ADMIN_USER '${EDGE_ADMIN_USER}' has invalid characters."
}

# verify_checksum TARBALL SUMFILE: exactly one record, for exactly this archive.
verify_checksum() {
  local tarball="$1" sumfile="$2" lines sum name
  mapfile -t lines < "$sumfile"
  [ "${#lines[@]}" -eq 1 ] && read -r sum name <<<"${lines[0]}" &&
    [ "$name" = "$(basename "$tarball")" ] && [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || die "Malformed checksum file."
  echo "${sum}  ${tarball}" | sha256sum -c --quiet - >/dev/null 2>&1 ||
    die "Checksum mismatch, aborting before anything is unpacked."
}

# download VERSION: verifies and unpacks into the temp dir; sets RELEASE_DIR to
# that staged copy. Nothing under the release root changes until publish.
download() {
  local ver="$1" base tar
  tar="${PKG}-${ver}.tar.gz"
  base=$(asset_base "$ver")
  say "Downloading ${PKG} ${ver}"
  curl -fSL --progress-bar "${DL_AUTH[@]}" -o "${TMPD}/${tar}" "${base}/${tar}" || die "Download failed: ${base}/${tar}"
  curl -fsSL "${DL_AUTH[@]}" -o "${TMPD}/${tar}.sha256" "${base}/${tar}.sha256" || die "Checksum download failed."
  verify_checksum "${TMPD}/${tar}" "${TMPD}/${tar}.sha256"
  ok "Checksum verified"
  mkdir -p "${TMPD}/x"
  tar xzf "${TMPD}/${tar}" -C "${TMPD}/x"
  RELEASE_DIR="${TMPD}/x/${PKG}-${ver}"
  [ -f "${RELEASE_DIR}/deploy/install-node.sh" ] || die "Unpacked release looks wrong: deploy/install-node.sh missing."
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

main() {
  TMPD=$(mktemp -d)
  trap 'rm -rf "$TMPD"' EXIT
  # EDGE_STAGE_ROOT is for tests; edge-update always uses the default.
  STAGE_ROOT=$(realpath -m "${EDGE_STAGE_ROOT:-/opt/edge-protection/releases}")
  resolve_source
  preflight
  configure

  VERSION="${EDGE_VERSION:-}"
  [ "$VERSION" = latest ] && VERSION=""
  if [ -z "$VERSION" ]; then
    say "Looking up the latest release"
    VERSION=$(latest_version) || true
    [ -n "$VERSION" ] || die "Cannot determine the latest version. Set EDGE_VERSION=vX.Y.Z."
  fi
  [[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "Invalid version '${VERSION}'."

  download "$VERSION"

  say "Running the node installer"
  local node_installer="${RELEASE_DIR}/deploy/install-node.sh"
  EDGE_VERSION="$VERSION" RELEASE_DIR="$RELEASE_DIR" \
  EDGE_RELEASE_SOURCE="$SOURCE" EDGE_GITHUB_REPO="${REPO:-${EDGE_GITHUB_REPO:-AveGamers/edge-protection}}" \
  EDGE_GITLAB_URL="${EDGE_GITLAB_URL:-}" EDGE_PROJECT_ID="${EDGE_PROJECT_ID:-}" \
  EDGE_DEPLOY_TOKEN="${EDGE_DEPLOY_TOKEN:-}" EDGE_DEPLOY_TOKEN_USER="${EDGE_DEPLOY_TOKEN_USER:-}" \
  EDGE_TLS_MODE="$EDGE_TLS_MODE" EDGE_DOMAIN="${EDGE_DOMAIN:-}" EDGE_ACME_EMAIL="${EDGE_ACME_EMAIL:-}" \
  EDGE_ENABLE_OBSERVABILITY="$EDGE_ENABLE_OBSERVABILITY" EDGE_ENABLE_PROTECTION="$EDGE_ENABLE_PROTECTION" \
  EDGE_ADMIN_USER="$EDGE_ADMIN_USER" \
    bash "$node_installer"
  # Recorded as current only once the node installer succeeded, so a partial
  # install is never mistaken for the installed version by edge-update.
  publish "$RELEASE_DIR" "$VERSION" || die "Installed, but recording the release under ${STAGE_ROOT} failed."
  ok "Installed ${PKG} ${VERSION}"
}

main "$@"
