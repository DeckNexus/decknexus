#!/usr/bin/env bash
# ==============================================================================
# DeckNexus install hook — fetch, verify, and install the release tarball.
#
# Usage:
#   sudo ./install-decknexus.sh [--version vX.Y.Z] [--tarball PATH]
#                               [--prefix /opt/decknexus] [--no-enable]
#                               [--require-cosign]
#
# This is the appliance/plugin install path: the Axonwall plugin compiler
# only emits config (env file, Caddy vhost, nft rule); something must put
# the portal bundle at /opt/decknexus or decknexus.service points at a
# nonexistent server.js. Run this (from a checkout, or unpacked from a
# release tarball with --tarball) instead of hand-copying files.
#
# Steps: Node >= 22 check (fail loudly) -> download tarball + SHA256SUMS
# (+ cosign bundle) -> verify checksum (and signature when cosign is
# present; --require-cosign makes it mandatory) -> create service user
# and dirs -> unpack to a staging dir, verify server.js, swap into
# place keeping the previous tree as <prefix>.old.<timestamp> ->
# env file (created from .env.example only if absent) -> install and
# enable the systemd unit -> health check.
# ==============================================================================
set -euo pipefail

REPO="DeckNexus/decknexus"
VERSION=""
TARBALL=""
PREFIX="/opt/decknexus"
ENABLE=true
REQUIRE_COSIGN=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --tarball) TARBALL="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --no-enable) ENABLE=false; shift ;;
    --require-cosign) REQUIRE_COSIGN=true; shift ;;
    -h|--help)
      echo "Usage: $0 [--version vX.Y.Z] [--tarball PATH] [--prefix /opt/decknexus] [--no-enable] [--require-cosign]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

die() { echo "install-decknexus: error: $*" >&2; exit 1; }
log() { echo "install-decknexus: $*"; }

if [[ "${EUID}" -ne 0 && "${DECKNEXUS_INSTALL_ALLOW_NONROOT:-}" != "1" ]]; then
  die "must run as root (sudo $0 ...); set DECKNEXUS_INSTALL_ALLOW_NONROOT=1 only for staging tests"
fi

# Node >= 22 is a hard requirement; the distro `nodejs` package the
# plugin installs is unpinned, so check the actual runtime here.
command -v node >/dev/null 2>&1 || die "node not found; install Node.js 22 (see deploy/INSTALL.md)"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if [[ "${NODE_MAJOR}" -lt 22 ]]; then
  die "Node.js >= 22 required, found $(node --version); upgrade Node before installing DeckNexus"
fi
log "Node $(node --version) OK"

case "$(uname -m)" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "unsupported architecture $(uname -m) (release tarballs: amd64, arm64)" ;;
esac

WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT

if [[ -z "${TARBALL}" ]]; then
  if [[ -z "${VERSION}" ]]; then
    # Resolve latest release tag via the GitHub API redirect target.
    VERSION="$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
      "https://github.com/${REPO}/releases/latest" | sed 's#.*/tag/##')"
    [[ "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "could not resolve latest release version"
  fi
  [[ "${VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must look like vX.Y.Z"
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
  TARBALL_NAME="decknexus-${VERSION}-linux-${ARCH}.tar.gz"
  log "downloading ${TARBALL_NAME} (${VERSION})"
  curl -fsSL -o "${WORKDIR}/${TARBALL_NAME}" "${BASE}/${TARBALL_NAME}"
  curl -fsSL -o "${WORKDIR}/SHA256SUMS" "${BASE}/SHA256SUMS"
  curl -fsSL -o "${WORKDIR}/${TARBALL_NAME}.bundle" "${BASE}/${TARBALL_NAME}.bundle" || true
  TARBALL="${WORKDIR}/${TARBALL_NAME}"

  log "verifying SHA256"
  (cd "${WORKDIR}" && grep -F "${TARBALL_NAME}" SHA256SUMS | sha256sum -c -) \
    || die "SHA256 verification failed for ${TARBALL_NAME}; refusing to install"

  if command -v cosign >/dev/null 2>&1 && [[ -f "${TARBALL}.bundle" ]]; then
    log "verifying cosign signature (keyless)"
    cosign verify-blob \
      --bundle "${TARBALL}.bundle" \
      --certificate-identity-regexp "https://github.com/${REPO}/.*" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "${TARBALL}" || die "cosign verification failed; refusing to install"
  elif [[ "${REQUIRE_COSIGN}" == "true" ]]; then
    die "--require-cosign set but cosign or the .bundle file is unavailable"
  else
    log "WARNING: cosign not available; relying on SHA256SUMS from the same release channel"
  fi
else
  [[ -f "${TARBALL}" ]] || die "tarball not found: ${TARBALL}"
  log "using local tarball ${TARBALL} (checksum verification is the caller's job for --tarball)"
fi

# Service account and directories.
if ! id decknexus >/dev/null 2>&1; then
  log "creating decknexus system user"
  useradd --system --home /var/lib/decknexus --shell /usr/sbin/nologin decknexus
fi
mkdir -p /etc/axonwall/decknexus /var/lib/decknexus
chown decknexus:decknexus /var/lib/decknexus
chmod 0700 /var/lib/decknexus

# Unpack to staging, verify shape, then swap (previous tree kept).
STAGE="${PREFIX}.new.$$"
rm -rf "${STAGE}"
mkdir -p "${STAGE}"
tar -xzf "${TARBALL}" -C "${STAGE}" --strip-components=1
[[ -f "${STAGE}/apps/web/server.js" ]] || { rm -rf "${STAGE}"; die "tarball has no apps/web/server.js; refusing to install"; }
[[ -f "${STAGE}/deploy/systemd/decknexus.service" ]] \
  || { rm -rf "${STAGE}"; die "tarball has no deploy/systemd/decknexus.service; refusing to install"; }
chown -R decknexus:decknexus "${STAGE}"

if [[ -d "${PREFIX}" ]]; then
  BACKUP="${PREFIX}.old.$(date +%Y%m%d%H%M%S)"
  log "keeping previous install at ${BACKUP}"
  mv "${PREFIX}" "${BACKUP}"
fi
mv "${STAGE}" "${PREFIX}"
log "installed bundle to ${PREFIX}"

# Env file: create from the example only when absent; never overwrite.
ENV_FILE="/etc/axonwall/decknexus/decknexus.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  cp "${PREFIX}/.env.example" "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
  log "WARNING: created ${ENV_FILE} from .env.example — edit it (secrets, URLs) before starting"
fi
for secret in headscale-api.key ldap-bind.secret session.secret; do
  if [[ ! -f "/etc/axonwall/decknexus/${secret}" ]]; then
    log "WARNING: /etc/axonwall/decknexus/${secret} missing (plugin env file references it; see plugins/decknexus/README.md)"
  fi
done

# Systemd unit.
cp "${PREFIX}/deploy/systemd/decknexus.service" /etc/systemd/system/decknexus.service
if [[ "${ENABLE}" == "true" ]]; then
  systemctl daemon-reload
  systemctl enable --now decknexus
  log "decknexus.service enabled and started; checking health"
  for _ in $(seq 1 20); do
    if curl -fsS http://127.0.0.1:3100/api/health >/dev/null 2>&1; then
      log "health check OK: $(curl -fsS http://127.0.0.1:3100/api/health)"
      exit 0
    fi
    sleep 1
  done
  die "service started but /api/health did not answer; see: journalctl -u decknexus"
else
  log "unit installed but not enabled (--no-enable); run: systemctl daemon-reload && systemctl enable --now decknexus"
fi
