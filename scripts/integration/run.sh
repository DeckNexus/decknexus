#!/usr/bin/env bash
# ==============================================================================
# Integration harness runner: real Headscale + slapd + the built portal.
#
#   scripts/integration/run.sh [--keep]
#
# Boots compose.yml services, mints a Headscale API key, builds (if
# needed) and starts the standalone portal in LDAP mode against them,
# runs scenario.mjs, then tears everything down (--keep leaves the
# compose services up for debugging; the portal is always stopped).
# Requires Docker with the compose plugin. CI runs this nightly
# (.github/workflows/integration.yml), not on every PR.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${SCRIPT_DIR}"

KEEP=false
[[ "${1:-}" == "--keep" ]] && KEEP=true

command -v docker >/dev/null 2>&1 || { echo "run.sh: docker not found" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "run.sh: docker compose plugin not found" >&2; exit 1; }

STATE_DIR="$(mktemp -d)"
PORTAL_PID=""
cleanup() {
  if [[ -n "${PORTAL_PID}" ]]; then
    kill "${PORTAL_PID}" 2>/dev/null || true
    wait "${PORTAL_PID}" 2>/dev/null || true
  fi
  rm -rf "${STATE_DIR}"
  if [[ "${KEEP}" != "true" ]]; then
    docker compose down -v >/dev/null 2>&1 || true
  else
    echo "run.sh: --keep set; compose services left running (docker compose down -v to stop)"
  fi
}
trap cleanup EXIT

echo ">> starting Headscale + slapd"
docker compose up -d --wait

echo ">> minting Headscale API key"
API_KEY="$(docker compose exec -T headscale headscale apikeys create --expiration 1h | tail -n 1 | tr -d '[:space:]')"
[[ -n "${API_KEY}" ]] || { echo "run.sh: failed to mint Headscale API key" >&2; exit 1; }

SERVER_JS="${REPO_ROOT}/apps/web/.next/standalone/apps/web/server.js"
if [[ ! -f "${SERVER_JS}" ]]; then
  echo ">> building portal (standalone bundle missing)"
  (cd "${REPO_ROOT}" && "${PNPM:-pnpm}" build)
fi
# Static assets beside the nested server (see scripts/smoke.mjs).
if [[ -d "${REPO_ROOT}/apps/web/.next/static" && ! -d "$(dirname "${SERVER_JS}")/.next/static" ]]; then
  mkdir -p "$(dirname "${SERVER_JS}")/.next"
  cp -r "${REPO_ROOT}/apps/web/.next/static" "$(dirname "${SERVER_JS}")/.next/static"
fi

echo ">> starting portal in LDAP mode"
cd "$(dirname "${SERVER_JS}")"
NODE_ENV=production \
HOSTNAME=127.0.0.1 \
PORT=3100 \
DECKNEXUS_PUBLIC_URL=http://127.0.0.1:3100 \
DECKNEXUS_AUTH_MODE=ldap \
DECKNEXUS_ADMIN_GROUPS=decknexus-admins \
DECKNEXUS_LDAP_URL=ldap://127.0.0.1:389 \
DECKNEXUS_LDAP_BASE_DN=dc=axonwall,dc=local \
DECKNEXUS_LDAP_BIND_DN=cn=decknexus,ou=services,dc=axonwall,dc=local \
DECKNEXUS_LDAP_BIND_PASSWORD=integration-bind-password \
DECKNEXUS_HEADSCALE_PUBLIC_URL=http://127.0.0.1:8080 \
DECKNEXUS_HEADSCALE_API_URL=http://127.0.0.1:8080 \
DECKNEXUS_HEADSCALE_API_KEY="${API_KEY}" \
DECKNEXUS_SESSION_SECRET="$(head -c 48 /dev/urandom | base64 | tr -d '\n')" \
DECKNEXUS_STATE_DIR="${STATE_DIR}" \
DECKNEXUS_GROUP_RULES_PATH="${STATE_DIR}/group-rules.json" \
DECKNEXUS_DEVICE_STATE_PATH="${STATE_DIR}/device-quarantine.json" \
DECKNEXUS_HEADSCALE_POLICY_PATH="${STATE_DIR}/acl.hujson" \
DECKNEXUS_AUDIT_LOG_PATH="${STATE_DIR}/audit.log" \
  node server.js >"${STATE_DIR}/portal.log" 2>&1 &
PORTAL_PID=$!
cd "${SCRIPT_DIR}"

echo ">> waiting for portal health"
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:3100/api/health >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${PORTAL_PID}" 2>/dev/null; then
    echo "run.sh: portal exited early; log:" >&2
    cat "${STATE_DIR}/portal.log" >&2
    exit 1
  fi
  sleep 1
done
curl -fsS http://127.0.0.1:3100/api/health >/dev/null || {
  echo "run.sh: portal did not become healthy; log:" >&2
  cat "${STATE_DIR}/portal.log" >&2
  exit 1
}

echo ">> running scenario"
DECKNEXUS_INTEGRATION_BASE=http://127.0.0.1:3100 \
DECKNEXUS_INTEGRATION_HEADSCALE=http://127.0.0.1:8080 \
DECKNEXUS_INTEGRATION_API_KEY="${API_KEY}" \
  node scenario.mjs
