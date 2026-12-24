# DeckNexus

**DeckNexus** is a cyberpunk self-service portal for [Headscale](https://github.com/juanfont/headscale) with deep [Axonwall](https://axonwall.com) OpenLDAP & firewall group-access integration.

> **Deck** = your terminal / device. **Nexus** = simultaneous, group-scoped access across all your private networks behind Axonwall firewalls.

- **Project Site:** https://decknexus.axonwall.com
- **Axonwall Custom Plugin:** `plugins/decknexus/` (validated via `catalog.json` + `catalog.schema.json`)
- **Improvements Plan I:** `docs/IMPROVEMENTS_PLAN.md`

## Capabilities

- **My Decks (`/decks`):** One-click Headscale Pre-Auth Key minting with copyable `tailscale up` CLI & QR code, `mkey:` registration, and per-user device lifecycle management (rename, expire, quarantine, block).
- **The Nexus (`/nexus`):** Visual multi-network access matrix showing every subnet advertised behind Axonwall routers (`GRANTED` vs `RESTRICTED`) based on LDAP group membership.
- **WatchTalk (`/watches`):** Pair Wear OS watches with single-use 6-character codes & QR codes, mint phone Headscale keys, and revoke paired wearables.
- **Sovereign AI (`/ai`):** Per-user scoped Eluvix `elx_` API key rotation, Switchyard routing tier selection, and episodic memory sync preferences.
- **Groups & Firewall ACLs (`/groups`):** Create/manage OpenLDAP `posixGroup` entries, add/remove members, and compile + push Headscale HuJSON ACL policies (`group:<cn>` → `CIDR:port`).
- **Fail-Closed Defaults:** Account creation (`DECKNEXUS_ALLOW_SIGNUP`), password resets (`DECKNEXUS_ALLOW_PASSWORD_RESET`), and authenticated password changes (`DECKNEXUS_ALLOW_PASSWORD_CHANGE`) all default to `false` unless explicitly enabled.

## Architecture

DeckNexus is a single Next.js (standalone output) process. It holds no
database: identity comes from OpenLDAP (or a single standalone admin
account), devices/routes/policy live in Headscale, and the only local
state is three JSON files (group access rules, device quarantine records,
compiled ACL policy) under `/var/lib/decknexus` by default.

```
browser ──TLS──> reverse proxy (Caddy/nginx) ──> DeckNexus :3100
                                                    │  ├─ Headscale API (devices, keys, policy)
                                                    │  ├─ OpenLDAP (auth, groups)
                                                    │  ├─ WatchTalk API (optional, /watches)
                                                    │  └─ Eluvix gateway (optional, /ai)
                                                    └─ /var/lib/decknexus/*.json (only state)
```

**Single-instance:** rate limiters, session revocation, caches, and file
locks are process-local. Run exactly one DeckNexus process per state
directory; do not put two replicas behind a load balancer.

### Auth modes

- **`ldap`** (default): users authenticate against OpenLDAP; admin rights
  come from membership in `DECKNEXUS_ADMIN_GROUPS`. This is the Axonwall
  appliance mode.
- **`standalone`**: one admin account from
  `DECKNEXUS_STANDALONE_ADMIN_USER` / `..._PASSWORD` (or `..._PASSWORD_FILE`).
  For evaluation and small single-operator deployments.

Every secret accepts a `*_FILE` variant pointing at a file containing the
secret. All variables are documented in [`.env.example`](.env.example).

## Quickstart

Requires Node.js 22 and pnpm 10 (`corepack enable`).

```bash
pnpm install --frozen-lockfile
cp .env.example apps/web/.env.local  # edit: auth mode, secrets, Headscale URL/key
pnpm dev                     # http://localhost:3100 (apps/web)
```

### Docker / Compose

```bash
cp compose.example.yml compose.yml   # edit secrets and URLs first
docker compose up -d --build         # DeckNexus + Headscale
```

The image is multi-stage, runs as a non-root user, and healthchecks
`/api/health`. State persists in the `decknexus-state` volume.

### Release tarball (systemd)

Download `decknexus-vX.Y.Z-linux-<arch>.tar.gz` + `SHA256SUMS` from the
GitHub release and follow [`deploy/INSTALL.md`](deploy/INSTALL.md)
(verification, service account, env file, systemd unit, upgrade/rollback).
Releases ship an SPDX SBOM, build-provenance attestation, and keyless
cosign signatures.

### Axonwall plugin

`plugins/decknexus/` integrates DeckNexus into an Axonwall appliance
(Caddy vhost, env generation, nftables hook, LDAP groups). It requires
the Headscale plugin. See
[`plugins/decknexus/README.md`](plugins/decknexus/README.md) for the
install contract, including the secret files the appliance must provide.

## Operations runbook

- **Health:** `GET /api/health` for liveness. If pages show upstream
  errors, check Headscale (`DECKNEXUS_HEADSCALE_API_URL`), LDAP, and the
  optional WatchTalk/Eluvix endpoints in that order; the journal
  (`journalctl -u decknexus`) carries structured audit events.
- **Backup/restore:** back up `/var/lib/decknexus/*.json` (group rules +
  quarantine are the only state; losing them silently resets ACLs and
  quarantine). Restore by stopping the service, replacing the files,
  and starting it again.
- **Upgrade/rollback:** see `deploy/INSTALL.md`. Back up state first;
  rollback is the previous tarball/image plus the state backup.
- **Crash loops:** the systemd unit gives up after 5 starts in 5 minutes
  (`StartLimitBurst`); `systemctl status decknexus` and the journal name
  the cause (missing session secret and missing bundle fail fast in
  `ExecStartPre`).
- **Policy drift:** group/rule changes push the compiled policy to
  Headscale; a failed push is reported to the caller and reconciled
  until Headscale's policy matches. DeckNexus owns the Headscale policy
  document — hand edits to it will be overwritten.

## Development

This is a pnpm monorepo: the portal is `apps/web`, the Axonwall plugin
is `plugins/decknexus`, and the root package holds tooling only.

```bash
pnpm check        # version + lint + typecheck + tests + catalog + build + smoke
pnpm test         # vitest unit tests (web + plugin)
pnpm test:plugin  # catalog validator tests + catalog.json freshness
pnpm smoke        # boot the standalone bundle and exercise auth (after build)
scripts/integration/run.sh  # real Headscale + OpenLDAP harness (Docker)
```

Operations (metrics, alert thresholds, branch protection) live in
[`docs/RUNBOOK.md`](docs/RUNBOOK.md).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for conventions and
[`SECURITY.md`](SECURITY.md) for vulnerability reporting.
