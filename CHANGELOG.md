# Changelog

All notable changes to DeckNexus are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are
semver and must match `package.json`, the plugin manifest, and the
catalog (enforced by `scripts/check-version.mjs` in the release workflow).


## [0.3.1] - Unreleased

Improvements Plan II (`docs/IMPROVEMENTS_PLAN_II.md`) in full: Slice A
(security/correctness backend), Slice B (product/UX), Slice C
(ops/CI/release), plus the integration pass. Implemented locally on
`feat/improvements-plan-ii`; not yet pushed, merged, or released.
Note: the `v0.3.0` tag was pushed but its release
workflow failed at the verify step (a Biome formatting error in
`plugins/decknexus/plugin.json` introduced by the release tagger), so
no v0.3.0 GitHub release exists; 0.3.1 supersedes it and the v0.3.0
tag is left untouched.

### Fixed

- Biome formatting error that had main CI, the v0.3.0 release, and
  Dependabot PRs #4-#7 red; release tagger now formats what it touches
  and runs the full gate set before tagging.
- Monorepo fallout: Dockerfile, release packaging, and smoke test use
  the `apps/web` standalone paths; version single-sourced at 0.3.1
  across root/workspace manifests, plugin manifest, catalog, and
  build-version fallbacks (`scripts/check-version.mjs` enforces all).
- Dependabot bumps rolled in (actions group, production/development
  minor-patch); `@types/node` stays on the Node 22 line.

### Added

- CodeQL query filters for the six known false positives, scoped by
  query + path with justifications (`.github/codeql/codeql-config.yml`).
- Nightly integration harness (real Headscale + OpenLDAP) under
  `scripts/integration/`.
- Plugin install hook (`deploy/install-decknexus.sh`) that fetches,
  verifies, and installs the release tarball instead of leaving a
  systemd unit pointing at a missing bundle.
- Operations runbook (`docs/RUNBOOK.md`): metrics, alert thresholds,
  branch-protection recommendation.

### Security (Plan II Slice A, P1-P3)

- P1: `x-decknexus-peer-ip` is honored only when authenticated — the
  proxy presents `x-decknexus-proxy-secret` matching
  `DECKNEXUS_PROXY_SHARED_SECRET`, or the operator explicitly opts in
  with the literal `header` entry in `DECKNEXUS_TRUSTED_PROXIES`.
  `/api/metrics` never grants loopback access on the unauthenticated
  header; scrapers can instead use `DECKNEXUS_METRICS_TOKEN` bearer
  auth. A failed live-policy fetch now fails the policy sync and marks
  it dirty instead of pushing blind without snapshot/guardrails.
  Disabled LDAP users are refused at auth/profile (fail-closed), and
  disabling expires their nodes, revokes pre-auth keys, and syncs
  policy. Identity collisions (e.g. `alice.smith` vs `alice-smith`
  mapping to one Headscale user / WatchTalk tenant) are rejected.
  Bulk device actions require step-up, verify after write, and sync
  policy, matching single-device actions.
- P2: `force:true` and admin-group adds require admin + step-up;
  password screening enforced at the `createLdapUser` /
  `adminSetUserPassword` choke point (signup/invite/reset); capped
  JSON body parsing and trusted-proxy handling at the remaining
  `req.json()` sites; invite/reset tokens travel in the URL fragment
  with peek-then-consume (no username leak, no token burn on peek);
  legacy pre-iss/aud session tokens removed, kid-aware verification;
  policy-sync lock, reconciler refuses standalone mode (standalone
  surfaces `policySync: 'disabled'`); audit log rotation/cap
  (`DECKNEXUS_AUDIT_MAX_BYTES`), tail-read, and hash chain.
- P3: webhook secret required with a webhook URL (see Breaking) and
  capped webhook drain; no `ensureUser` side effect on GET; routes go
  through the shared HTTP helper with an approval lock; StartTLS no
  longer forces the insecure-LDAP escape hatch; login timing-oracle
  and rate-limiter lockout-DoS fixes; state-file fsync and a bounded
  lock map; `buildVersion` fallback corrected; `autogroup:admin`
  destination requires hard confirmation; IPv6 destinations bracketed;
  a uid containing `@` fails policy sync instead of corrupting it.

### Added (Plan II Slice B + MFA)

- TOTP MFA: enrollment/verify/disable, login second factor, step-up
  accepts TOTP, hashed recovery codes; state in
  `DECKNEXUS_MFA_STATE_PATH` (default `<stateDir>/mfa.json`), with the
  account-page enrollment UI. (No admin MFA reset yet — see Deferred.)
- OLED theme finished via Tailwind v4 `@theme` tokens with the
  hardcoded palette swept; semantic colors distinct from primary
  green; contrast and 44px touch targets; proportional prose font.
- Unified Approvals/Inbox: stored access requests with reason
  (approve = group-add), pending routes, expiring keys, quarantined
  devices, degraded dependencies; nav badges; in-portal notifications
  with per-user preferences; generic queue shape
  (type/requester/evidence/approve/deny). State in
  `<stateDir>/inbox.json`.
- Onboarding v2: dark-on-light QR whose payload matches the displayed
  command, copyable authkey + login-server for mobile, back/OS
  detection, hostname/tag/exit-node choice, post-join verification.
- Device drawer enrichment; pre-auth key labels and copy-key-only;
  Eluvix degraded state, scopes/role/createdAt, spend vs cap, model
  list, named scoped expiring agent keys; mobile nav (4+More) and
  admin mobile cards; policy history/diff/rollback UI with
  unsaved-changes guard and effective-access matrix; user group-edit,
  per-user devices, invite pre-assignment and pending invites; audit
  filters/export/pagination; status page webhook health, policy-dirty
  and version; PWA manifest/icons/theme-color and per-page titles;
  global search/command palette; dialog focus trap/restore/Escape and
  persistent error toasts; enrollment profile presets and bulk
  pre-auth mint/CSV; account display-name/email, login history, and
  notification preferences. WatchTalk actions without an upstream API
  say so honestly instead of offering dead controls.

### Changed — breaking configuration

- `VOXNEXUS_*` env aliases are removed: any such key is warned about
  once and ignored. Rename to `DECKNEXUS_*` before upgrading.
- `DECKNEXUS_WEBHOOK_SECRET` (or `_FILE`) is now required whenever
  `DECKNEXUS_WEBHOOK_URL` is set; startup fails without it.
- The peer-IP header needs the proxy shared secret or the explicit
  `header` opt-in (above); deployments relying on the bare header for
  rate limiting or metrics loopback must configure one of those.
- Default `DECKNEXUS_ADMIN_GROUPS` drops the generic `admins` group
  (now `decknexus-admins,axonwall-admin,axonwall-admins`); add
  `admins` back explicitly if your admins match only via that group.
- New optional vars: `DECKNEXUS_PROXY_SHARED_SECRET` (+`_FILE`),
  `DECKNEXUS_METRICS_TOKEN` (+`_FILE`), `DECKNEXUS_MFA_STATE_PATH`,
  `DECKNEXUS_AUDIT_MAX_BYTES`, `DECKNEXUS_WEBHOOK_SECRET_FILE`;
  `.env.example` now documents every known key (79).

### Deferred / unverified

- Node registration key still travels in the query string — the
  upstream Headscale API offers no alternative yet.
- No live LDAP/Headscale verification; the nightly integration
  harness (Headscale + slapd) exists but has never been run.
- No admin MFA reset (a user who loses TOTP + recovery codes needs
  state-file surgery).
- Docker image build unproven in the sandbox; the CodeQL
  dismiss-alerts workflow step is CI-unverified.
- Dependabot #7 skipped and `@types/*` capped on the Node 22 line
  (see Fixed); WebAuthn remains a follow-on after TOTP.

## [0.3.0] - 2026-12-16

- chore(release): add scripts/release-tagger.sh adapted for DeckNexus
- style(app): switch DeckNexus app theme to OLED black and neon green
- style(site): replace visuals with edgy OLED-black and neon-green Matrix cyberdeck art
- style(site): switch decknexus.axonwall.com theme to OLED black and neon green
- feat(site): add cyberpunk hero and stealth port-knock visuals
- tidy
- fix: propagate LDAP network/TLS errors as 503, log auth errors, and fix session revocation race
- fix(security): justify HMAC/kid hash false positives for CodeQL
- fix(security): remove sha256 password compare; suppress snapshot write; tools typecheck
- test(security): CodeQL fix regressions
## [0.2.0] - 2026-12-11

Improvements Plan I (`docs/IMPROVEMENTS_PLAN.md`), implemented in full:
access-control correctness (policy-sync surfacing + reconciler,
fail-closed state loads, compiler validation, audit log), observability
and config hardening, surfacing the existing backend in the UI, portal
completeness (route/exit-node approval, onboarding, DNS, user admin,
notifications), and the WS5/WS6 platform work below. Includes the
previously unreleased F-01..F-09 security remediation (`9e383ec`).

### Added

- CI guardrails: Biome lint/format, CodeQL, gitleaks secret scan,
  `pnpm audit`, actionlint, `systemd-analyze verify`, Dependabot
  (grouped), reusable verify workflow, standalone-bundle smoke test.
- Toolchain pins: `packageManager` (pnpm 10), `engines`, `.nvmrc` (Node 22).
- `Dockerfile` (multi-stage, non-root, healthcheck) and
  `compose.example.yml` (DeckNexus + Headscale).
- `.env.example` documenting every configuration variable.
- Release pipeline: tag↔version check, amd64+arm64 tarballs shipping the
  systemd unit, `.env.example` and install docs, SPDX SBOM, build
  provenance attestation, keyless cosign signatures, `SHA256SUMS`.
- Plugin compiler warnings channel: invalid DesiredState values are
  reported instead of silently replaced; `groupCreationPolicy` /
  `maxDevicesPerUser` validated before env interpolation;
  `additionalProperties: false` in the config schema.
- `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, `CODEOWNERS`.

### Integration

- Single audit writer/reader (`src/lib/audit.ts`) for every route,
  including invite/reset/routes/bulk/access-request events; admin audit
  viewer reads the same log.
- Config schema now validates and exposes the DNS, webhook, token-state,
  and invite/reset TTL variables; Slice C libraries consume parsed
  config instead of reading `process.env` directly.
- Notification call sites wired: `device.new` (registration),
  `device.quarantined`/`device.blocked`, `acl.changed` after successful
  policy sync, `watch.pairing_complete` on newly detected paired
  devices, and a periodic device key-expiry notifier (7d/1d) with
  on-disk de-duplication.
- UI/API contracts aligned end-to-end: pre-auth revoke, invite form
  (username + optional email) with `/invite?token=` accept page,
  password reset by username or email with `/password-reset?token=`
  completion page, signup consuming invite tokens, admin user
  disable/enable/reset actions, current-session listing + revoke-all,
  step-up password prompt with single retry on
  `403 step_up_required`, policy-diff rendering against the real
  response shape, readiness endpoint (`/api/health/readiness`) in the
  status page and degraded banner, ACL simulator panel on the groups
  page, and Routes nav/exit-node discovery for non-admins (approval
  stays admin-only).
- Biome lint/format scope widened to `src/**`; all lint errors fixed.

### Known limitations / deferred

- Standalone admin password hashing uses scrypt, not argon2id.
- Breached-password screening is a local denylist, not a k-anonymity
  lookup service.
- Axonwall plugin install hook is documented, not built; the appliance
  performs the install steps out-of-band.
- TOTP/WebAuthn MFA is a follow-on; step-up re-auth shipped instead.
- Eluvix memory export/clear and WatchTalk device rename have no
  upstream API; the UI states this rather than offering dead controls.
- Live-unverified against real Headscale/LDAP/WatchTalk/Eluvix, Docker
  image build, and the tag-triggered signing pipeline.

### Changed

- systemd unit: `StateDirectory`, config-validation `ExecStartPre`,
  crash-loop limits, `MemoryMax`, `RestrictAddressFamilies`,
  `SyslogIdentifier`, `Wants=` for Headscale/LDAP.
- Plugin manifest declares its Headscale dependency.

## [0.1.0] - 2026-12-07

- Initial DeckNexus standalone Next.js portal and Axonwall custom plugin.
- Headscale device lifecycle, Nexus access matrix, WatchTalk pairing,
  Eluvix Sovereign AI page, LDAP groups + ACL policy sync.
- Fail-closed defaults for signup, password reset, and password change.
