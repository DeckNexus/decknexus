# DeckNexus — Improvements Plan II: Finish the Seams, Ship 0.3.x

**Status:** Implemented 2026-12-24 on local branch
`feat/improvements-plan-ii` at Josh's direction ("implement the full
list and deploy at oltorf for testing"). Three parallel slices:
A security/correctness backend, B product/UX, C ops/CI/release, plus
an integration/seam pass (env reference, changelog, this status).
**Local only — not pushed, not merged, not deployed, no release cut;**
push/PR/merge/deploy and the oltorf test deploy are separate taps.
Version single-sourced at 0.3.1; the failed `v0.3.0` tag is untouched
and no v0.3.0 GitHub release exists. Outcome, breaking config
changes, and the honest deferred list are in §7 below; the user-facing
summary is the 0.3.1 entry in `CHANGELOG.md`.
**Baseline:** `main` @ `ab5db21` (pnpm monorepo conversion; Plan I merged
Dec 11–12 as PR #1 `f5a1c56` + CodeQL PR #3 `85d4be3`; OLED theme and
0.3.0 bump since). Reviewed 2026-12-24: security, product, and ops
passes over `apps/web/src`, CI/release state, and GitHub alerts/PRs.

## 1. Verified evidence at baseline

| Fact | Evidence |
|---|---|
| Main CI red since Dec 16 monorepo conversion | One Biome error in `verify`; same error failed the v0.3.0 release workflow (tag exists, no GitHub release; latest release v0.1.0) and Dependabot PRs #4–#7 |
| 6 CodeQL alerts open again (#15–#20) | The false positives dismissed Dec 12 reappeared under `apps/web/...` paths; dismissals don't follow file moves |
| Spoofable peer-IP header | `lib/security.ts:148,159` honors `x-decknexus-peer-ip` unverified; `app/api/metrics/route.ts:15-20` grants loopback metrics on that header |
| Policy guardrails skipped on fetch failure | `lib/policy.ts:398` `getPolicy().catch(() => '')` pushes blind, no snapshot/guardrails |
| Disabled users keep network access | Disable sets `shadowExpire`/lock + revokes sessions; auth/profile never check it, nodes/keys/groups untouched, no policy sync |
| Identity collisions | `alice.smith` vs `alice-smith` map to same Headscale user / WatchTalk tenant (`lib/ident.ts`) |
| Bulk actions lack step-up | `app/api/decks/bulk/route.ts` vs single-device step-up; state recorded before tagging |
| OLED theme is body-only | `8d16d09` changed CSS vars nothing references; 142 cyan / 37 violet / 413 slate classes remain hardcoded |
| QR onboarding broken | Inverted cyan-on-black QR; payload is a shell command phones can't use; QR ≠ displayed command |
| Access requests evaporate | Webhook + audit only; no stored queue, no admin UI, success toast even when undelivered |
| `tsconfig.tsbuildinfo` back at root | Monorepo conversion fallout |

## 2. Goals / non-goals / principles

Goals: close every P1/P2 security seam; finish the theme and the
half-surfaced product (inbox, onboarding, policy history, agent keys);
make CI green, the next release tag succeed, and Dependabot mergeable;
land TOTP MFA (Plan I's largest deferred item).
Non-goals: HA/multi-instance redesign (single-instance assumptions stay,
documented); WebAuthn (TOTP first); upstream Eluvix/WatchTalk APIs that
don't exist (honest UI, no fake controls).
Principles: fail closed; revocation must revoke; no silent success;
verify with the pinned toolchain (pnpm 10.34.10, Node ≥22); honest
deferred list over faked completion.

## 3. Slice A — security/correctness backend (`apps/web/src/lib` + API)

P1: (1) peer-IP header only with proxy shared-secret/opt-in, metrics
never trusts it. (2) `getPolicy` failure fails sync + marks dirty.
(3) Disabled check in LDAP auth/profile fail-closed; disable expires
nodes, revokes pre-auth keys, syncs policy. (4) Identity collision
rejection at create/invite and/or injective encoding. (5) Bulk step-up
+ verify-after-write + policy sync.
P2: (6) `force:true` admin+step-up; step-up on admin-group add.
(7) Password screening at `createLdapUser`/`adminSetUserPassword` choke
point (signup/invite/reset). (8) Capped `parseJsonBody` + trusted
proxies at 11 `req.json()` sites. (9) Invite/reset tokens in fragment,
peek-then-consume, no username leak/burn. (10) Remove legacy
pre-iss/aud session tokens; kid-aware verify. (11) Policy sync lock;
reconciler refuses standalone; standalone surfaces `policySync:
'disabled'`. (12) Audit rotation/cap, tail-read, hash chain.
P3: webhook secret required with webhook URL + capped drain; node
registration key out of query if API allows; no `ensureUser` side
effect on GET; routes via shared HTTP helper + approval lock; StartTLS
footgun; login timing oracle + limiter lockout DoS; state-file fsync,
bounded lock map; `buildVersion` fallback 0.3.0; VOXNEXUS alias removed
or warning fixed; default `adminGroups` drops generic `admins`;
`autogroup:admin` dst hard confirm; IPv6 dst brackets; uid-with-`@`
fails sync. MFA: TOTP enroll/verify, step-up accepts TOTP, hashed
recovery codes; API contract consumed by Slice B account UI.
Tests for each fix.

## 4. Slice B — product/UX (`apps/web/src/app` + components)

(1) OLED theme via Tailwind v4 `@theme` tokens; sweep hardcoded
palette; semantic colors distinct from primary green; contrast + 44px
targets; proportional prose font. (2) QR dark-on-light; mobile payload
= copyable authkey + login-server; QR matches displayed command.
(3) Unified Approvals/Inbox: stored access requests with reason,
approve = group-add, pending routes, expiring keys, quarantined,
degraded deps; nav badges; in-portal notifications + per-user prefs;
generic queue shape (type/requester/evidence/approve/deny,
Secretary-ready); owns its API routes/state in new files.
(4) Onboarding v2: back, OS detect, hostname/tag/exit choice,
post-join verification, "you can reach X". (5) Device drawer
enrichment; pre-auth labels + copy-key-only. (6) Eluvix degraded state,
scopes/role/createdAt, spend vs cap, model list, named scoped expiring
agent keys. (7) Mobile nav 4+More; toast overlap; admin mobile cards.
(8) Policy history/diff/rollback UI; unsaved-changes guard;
effective-access matrix. (9) Users group-edit/devices/invite
pre-assign/pending invites; audit filters/export/pagination; status
webhook health + policy dirty + version. (10) PWA manifest/icons/
theme-color; per-page titles. (11) Global search/command palette.
(12) Dialog focus trap/restore/Escape; persistent error toasts.
(13) Enrollment profile presets + bulk pre-auth mint/CSV.
(14) Account display-name/email, login history, MFA enrollment UI,
notification prefs. WatchTalk test ping if API allows, else honest UI.

## 5. Slice C — ops/CI/release (root, `.github`, scripts, deploy, plugins)

Fix the Biome error killing CI/release/Dependabot. Monorepo fallout
audit: Dockerfile/compose/systemd/plugin catalog/smoke/release paths;
`tsconfig.tsbuildinfo` gitignored/removed; version single-source 0.3.0;
release pipeline dry-checked so the next tag succeeds (no tag/push
here); Dependabot monorepo config; roll PR #4–#7 bumps in if clean;
plugin install hook if feasible, pin `nodejs` if syntax verifiable;
CI integration harness with real Headscale + slapd at smoke level;
docs drift after monorepo move; narrowly-scoped CodeQL query filters
with justification so dismissed false positives stay dismissed (no
blanket disable).

## 6. Integration and verification

Merge A → B → C (order by conflict surface), resolve seams (inbox API,
MFA contract, theme tokens vs new pages), then full gate set:
`pnpm lint`, `typecheck`, `typecheck:tools`, `test`, `test:plugin`,
`build`, `smoke` with pinned pnpm 10; standalone boot + health/login
curl. Update CHANGELOG and this plan's status with the honest
deferred/unverified list. Deploy at oltorf is the parent's step after
integration; push/PR/merge remain Josh's taps.

## 7. Outcome (2026-12-24, local branch)

Review-to-implementation mapping: Slice A (§3) landed the P1 items
(authenticated peer-IP + metrics token, fail-closed policy sync,
disabled-user revocation, identity-collision rejection, bulk step-up),
the P2 items (force/admin-group step-up, password-screening choke
point, capped body parsing, fragment invite/reset tokens, kid-strict
sessions, policy-sync lock, audit rotation/hash chain), the P3 list,
and TOTP MFA. Slice B (§4) landed the OLED `@theme` tokens and
palette sweep, QR/onboarding v2, the unified Approvals/Inbox with
in-portal notifications and per-user prefs, and the remaining
product-depth items (device drawer, Eluvix agent keys, policy
history/rollback, users/audit/status depth, PWA, search palette,
dialog/toast a11y, enrollment presets, account/MFA UI). Slice C (§5)
fixed the Biome error that had main CI, the v0.3.0 release, and
Dependabot #4-#7 red; repaired monorepo fallout (Dockerfile, release
packaging, smoke paths); single-sourced 0.3.1; added the plugin
install hook, the nightly integration harness, CodeQL query filters
with a dismiss-alerts step, and `docs/RUNBOOK.md`. Seam pass:
`.env.example` documents every `KNOWN_ENV_KEYS` entry (79/79,
script-verified), including the new proxy-secret, metrics-token,
MFA-state, audit-cap, and webhook-secret-file vars.

### Breaking configuration changes (0.3.1)

- `VOXNEXUS_*` aliases removed: warned once and ignored; rename to
  `DECKNEXUS_*`.
- `DECKNEXUS_WEBHOOK_SECRET` (+`_FILE`) required whenever
  `DECKNEXUS_WEBHOOK_URL` is set; startup fails without it.
- `x-decknexus-peer-ip` honored only with the proxy shared secret
  (`DECKNEXUS_PROXY_SHARED_SECRET`, presented as
  `x-decknexus-proxy-secret`) or the literal `header` entry in
  `DECKNEXUS_TRUSTED_PROXIES`; metrics loopback no longer trusts the
  bare header (`DECKNEXUS_METRICS_TOKEN` bearer auth added).
- Default `adminGroups` drops the generic `admins` group
  (`decknexus-admins,axonwall-admin,axonwall-admins`); re-add
  explicitly if needed.

### Deferred / unverified (honest list)

- Node registration key still in the query string: the upstream
  Headscale API provides no header/body alternative, so this P3 item
  is blocked upstream, not fixed.
- No live LDAP or Headscale verification has been done against real
  services; behavior is unit/integration-test proven only.
- No admin MFA reset: losing TOTP plus recovery codes requires
  editing `mfa.json` state by hand.
- The integration harness (real Headscale + slapd, nightly) was
  built but has never been run; its first CI run is still owed.
- Docker image build is unproven in the sandbox (no Docker daemon);
  the Dockerfile paths were fixed by inspection, not by a build.
- The CodeQL dismiss-alerts workflow step is CI-unverified; whether
  the six false-positive alerts stay dismissed is known only after
  the next CodeQL run on GitHub.
- Dependabot #7 was skipped (not rolled in) and `@types/*` packages
  are capped on the Node 22 line (`@types/node` stays 22.x) rather
  than taking the newest majors.
- WebAuthn remains a non-goal/follow-on; TOTP shipped first, per §2.
- Nothing here is pushed, merged, released, or deployed: CI on the
  branch, the 0.3.1 release tag, and the oltorf test deploy all
  remain Josh's taps, so "main green" and "release succeeds" are
  goals verified locally at best, not yet facts.
