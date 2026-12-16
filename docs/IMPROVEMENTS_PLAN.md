# DeckNexus — Improvements Plan I: Silent Failures, Surfaced Backend, Portal Completeness

**Status:** Implemented 2026-12-11 on `feat/improvements-plan-i` — §11
answered with the recommended defaults on all eight questions (Q1–Q8),
whole plan implemented at once in four slices (WS1/WS2 backend, WS3/WS4
UI, WS4 API surface, WS5/WS6 platform) plus an integration pass unifying
the audit writer/reader, config schema, notification call sites, and
UI/API contracts. Version bumped to 0.2.0. Honest deferred list:
standalone password hashing is scrypt, not argon2id (no native dep;
format prefix leaves room); breached-password screening is a local
denylist, not a k-anonymity service; the Axonwall plugin install hook is
documented as appliance out-of-band steps, not built; TOTP/WebAuthn MFA
is a follow-on (step-up re-auth shipped); Eluvix memory export/clear and
WatchTalk device rename have no upstream API, so the UI says so instead
of offering dead controls. Live-unverified: real Headscale/LDAP/
WatchTalk/Eluvix behavior (route approval endpoint shape, LDAP
shadowExpire disable, RFC 3062 password modify, StartTLS/CA), Docker
image build (no Docker in the sandbox), and the release signing pipeline
until a tag is cut.
**Baseline:** `DeckNexus/decknexus` `main` @ `9e383ec` ("fix(security):
remediate audit findings F-01 through F-09 and harden deployment", pushed
2026-12-09, unreleased; latest release v0.1.0, 2026-12-07). Reviewed
2026-12-11: full read of `src/`, `plugins/decknexus/`, `scripts/`,
`.github/workflows/`, `deploy/`; test suite and typecheck run locally.
**Reviewer:** §11 was answered with the recommended defaults; §10's batch
sequence is being executed as one consolidated branch.

---

## 1. Executive summary

DeckNexus is a Next.js 15 self-service portal for Headscale with Axonwall
OpenLDAP group/firewall integration, plus WatchTalk wearable pairing and an
Eluvix "Sovereign AI" page. The F-01..F-09 remediation left the measured
security surface in good shape: CSRF origin checks, `SameSite=Strict`
HttpOnly sessions with pinned HS256 and jti revocation, LDAP injection
defenses, ownership-checked device routes, admin gates, fail-closed feature
flags, hardened systemd unit, SHA-pinned CI actions. This plan does not
re-litigate any of that.

What the review found instead, in descending order of consequence:

1. **Silent failures in the access-control path.** Policy sync errors are
   swallowed and reported as success, so removing a user from a group can
   leave their Headscale access in place indefinitely. Degraded state-file
   reads compile-and-push an empty policy, or make quarantined devices look
   clean. There is no audit log, so none of this is reconstructable after
   the fact. For a portal whose job is firewall access, "revocation that
   doesn't revoke, silently" is the top defect class (WS1).
2. **The backend is ahead of the UI.** Device rename/expire, last-seen and
   key-expiry data, reusable/ephemeral/TTL pre-auth key options,
   outstanding-key listing, and group deletion all exist in the API and are
   not surfaced. The highest-value product work is exposing what is already
   built, plus confirmations/toasts/honest async states (WS3).
3. **Classic Headscale-admin jobs are absent.** Subnet-route and exit-node
   approval (exit nodes are currently invisible), DNS/MagicDNS visibility,
   user administration with working invite/reset flows, notifications, and
   fleet-scale tooling (WS4).
4. **Ops and release maturity lags the code.** Config fails silently and
   late (~50 undocumented env vars, no `.env.example`), the health endpoint
   is hardcoded, CI has no lint/CodeQL/audit/Dependabot and no
   route/component/e2e tests, the release tarball is unsigned with the
   version hardcoded in five places, there is no container story, and the
   Axonwall plugin never actually installs the portal (WS2, WS5, WS6).

The plan is six workstreams (§4–§9), sequenced as four batches in §10.
Batch 1 (WS1 core + WS2 timeouts/audit) is small and should land before the
next release is cut, since `9e383ec` is still unreleased.

---

## 2. Current state — verified evidence

All facts measured against `main` @ `9e383ec` on 2026-12-11.

| Fact | Evidence |
| --- | --- |
| Size / stack | ~8k LOC excl. lockfile; Next.js 15.5.29, React 19.3, ldapts 7.4.0, zod 3.25, jose 6.3, Tailwind 4.3 (lockfile resolutions) |
| Tests | 24 vitest tests / 4 files, all unit-level (`src/lib/__tests__/`, plugin compile); `pnpm test` + `pnpm typecheck` green locally under pnpm 10.34. Zero route-handler, HTTP-client, LDAP, or component tests; no e2e; no coverage config |
| Toolchain pin | No `packageManager`/`engines` in `package.json`; CI pins pnpm 10 + Node 22. `pnpm-workspace.yaml` contains only `allowBuilds` (pnpm ≥10 syntax) — pnpm 9 fails to install ("packages field missing or empty", reproduced locally) |
| Policy sync swallow | `syncPolicyToHeadscale(...).catch(() => undefined)` then success response: `src/app/api/groups/route.ts:102`, `groups/[cn]/route.ts:95`, `groups/[cn]/members/route.ts:44`. Sync is also a silent no-op with no Headscale API key (`src/lib/policy.ts:192-195`) |
| Fail-open state loads | Unquarantine: `loadGroupAccessRules(cfg).catch(() => [])` then pushes compiled policy (`decks/[id]/route.ts:142-148`). Quarantine map: `.catch(() => ({}))` at `decks/[id]/route.ts:71,169`, `decks/route.ts:28`, `policy.ts:182`. Unused-key count zeroes on `listPreAuthKeys` failure (`quarantine.ts:141-145`) |
| Policy compiler validation | Regex-only: destinations accept `999.999.999.999/99`, ports accept `99999` and `9000-80` (`policy.ts:10-18`); rule PUT saves before syncing (`groups/[cn]/route.ts:54-61`); no group-existence check; LDAP-sourced cn/memberUid unvalidated at compile (`policy.ts:82-92`); no array caps; IPv6 CIDRs rejected. Sync replaces the entire Headscale policy (`policy.ts:118-175`); `getPolicy()` exists, never called (`headscale.ts:314-317`) |
| Audit / logging | Exactly one log statement in the app: `console.error` in `sanitizePublicError` (`src/lib/security.ts:105`). No audit trail for logins, quarantine/block, group/rule changes, key mint/rotate, policy pushes |
| Upstream timeouts | No `AbortSignal` anywhere in `src/` (grep-verified). `fetch()` in `headscale.ts:84`, `eluvix.ts:43`, `watchtalk.ts:60,93` can hang indefinitely. LDAP is the exception (8s/5s, `ldap.ts:114`). Headscale/Eluvix/WatchTalk base URLs have no scheme validation (LDAP does: `config.ts:87-101`) |
| Rate limiting | Trusts `cf-connecting-ip`/`x-forwarded-for` unconditionally (`security.ts:86-95`); attempts recorded only after async auth completes (`login/route.ts:41-49` vs `88-91`); no per-account global bucket |
| Sessions | Revoked jtis / user-wide cutoffs / limiters are process-local Maps (`session.ts:23-25`, `security.ts:16`) — restart resurrects revoked sessions; TTL has a floor, no ceiling (`config.ts:144-145`); secret minimum 16 chars, no `kid`/rotation; standalone admin password plaintext-compared (`login/route.ts:53-57`); no MFA/step-up |
| Pre-auth key exposure | `GET /api/decks` returns full pre-auth key list incl. key material on every page load (`decks/route.ts:25-53`); WatchTalk tenant objects returned unfiltered (`watches/route.ts:68-78`, `ai/route.ts:118`) |
| Backend ahead of UI | `PATCH /api/decks/[id]` supports rename/expire; `HeadscaleNode` carries `lastSeen`/`expiry`/`createdAt` (`headscale.ts:9-21`) — table shows none (`decks/page.tsx` ~L262-355). Pre-auth UI hardcodes `{reusable:false, ephemeral:false, ttlMinutes:60}` (`decks/page.tsx:58`); API accepts reusable (admin)/ephemeral/TTL ≤30d; `GET /api/decks` returns `preAuthKeys`, page ignores them. `DELETE /api/groups/[cn]` exists, no UI. ACL ports hardcoded `['*']` (`groups/page.tsx:88`) despite schema support (`policy.ts:18`) |
| Missing admin jobs | Exit-node prefixes dropped (`headscale.ts:291` skips `0.0.0.0/0`/`::/0`); routes read-only, "Pending Approval" display-only (`nexus/page.tsx`); zero DNS/MagicDNS surface; signup/password-reset are 501 stubs; login page labels them enabled with no forms (`login/page.tsx:125-128`); no admin user view; non-admins receive only granted networks so RESTRICTED is dead code (`api/nexus/route.ts:31-33`) |
| UX states | No confirmation on Revoke/Block/Quarantine/watch-revoke/member-remove/SSH-remove/AI-rotate; success silent; `/account` renders nothing on `/api/auth/me` failure; `/ai` swallows load errors and shows misleading defaults (L33); no `loading.tsx`/`error.tsx`; 401 mid-session shows raw error. Exactly one component file (`PortalShell.tsx`); one `aria-label` in the app; labels not associated with inputs |
| Config | Invalid `DECKNEXUS_AUTH_MODE` → silently `ldap`; invalid group policy → `admins`; typo'd boolean → default; unreadable `*_FILE` secret → `''` unlogged; URLs unvalidated (`config.ts:104-165`). ~50 `DECKNEXUS_*` vars (+ legacy `VOXNEXUS_*` aliases) documented nowhere; no `.env.example`. `loadConfig()` re-reads secret files synchronously per request (43 call sites) |
| Health | `GET /api/health` returns hardcoded `ok` + `version: '0.1.0'` regardless of dependency state |
| CI | `.github/` contains only `workflows/` (ci/release/site). CI: plugin tests + typecheck + vitest + build. No lint/format config anywhere, no CodeQL, no `pnpm audit`/gitleaks, no Dependabot/Renovate, no coverage, no `concurrency`/`timeout-minutes`. `tsconfig.json` excludes `plugins/` and `scripts/` — plugin compiler never typechecked |
| Release | Tag-triggered tarball + `SHA256SUMS` from the same channel; no SBOM, provenance attestation, or signature. Version `0.1.0` hardcoded in five places (`package.json`, `plugin.json`, `catalog.json`, health route, plugin CHANGELOG), tag never checked against them. Tarball named `linux-amd64` but contains no Node runtime, systemd unit, or env example; no arm64; no root `CHANGELOG.md`. No Dockerfile/compose/Helm; README quickstart is `pnpm dev` |
| Plugin install gap | `plugins/decknexus/plugin.json`: `binaries: []`, `dependencies: []` (README requires the Headscale plugin), `source.verification: {}`, unpinned `packages: ["nodejs"]`. `compile/index.ts` emits only env + Caddy + nft rule — nothing installs the tarball, creates the `decknexus` user/state dir, or the three referenced secret files. Compiler silently sanitizes invalid input to defaults instead of using its `warnings` channel; `config.schema.json` lacks `additionalProperties: false`; 2 compiler tests |
| Dependencies | Majors behind latest (checked 2026-12-11): ldapts 7.4.0→9.3.6, zod 3.25→4.6, vitest 3.2→5.1, typescript 5.9→7.0, next 15.5→16.5, lucide-react `^0.475.0` effectively pinned (latest 1.90.0; caret on 0.x won't move). `pnpm audit` could not be completed from the sandbox (registry ECONNRESET) — vulnerability status unverified |
| Repo hygiene | No issues or PRs have ever been opened. Missing `CONTRIBUTING.md`, `SECURITY.md`, templates, `CODEOWNERS`, `.editorconfig`, `.nvmrc`. `tsconfig.tsbuildinfo` committed to git. Single-instance assumptions (in-memory limiters/revocation/cache/locks) undocumented; no backup/restore guidance for `/var/lib/decknexus/*.json` |

Already in place and **not** in this plan (verified, do not rebuild): CSRF
origin/referer + `Sec-Fetch-Site` checks, session hardening and fail-closed
LDAP re-verification, LDAP injection defenses, IDOR ownership checks with
404-on-denied, admin gates and non-admin redaction, reusable-key admin-only
+ TTL cap, device cap counting unused keys, reserved group names,
secret-from-file support, error sanitization, security headers/CSP, atomic
0640 state-file writes, hardened systemd unit, SHA-pinned actions,
catalog validator with 16 tests.

---

## 3. Goals, non-goals, principles

**Goals**

- Access changes either take effect or fail loudly: no mutation reports
  success while the enforcement point (Headscale policy, node tags) still
  holds the old state.
- Every security-relevant action is reconstructable from an audit trail.
- Capabilities that already exist server-side are reachable from the UI;
  the classic Headscale-admin jobs no longer require the CLI.
- A new operator can configure, deploy, upgrade, and diagnose DeckNexus
  from the repo alone (env reference, health/readiness, signed release,
  container or documented tarball install, plugin that installs).
- Fragile surfaces (policy compiler, route authorization gates, config
  parsing) fail in CI before they fail on an appliance.

**Non-goals**

- No auth-model replacement (LDAP + standalone stay; MFA is additive, §4.5).
- No multi-instance/HA redesign. Single-process state is a legitimate
  appliance design; this plan documents it and bounds its failure modes
  (revocation persistence is the one exception worth fixing, §4.5).
- No visual redesign. The cyberpunk theme stays; WS3/WS4 add states,
  confirmations, accessibility, and mobile layout inside it.
- No Headscale fork or protocol work; route-approval uses Headscale's
  existing API (shape to be verified against v0.29, §7.1).

**Principles**

- Fail closed on degraded reads: unknown state blocks mutations and policy
  pushes; it never compiles to "empty" or "clean".
- Surface, don't swallow: every upstream failure reaches the caller as an
  error or an explicit degraded/warning field, and lands in the audit log.
- Show-once for secrets: enrollment credentials are returned at mint time
  only; list endpoints carry metadata.
- Each numbered item is its own small PR with its own verification,
  following the F-01..F-09 remediation pattern. Push/open/merge remain
  separate explicit directions.

---

## 4. WS1 — Access-control correctness (Batch 1 core)

### 4.1 Policy sync failures surface + reconciler — High, S–M

**Problem.** §2: three routes swallow sync errors and return success;
sync silently no-ops without an API key. Group removal/deletion can leave
access granted indefinitely.

**Change.** Sync failure returns 502 (LDAP change already applied — say so
in the body) and sets a persisted `policy-dirty` flag in the state dir. A
periodic reconciler (in-process interval, e.g. 60s, plus on startup)
recompiles and re-syncs while dirty, clearing the flag only when
Headscale's live policy hash matches the compiled hash. No-API-key mode
logs a startup warning and reports `policySync: disabled` in readiness
(§5.3) instead of pretending.

**Verify.** Route tests with a failing Headscale client: mutation returns
502 + dirty flag set; reconciler clears it once the client recovers;
hash-match short-circuits redundant PUTs.

### 4.2 Fail-closed state loads — High, S

**Problem.** §2: corrupt/unreadable `group-rules.json` or quarantine map
degrades to `[]`/`{}` and then drives policy pushes and enrollment gates.

**Change.** Distinguish ENOENT (empty state, fine) from parse/IO errors.
On the latter: mutations, enrollment, and any policy push return 503;
read-only views may render with an explicit degraded banner. Never
compile-and-push from a degraded read. Same treatment for
`listPreAuthKeys` failure in the device-cap count (fail the mint, don't
zero the count) and Eluvix key-rotation revoke failures (surface, §4.6).

**Verify.** Tests corrupting each state file: unquarantine/mint/group
mutation all 503, no policy PUT issued; ENOENT still works.

### 4.3 Policy compiler semantic validation — High, M

**Problem.** §2: regex-only validation, save-before-sync poisoning,
unvalidated LDAP-sourced values, no caps, no IPv6.

**Change.** Real IP/CIDR parsing (v4 + v6, prefix bounds), port range
checks (≤65535, lo≤hi), array-size caps (destinations/ports/rules),
group-existence check on rule PUT, compile-time allowlist filtering of
cn/memberUid/originalOwner (skip + audit-log invalid entries rather than
emitting an invalid policy), case-variant duplicate cn detection.
Ordering becomes validate → dry-run compile → persist → sync. Explicit
warning (not silent acceptance) for wildcard destinations (`*`,
`autogroup:admin`, `tag:quarantined`, `tag:axonwall-router`).

**Verify.** Property/fuzz tests: compiler output is always a structurally
valid policy for arbitrary inputs; the §2 examples (`999.999.999.999/99`,
`99999`, `9000-80`) are rejected at the API with 400 and nothing persists.

### 4.4 Whole-policy replacement guardrails — High, M

**Problem.** Sync replaces the entire Headscale policy; hand-maintained
`ssh`/`autoApprovers`/`hosts`/`nodeAttrs` are wiped, and an LDAP partial
outage returning zero groups wipes admin ACLs too.

**Change.** Before push: fetch current policy (`getPolicy()`), snapshot it
timestamped 0640 in the state dir (bounded retention), refuse to push if
the compiled policy drops previously-present admin groups or shrinks
drastically (threshold configurable, override is an explicit admin action).
Admin dry-run/diff endpoint (also feeds the ACL preview in §6.4). Decide
and document policy ownership (§11 Q2): DeckNexus-owned whole policy vs
merge-preserving foreign sections.

**Verify.** Tests: foreign sections handled per Q2 decision; zero-groups
compile refused; snapshot written before every push; diff endpoint output
matches the actual PUT body.

### 4.5 Auth hardening bundle — Medium-High, M

- **Rate limiting:** trusted-proxy configuration (honor forwarding headers
  only from configured proxies; default: ignore them), record/reserve the
  attempt *before* credential verification (closes the parallel-burst
  race), per-account global bucket with progressive delay.
- **Sessions:** TTL ceiling (default cap 24h) + idle timeout; persist
  revocations (state file) so restart doesn't resurrect logged-out or
  password-change-revoked sessions; ≥32-char secret with dual-key (`kid`)
  rotation overlap; `iss`/`aud` claims; `__Host-` cookie prefix.
- **Standalone admin:** argon2id-hashed password with length floor
  (accept legacy plaintext env once, warn, per Q3); uniform 401 +
  dummy-compare path to close enumeration/timing differences
  (`login/route.ts:54-57,83-85`).
- **Step-up auth:** `auth_time` check + password re-entry for destructive
  admin actions (delete/block/rule change/key rotate). TOTP/WebAuthn MFA
  is scoped as a follow-on (§11 Q4), not in this batch.
- **LDAP client:** fail closed when service bind credentials are absent in
  LDAP mode (no silent anonymous bind feeding policy compilation); CA-file
  config + optional StartTLS for internal-CA `ldaps://`; canonical-DN
  consistency between bind/search/password paths; RFC 3062 Password Modify
  instead of plaintext `userPassword` write; reject password reuse +
  breached-password screening; document `memberUid`-only group schema.
- **Authorization integrity:** last-admin and self-demotion guards on
  membership removal; target-user existence check in `setGroupMember`
  (no latent privilege for future uids); per-resource locks around
  enrollment gate+mint and GID allocation; verify-after-write for
  quarantine (record vs live node tags) with reconciliation.
- **Release-tag encoding:** username `.`/`_` breaks `tag:user-<name>`
  validity and 63-char truncation collides; use an injective tag-safe
  encoding, reject over-long ids instead of truncating (same for
  WatchTalk ids). Tests with dotted/underscored/long usernames through
  the full quarantine→release compile.

### 4.6 Secret exposure + mutation quotas — Medium, S–M

- Pre-auth keys show-once: list endpoints return id/expiry/used/prefix
  only. Whitelist WatchTalk tenant fields explicitly in `/api/watches`
  and `/api/ai` responses instead of passthrough.
- Per-user mutation limiter + quotas for pairing-code mint, Eluvix key
  rotation, delegated group creation (creator becomes owner/member with
  scoped management; name namespace to prevent squatting), admin
  reusable-key minting. `GET /api/ai` stops triggering an upstream
  route-explain POST per request (cache it).
- Shared `parseJsonBody(req, schema, maxBytes)` with body-size caps and
  `.strict()` schemas; proper SSH key parsing (algorithm match, RSA
  ≥3072); `Cache-Control: no-store` default for `/api/*`; trim
  unauthenticated `/api/config/public` to pre-login needs; nonce-based
  CSP + HSTS when public URL is https.

---

## 5. WS2 — Observability, config, resilience (Batch 1/4)

### 5.1 Audit log — High, M (Batch 1)

Structured JSON events to stdout/journald: actor, action, target, source
IP, request id, outcome; policy hash before/after on syncs. Covers login
success/failure, limiter trips, quarantine/block/delete, group/member/rule
changes, pre-auth mint, Eluvix rotation, password/SSH changes, sync
outcomes. Field redaction (the current `console.error` can echo upstream
secrets). Admin audit viewer UI is §7.4; the log itself lands first.

### 5.2 Upstream HTTP helper — Medium, S (Batch 1)

One `lib/http.ts` used by Headscale/Eluvix/WatchTalk clients:
`AbortSignal.timeout` (5–10s), response-size caps, `redirect: 'error'`,
typed `UpstreamError {status, retryable}`, retry-with-jitter for
idempotent GETs only (never preauth mint / pairing / policy PUT).
`assertSecureUrl` (https-or-loopback) for every admin API URL, mirroring
the LDAP check. Also extracts the triplicated client boilerplate,
username sanitizers (`lib/ident.ts`), and atomic-state-file code
(`lib/state-file.ts`) — incrementally, as each client is touched.

### 5.3 Health, readiness, metrics — Medium, M

Split liveness (static ok) from readiness (cached, timeout-bounded probes
of Headscale/LDAP/WatchTalk/Eluvix; authenticated or localhost-only detail,
no internals leaked publicly). Version/commit injected at build time,
replacing the hardcoded `0.1.0`. Structured logger (pino) with request
ids. Prometheus counters: upstream latency/errors, policy-sync drift,
limiter trips. Admin status panel + degraded banner in `PortalShell`
(§7.5) consume readiness.

### 5.4 Config validation + env reference — Medium, M

One Zod env schema validated fail-fast at startup (`instrumentation.ts`):
invalid auth mode/group policy/boolean/URL is a startup error, not a
silent default; warn on unknown `DECKNEXUS_*` keys (typo detection) and on
`VOXNEXUS_*` alias use with a removal version; unreadable `*_FILE` secret
is fatal where the secret is required. Generate `.env.example` from the
schema; memoize config (mtime-check secret files if rotation matters)
instead of re-reading per request. Refuse `http://` public URL in
production; validate `headscalePublicUrl` before interpolating it into
shell commands.

### 5.5 Scaling ceiling, documented — Low, S

Full-fleet fetches filtered client-side (`listNodes`, `listKeysForUser`,
`listUsers`) are O(fleet) per page load; add short-TTL caching of
node/user lists and document the ceiling. Document single-instance
assumptions and backup/restore for `/var/lib/decknexus/*.json` (group
rules + quarantine are the only state; losing them silently resets ACLs)
in README/runbook (§9.3).

---

## 6. WS3 — Surface the backend (Batch 2, mostly UI over existing APIs)

### 6.1 Device lifecycle UI — S–M

Per-device detail drawer/row expansion: last-seen (relative), key expiry
with "expires in N days" warning state, created date, MagicDNS hostname +
copy buttons for hostname/IPs, advertised vs approved routes, inline
rename, "Expire key / force re-auth" — all over the existing
`PATCH /api/decks/[id]` and node fields. This is the most-used surface in
Tailscale's admin console and it is ~80% built.

### 6.2 Pre-auth key management — S–M

Mint options (TTL picker, ephemeral toggle for CI/containers, reusable
for admins, optional ACL tags — `createPreAuthKey` supports `aclTags`,
the route schema doesn't expose it yet), outstanding-keys list
(created/expires/used/tags) with revoke (small `expirePreAuthKey` client
method; metadata only per §4.6), live expiry countdown on the minted
command/QR.

### 6.3 Confirmations, toasts, honest async states — S

Shared confirm dialog (type-to-confirm for Block/Revoke), toast system,
skeleton rows, per-page error-with-retry, 401 → `/login?next=…`. Fixes
the silent-success, blank-`/account`, misleading-`/ai`-defaults, and
loading/error/empty conflation on `/watches`. Extract shared components
(error banner, buttons, `useApi` hook) — pages currently re-implement
fetch/loading/error boilerplate each.

### 6.4 ACL editor — M

Structured destination+port rows with inline CIDR/port validation
(replacing the comma-field + hardcoded `['*']`), compiled HuJSON preview
+ diff against current policy before push (endpoint from §4.4), delete-
group button, LDAP user typeahead for members. "Test access" simulator
(user/device → destination:port → allow/deny + matching rule) and policy
history/rollback are Batch 4 (§7.4).

### 6.5 Finish half-surfaced pages — S each

- **Watches:** show `created_at`/`last_seen_at`, tenant `suspended`/
  `eluvix_tier`, rename, online state; pairing-code countdown + paired
  detection (polling from §7.2); phone-key mint busy state.
- **AI:** key list with label/prefix/spend cap (fetched today, only a
  count shown), tier descriptions (cost/behavior of `fast-local` vs
  `frontier-verified`), memory-sync transparency + clear/export control.
- **Account:** SSH key fingerprints (`SHA256:…`) + copy; password form
  confirm field, strength meter, show/hide; show own email/displayName/
  groups and active sessions with revoke-all.
- **Nexus:** show restricted networks (name/prefix only) with "Request
  access" affordance (§7.4 notifications), granted/restricted filter,
  router health, per-subnet usage hints. Corrects the wrong empty state.

### 6.6 Accessibility + mobile — S–M

Label association (`htmlFor`/`id`), `aria-live` for toasts/errors,
`aria-current` nav, skip-link, focus-visible rings, contrast bump for
10–11px muted text, ≥44px touch targets, table `scope`/caption.
Mobile: collapsible top bar or bottom tab bar instead of the full sidebar
stacked above content; card layout for devices on small screens. The
cyberpunk theme survives all of this.

---

## 7. WS4 — Portal completeness (Batch 3/4)

### 7.1 Subnet-route & exit-node approval (admin) — M–L

Admin "Pending routes" queue with approve/reject (verify the Headscale
v0.29 approved-routes endpoint shape first — the `32181ee` route-shape fix
is the cautionary tale), exit-node listing with owner/online state
(stop dropping `0.0.0.0/0`/`::/0`), per-user "available exit nodes" view,
generated enrollment commands gain `--accept-routes`/exit-node/DNS flags
where appropriate.

### 7.2 Guided onboarding + dashboard — M

First-run wizard: pick OS → install Tailscale → run command/scan QR →
auto-poll `/api/decks` and confirm when the new node appears online.
Dashboard home replacing the `/` → `/decks` redirect: devices
online/total, expiring soon, granted networks, watches paired, gateway
status, pending approvals. Polling infrastructure also fixes the static
pairing code on `/watches`.

### 7.3 DNS / MagicDNS visibility — M

DNS panel (Nexus or Account): MagicDNS suffix, global/split nameservers,
search domains (from Headscale config/policy or portal config — §11 Q5),
each device's full MagicDNS name with copy, client snippets
(`tailscale set --accept-dns`, `--exit-node=…`).

### 7.4 User administration, audit viewer, notifications — L (Batch 4)

Admin Users page (search, groups, device count, last seen,
disable/reset/invite-by-link); working invite + password-reset flows
behind the existing fail-closed flags (SMTP/webhook transport per §11
Q6); login page gains actual forms when enabled. Audit viewer over §5.1.
Webhook/email notifications: key-expiry warnings (7d/1d), new device,
quarantine/block, ACL change, access requests (§6.5). ACL simulator +
policy history/rollback (§6.4) land here too.

### 7.5 Fleet tooling + status page — M

Admin all-devices: search/filter (online/offline/quarantined/owner/tag),
sort, pagination, bulk quarantine/revoke/expire, "offline >30/90 days"
stale report with one-click cleanup, CSV export; fix the fleet-size vs
per-user-max header count. Same search/filter for groups + empty state.
Admin status panel over §5.3 readiness (dependency latency/version,
config summary) + degraded banner in `PortalShell`.

---

## 8. WS5 — CI, tests, release, deployment (Batch 4, some items Batch 1)

### 8.1 CI guardrails — S (Batch 1)

Dependabot (grouped), CodeQL, `pnpm audit` + gitleaks in CI,
lint/format (biome or eslint+prettier — §11 Q7), `concurrency` cancel,
`timeout-minutes`, `systemd-analyze verify` on the unit, actionlint.
Pin `packageManager` + `engines` + `.nvmrc` (pnpm 10 / Node 22, matching
CI). Separate tsconfig so `plugins/` and `scripts/` are typechecked.
`pnpm check` script mirroring CI. Gitignore `tsconfig.tsbuildinfo` and
untrack it.

### 8.2 Tests for the seams — S/M/M

In order: (a) CI smoke test — boot the built standalone bundle, curl
`/api/health`, login page, standalone-auth flow; (b) route-handler tests
via a small DI seam (clients are constructed inline ~25× today; only
`orchestrator.ts` accepts injected clients) covering IDOR 404s, admin
gates, sync-failure and fail-closed regressions from WS1; (c) nightly
integration job with real Headscale + slapd (compose/testcontainers) and
recorded Headscale-version contract fixtures; (d) coverage reporting with
a floor. Mock-upstream fixtures so the UI can be developed without live
LDAP/Headscale.

### 8.3 Release pipeline — S–M

Reusable workflow instead of duplicated CI steps; tag↔version check
across the five hardcoded locations (or single-source the version);
SBOM + build-provenance attestation (`actions/attest-build-provenance`),
cosign signature; tarball ships systemd unit + `.env.example` + install
docs and states the required Node version; arm64 build; root
`CHANGELOG.md`. Cut the first release containing `9e383ec` + Batch 1.

### 8.4 Deployment story — S–M

Multi-stage Dockerfile (non-root, `HEALTHCHECK` against readiness) +
compose example with Headscale — wider adoption than Helm at this stage
(§11 Q8). systemd unit polish: `StateDirectory=decknexus`,
`ExecStartPre` config validation, `StartLimitBurst` (crash-loop
visibility), `MemoryMax`, `RestrictAddressFamilies`, `SyslogIdentifier`,
`Wants=` alongside `After=`.

### 8.5 Dependency majors — M, staged

Dependabot first (§8.1), then ldapts 7→9 and zod 3→4 (smallest surface),
vitest 3→5, typescript 5.9→7, lucide-react unpin, Next 15.5→16 last —
gated on the §8.2 smoke test. Each major its own PR with full
test/typecheck/build verification.

---

## 9. WS6 — Axonwall plugin + docs (Batch 4)

### 9.1 Plugin actually installs the portal — M (docs) / L (install hook)

`plugin.json` gains real `dependencies` (Headscale plugin), pinned
`packages`, and either an install hook that fetches the release tarball
to `/opt/decknexus`, creates the user/state dir/secret files, or explicit
documentation that the appliance does this out-of-band (§11 Q8 decides
which). Compiler: use the `warnings` channel instead of silently
sanitizing invalid domain/URL/path to defaults; validate
`groupCreationPolicy`/`maxDevicesPerUser` before env interpolation;
`additionalProperties: false` in `config.schema.json`; invalid-input +
snapshot compiler tests beyond the current 2.

### 9.2 Repo hygiene — S

`SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, `CODEOWNERS`,
`.editorconfig`. README: architecture overview, auth modes, ops runbook
(upgrade/rollback, state backup/restore, single-instance note,
troubleshooting). Plugin README covers WatchTalk/Eluvix. Repository
topics/homepage on GitHub (currently unset).

---

## 10. Sequencing & PR slicing

Four batches; each numbered item is one PR (verify locally: full test
suite + typecheck + build + `test:plugin`; merge on review). Batches 2–4
can interleave, but Batch 1 should precede the next release cut.

**Batch 1 — correctness before next release (§4.1, §4.2, §5.1, §5.2, §8.1)**

1. Fail-closed state loads (§4.2) + regression tests.
2. Policy sync surfacing + dirty flag + reconciler (§4.1).
3. Audit log (§5.1).
4. Upstream HTTP helper: timeouts, secure-URL check, typed errors (§5.2).
5. Pre-auth show-once + tenant field whitelist (§4.6, exposure half).
6. CI guardrails + toolchain pins (§8.1).
7. Release cut containing `9e383ec` + Batch 1 (§8.3 version check at minimum).

**Batch 2 — surface the backend (§6)**

8. Confirm/toast/async-state foundation + shared components (§6.3).
9. Device drawer: last-seen/expiry/rename/expire/hostname (§6.1).
10. Pre-auth key options + outstanding list + revoke (§6.2).
11. ACL editor: ports, preview/diff, group delete, typeahead (§6.4;
    preview endpoint from §4.4 — pull §4.4 forward if needed).
12. Watches/AI/account/Nexus completion (§6.5); a11y + mobile (§6.6).

**Batch 3 — portal completeness (§7.1–§7.3, §4.3–§4.5)**

13. Policy compiler semantic validation (§4.3) + whole-policy guardrails (§4.4).
14. Auth hardening bundle (§4.5) + mutation quotas (§4.6 remainder).
15. Route/exit-node approval (§7.1).
16. Onboarding wizard + dashboard (§7.2); DNS panel (§7.3).
17. Config schema + `.env.example` + readiness/metrics (§5.3, §5.4).

**Batch 4 — maturity (§7.4, §7.5, §8.2–§8.5, §9)**

18. Route-handler tests + nightly Headscale/slapd integration (§8.2).
19. User admin + invite/reset + audit viewer + notifications (§7.4).
20. Fleet tooling + status page (§7.5); ACL simulator/rollback (§6.4).
21. Release signing/SBOM/arm64, Dockerfile+compose, unit polish (§8.3, §8.4).
22. Plugin install path + compiler strictness (§9.1); docs/hygiene (§9.2).
23. Dependency majors, staged (§8.5).

**Risks / watch items**

- Headscale API shape drift (v0.29 route fix precedent): contract
  fixtures (§8.2c) before route-approval work (§7.1); verify the
  approved-routes endpoint against a live v0.29 instance, not docs alone.
- Policy-ownership decision (Q2) changes §4.4's shape; settle it before
  Batch 3 item 13.
- Fail-closed changes (§4.2) can 503 a portal with an already-corrupt
  state file: ship with a runbook note (inspect/repair/remove the file)
  and a clear error naming the file.
- Revocation persistence (§4.5) touches the session hot path; keep it
  append-only with bounded retention and test restart behavior.
- No live-cluster verification exists for any of this yet; Batch 1 items
  should be exercised against a real Headscale + LDAP before release.

---

## 11. Decisions for the reviewer

Recommended defaults in **bold**; §10 assumes them.

- **Q1. Batch 1 before next release?** `9e383ec` (F-01..F-09) is
  unreleased. **Yes — land Batch 1, then cut v0.2.0 containing both.**
  Alternative: release `9e383ec` now as v0.1.1, Batch 1 in v0.2.0.
- **Q2. Headscale policy ownership?** **DeckNexus owns the whole policy**
  (document it, snapshot + guardrails per §4.4, warn operators not to
  hand-edit). Alternative: merge-preserving foreign sections
  (`ssh`/`autoApprovers`/`hosts`) — more code, more drift surface.
- **Q3. Standalone admin password migration?** **Accept legacy plaintext
  env with a startup warning; hashed value (`argon2id$…`) preferred and
  documented.** Alternative: hard-require hashed, breaking existing
  standalone deploys on upgrade.
- **Q4. MFA scope?** **Step-up re-auth in Batch 3 (§4.5); TOTP/WebAuthn
  as a separate follow-on plan.** Alternative: TOTP in Batch 3 (adds
  enrollment/recovery UX), or defer both.
- **Q5. DNS data source?** **Portal config** (`DECKNEXUS_MAGICDNS_SUFFIX`,
  nameservers, search domains) displayed read-only. Alternative: read
  from Headscale config/policy API if/when exposed — verify availability
  first.
- **Q6. Invite/reset transport?** **Webhook** (operator wires it to their
  mailer/chat; no SMTP credential handling in the portal). Alternative:
  built-in SMTP, or both.
- **Q7. Lint/format tool?** **Biome** (single tool, fast, matches the
  small-repo footprint). Alternative: eslint + prettier (Next.js default
  ecosystem).
- **Q8. Deployment priority?** **Dockerfile + compose first; plugin
  install hook documented as appliance out-of-band for now, built in
  Batch 4 (§9.1).** Alternative: plugin install hook first (Axonwall
  fleet is the primary consumer), container later.

---

## 12. Out of scope / explicitly deferred

- Multi-instance HA, shared session/rate-limit stores (documented
  single-instance instead, §5.5).
- Helm chart (container + tarball + plugin cover current consumers; revisit
  on demand — note a decknexus Helm chart was mentioned in Axonwall work
  but does not exist in this repo).
- Tailscale-client features Headscale doesn't expose (e.g. Taildrop,
  Funnel, shared-in nodes) — revisit if Headscale support lands.
- Visual redesign / theme work beyond §6.6 accessibility and mobile layout.
- WatchTalk/Eluvix upstream changes; this plan only touches DeckNexus's
  consumption of them.
