# DeckNexus operations runbook

## Metrics

`GET /api/metrics` renders Prometheus text. It is not public: scrape
it with an admin session, with `Authorization: Bearer
$DECKNEXUS_METRICS_TOKEN` (if set), or from an *authenticated*
loopback peer — the bare `x-decknexus-peer-ip` header never grants
access; loopback counts only when the proxy authenticates it via
`DECKNEXUS_PROXY_SHARED_SECRET` or the explicit `header` entry in
`DECKNEXUS_TRUSTED_PROXIES` (see `.env.example`). Never expose it
through the public vhost. Single-instance by design —
counters reset on restart, so alert on `rate()`/`increase()`, never
on absolute values.

### Emitted today

| Series | Type | Labels | Meaning |
|---|---|---|---|
| `decknexus_build_info` | gauge | `version`, `commit` | Running build (always 1) |
| `decknexus_policy_dirty` | gauge | — | 1 when the last policy push failed / drift is unreconciled |
| `decknexus_policy_sync_total` | counter | `outcome=success\|failure` | Policy pushes to Headscale |
| `decknexus_policy_sync_drift_total` | counter | — | Reconciler found Headscale policy != compiled policy |
| `decknexus_upstream_request_seconds` | summary | `service`, `method` | Upstream latency (`_count`/`_sum`/`_max`) |
| `decknexus_upstream_errors_total` | counter | `service`, `status` | Upstream failures incl. `timeout`/`network` |
| `decknexus_audit_events_total` | counter | `action`, `outcome` | Audit log events |
| `decknexus_audit_append_failures_total` | counter | — | Audit writes that failed (disk/permissions) |
| `decknexus_rate_limit_trips_total` | counter | — | Rate limiter rejections |

### Specified, not yet emitted (Slice A to add)

These are the gaps that make the alerts below fully expressible.
Until they land, use `/api/health/readiness` polling for dependency
state and the audit log for auth failures.

| Series | Type | Labels | Why |
|---|---|---|---|
| `decknexus_auth_attempts_total` | counter | `outcome=success\|failure\|locked`, `mode=ldap\|standalone` | Credential-stuffing / lockout visibility |
| `decknexus_dependency_up` | gauge | `dependency=headscale\|ldap\|watchtalk\|eluvix` | Per-dependency readiness (1 ok, 0 degraded; absent = disabled) |
| `decknexus_policy_last_sync_success_timestamp_seconds` | gauge | — | Reconcile lag = `time() - this` |
| `decknexus_policy_reconcile_lag_seconds` | gauge | — | How long policy has been dirty (0 when clean) |
| `decknexus_sessions_active` | gauge | — | Capacity / anomaly signal |

## Alert thresholds

Page = wake someone; ticket = next business day. Tune after a month
of baseline; these are starting points for a single-instance portal.

| Alert | Condition | Severity |
|---|---|---|
| Portal down | `/api/health` failing 3 consecutive scrapes (or absent 5m) | page |
| Policy dirty | `decknexus_policy_dirty == 1` for 10m | page (firewall ACLs may be stale) |
| Policy sync failures | `increase(decknexus_policy_sync_total{outcome="failure"}[15m]) >= 3` | page |
| Policy drift | `increase(decknexus_policy_sync_drift_total[1h]) >= 1` | ticket (something else edits Headscale policy) |
| Audit write failures | `increase(decknexus_audit_append_failures_total[15m]) >= 1` | page (audit trail has holes) |
| Upstream errors | `rate(decknexus_upstream_errors_total[10m]) > 0.1` per `service` | ticket; page if `service=headscale` or `ldap` |
| Upstream latency | `decknexus_upstream_request_seconds_max > 5` sustained 15m | ticket |
| Rate-limit trips | `increase(decknexus_rate_limit_trips_total[10m]) >= 50` | ticket (possible credential stuffing; check auth failures) |
| Auth failures (once emitted) | `rate(decknexus_auth_attempts_total{outcome="failure"}[10m]) > 0.5` | page |
| Dependency down (once emitted) | `decknexus_dependency_up{dependency=~"headscale\|ldap"} == 0` for 5m | page |
| Reconcile lag (once emitted) | `decknexus_policy_reconcile_lag_seconds > 900` | page |
| Version skew | `decknexus_build_info` version != latest release for 7d | ticket |

First checks per alert: `journalctl -u decknexus` (structured audit
events), `GET /api/health/readiness` as admin (per-dependency detail),
then Headscale (`headscale health`, policy mode must be `database`),
then LDAP bind/search with the service account.

## Branch protection (recommended for `main`)

Not settable from the repo; a maintainer applies this in GitHub
Settings -> Branches. It exists because main went red on 2026-12-16
and stayed red through a release tag and four Dependabot PRs.

- Require a pull request before merging (no direct pushes to `main`).
- Require status checks, strict (branch up to date):
  `verify / verify`, `Secret scan (gitleaks)`,
  `Workflow lint (actionlint)`, `systemd unit verify`,
  `Analyze (javascript-typescript)`.
- Require conversation resolution; dismiss stale approvals on push.
- Block force pushes and branch deletion.
- Release tags `v*`: restrict creation to maintainers (tag ruleset);
  a pushed tag is never moved or reused — bump past a failed release
  (v0.3.0 failed verify; v0.3.1 supersedes it).

## Release procedure

1. `scripts/release-tagger.sh patch` (or explicit `X.Y.Z`): checks CI
   green for HEAD, runs lint/typecheck/tests/build/smoke, bumps every
   version location, regenerates `catalog.json`, formats touched
   files, re-verifies, commits, tags. It does not push unless
   `--push` is passed.
2. Push the commit and tag. The release workflow re-runs verify,
   builds amd64+arm64 tarballs, generates an SPDX SBOM per arch,
   attests build provenance, cosign-signs (keyless), and publishes
   the GitHub release with `SHA256SUMS`.
3. Verify the release assets exist for both arches and
   `gh attestation verify` passes on one tarball before announcing.
4. Appliances upgrade via `deploy/install-decknexus.sh --version vX.Y.Z`
   (keeps the previous tree for rollback; back up
   `/var/lib/decknexus/*.json` first — it is the only state).
