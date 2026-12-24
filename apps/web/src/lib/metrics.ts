/**
 * Minimal in-process Prometheus metrics (WS2 §5.3, Plan II seam fixes):
 * counters, gauges, and latency summaries for upstream calls, policy
 * sync, auth/step-up outcomes, audit writes, dependency readiness, and
 * rate limiting. Single-instance by design (see plan §5.5); counters
 * reset on restart, so alert on rate()/increase(), never absolutes.
 *
 * Series names/labels follow docs/RUNBOOK.md. Known outcome counters
 * are seeded at zero so alert expressions and dashboards have a series
 * before the first event; `decknexus_dependency_up` is absent for a
 * disabled dependency (absent = disabled, 1 = ok, 0 = degraded) and
 * `decknexus_policy_last_sync_success_timestamp_seconds` is absent
 * until the first successful sync in this process.
 */

type Labels = Record<string, string>;

interface Series {
  name: string;
  labels: Labels;
  value: number;
}

const counters = new Map<string, Series>();
const gauges = new Map<string, Series>();
const latency = new Map<string, { labels: Labels; count: number; sumMs: number; maxMs: number }>();

const HELP: Record<string, string> = {
  decknexus_audit_append_failures_total: 'Audit log appends that failed (disk/permissions/config).',
  decknexus_audit_events_total: 'Audit log events by action and outcome.',
  decknexus_auth_attempts_total: 'Login attempts by outcome (success/failure/locked) and auth mode.',
  decknexus_build_info: 'Running build (always 1).',
  decknexus_dependency_up: 'Per-dependency readiness: 1 ok, 0 degraded, absent disabled/unprobed.',
  decknexus_policy_dirty: '1 when the last policy push failed / drift is unreconciled.',
  decknexus_policy_last_sync_success_timestamp_seconds: 'Unix time of the last successful policy sync.',
  decknexus_policy_reconcile_lag_seconds: 'How long policy has been dirty (0 when clean).',
  decknexus_policy_sync_drift_total: 'Times policy was marked dirty (drift / failed push).',
  decknexus_policy_sync_total: 'Policy sync attempts by outcome (success/failure).',
  decknexus_rate_limit_trips_total: 'Rate limiter rejections.',
  decknexus_step_up_total: 'Step-up verification outcomes (success/failure/denied/locked).',
  decknexus_upstream_errors_total: 'Upstream failures by service and status (incl. timeout/network).',
  decknexus_upstream_request_seconds: 'Upstream request latency by service and method/operation.',
  decknexus_upstream_requests_total: 'Upstream request attempts by service, method/operation, outcome.',
};

function keyOf(name: string, labels: Labels): string {
  const parts = Object.keys(labels)
    .sort()
    .map((k) => `${k}=${labels[k]}`);
  return `${name}{${parts.join(',')}}`;
}

export function incCounter(name: string, labels: Labels = {}, by = 1): void {
  const key = keyOf(name, labels);
  const existing = counters.get(key);
  if (existing) existing.value += by;
  else counters.set(key, { name, labels, value: by });
}

/** Create the series at 0 if absent, so it renders before first use. */
export function ensureCounter(name: string, labels: Labels = {}): void {
  const key = keyOf(name, labels);
  if (!counters.has(key)) counters.set(key, { name, labels, value: 0 });
}

export function setGauge(name: string, value: number, labels: Labels = {}): void {
  gauges.set(keyOf(name, labels), { name, labels, value });
}

export function deleteGauge(name: string, labels: Labels = {}): void {
  gauges.delete(keyOf(name, labels));
}

export function observeLatency(name: string, labels: Labels, ms: number): void {
  const key = keyOf(name, labels);
  const existing = latency.get(key);
  if (existing) {
    existing.count += 1;
    existing.sumMs += ms;
    existing.maxMs = Math.max(existing.maxMs, ms);
  } else {
    latency.set(key, { labels, count: 1, sumMs: ms, maxMs: ms });
  }
}

/* ---------------- Domain recorders ---------------- */

function seedKnownSeries(): void {
  ensureCounter('decknexus_policy_sync_total', { outcome: 'success' });
  ensureCounter('decknexus_policy_sync_total', { outcome: 'failure' });
  ensureCounter('decknexus_audit_append_failures_total');
  ensureCounter('decknexus_rate_limit_trips_total');
  for (const mode of ['ldap', 'standalone']) {
    for (const outcome of ['success', 'failure', 'locked']) {
      ensureCounter('decknexus_auth_attempts_total', { outcome, mode });
    }
  }
  for (const outcome of ['success', 'failure', 'denied', 'locked']) {
    ensureCounter('decknexus_step_up_total', { outcome });
  }
}
seedKnownSeries();

export type AuthAttemptOutcome = 'success' | 'failure' | 'locked';

export function recordAuthAttempt(outcome: AuthAttemptOutcome, mode: string): void {
  incCounter('decknexus_auth_attempts_total', { outcome, mode });
}

export type StepUpOutcome = 'success' | 'failure' | 'denied' | 'locked';

export function recordStepUp(outcome: StepUpOutcome): void {
  incCounter('decknexus_step_up_total', { outcome });
}

/**
 * One completed policy-sync attempt. Success (pushed or already
 * unchanged) stamps the last-success gauge the reconcile-lag alert
 * derives from; failure only counts (dirty/lag gauges are rendered
 * from the persisted dirty flag in /api/metrics).
 */
export function recordPolicySync(outcome: 'success' | 'failure', nowMs = Date.now()): void {
  incCounter('decknexus_policy_sync_total', { outcome });
  if (outcome === 'success') {
    setGauge('decknexus_policy_last_sync_success_timestamp_seconds', Math.floor(nowMs / 1000));
  }
}

export type DependencyName = 'headscale' | 'ldap' | 'watchtalk' | 'eluvix';

/** Readiness per dependency: ok=1, degraded=0, disabled=absent. */
export function setDependencyUp(dependency: DependencyName, status: 'ok' | 'degraded' | 'disabled'): void {
  if (status === 'disabled') deleteGauge('decknexus_dependency_up', { dependency });
  else setGauge('decknexus_dependency_up', status === 'ok' ? 1 : 0, { dependency });
}

/**
 * One upstream attempt (HTTP service or LDAP operation): request
 * counter + latency summary, error counter on failure, and the
 * dependency_up gauge when the outcome says something about health
 * (success => up; network/timeout/5xx/bind failure => down; a 4xx
 * from a reachable service leaves the gauge untouched).
 */
export function recordUpstreamAttempt(input: {
  service: string;
  method: string;
  latencyMs: number;
  /** HTTP status, or 'timeout' | 'network' | 'error' for non-HTTP failures. Omit on success. */
  errorStatus?: string;
  /** False for expected non-health failures (e.g. LDAP invalid credentials). */
  countsAsError?: boolean;
}): void {
  const service = input.service.toLowerCase();
  const failed = input.errorStatus !== undefined;
  incCounter('decknexus_upstream_requests_total', {
    service,
    method: input.method,
    outcome: failed && input.countsAsError !== false ? 'error' : 'success',
  });
  observeLatency('decknexus_upstream_request_seconds', { service, method: input.method }, input.latencyMs);
  if (failed && input.countsAsError !== false) {
    incCounter('decknexus_upstream_errors_total', { service, status: input.errorStatus ?? 'error' });
  }
  const dependency = service as DependencyName;
  if (['headscale', 'ldap', 'watchtalk', 'eluvix'].includes(dependency)) {
    if (!failed) setDependencyUp(dependency, 'ok');
    else if (
      input.countsAsError !== false &&
      (input.errorStatus === 'timeout' ||
        input.errorStatus === 'network' ||
        input.errorStatus === 'error' ||
        Number(input.errorStatus) >= 500)
    ) {
      setDependencyUp(dependency, 'degraded');
    }
  }
}

/* ---------------- Rendering ---------------- */

function escapeLabel(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

function formatLabels(labels: Labels): string {
  const keys = Object.keys(labels).sort();
  if (keys.length === 0) return '';
  return `{${keys.map((k) => `${k}="${escapeLabel(labels[k])}"`).join(',')}}`;
}

export function renderPrometheusMetrics(
  extraGauges: Array<{ name: string; value: number; labels?: Labels }> = [],
): string {
  const lines: string[] = [];
  const seenTypes = new Set<string>();
  const declare = (name: string, type: string) => {
    if (seenTypes.has(name)) return;
    if (HELP[name]) lines.push(`# HELP ${name} ${HELP[name]}`);
    lines.push(`# TYPE ${name} ${type}`);
    seenTypes.add(name);
  };
  for (const s of counters.values()) {
    declare(s.name, 'counter');
    lines.push(`${s.name}${formatLabels(s.labels)} ${s.value}`);
  }
  for (const [key, s] of latency.entries()) {
    const name = key.slice(0, key.indexOf('{'));
    declare(name, 'summary');
    lines.push(`${name}_count${formatLabels(s.labels)} ${s.count}`);
    lines.push(`${name}_sum${formatLabels(s.labels)} ${(s.sumMs / 1000).toFixed(6)}`);
    lines.push(`${name}_max${formatLabels(s.labels)} ${(s.maxMs / 1000).toFixed(6)}`);
  }
  // Extra gauges (computed at scrape time) win over stored ones with
  // the same name+labels.
  const extraKeys = new Set(extraGauges.map((g) => keyOf(g.name, g.labels ?? {})));
  for (const s of gauges.values()) {
    if (extraKeys.has(keyOf(s.name, s.labels))) continue;
    declare(s.name, 'gauge');
    lines.push(`${s.name}${formatLabels(s.labels)} ${s.value}`);
  }
  for (const g of extraGauges) {
    declare(g.name, 'gauge');
    lines.push(`${g.name}${formatLabels(g.labels ?? {})} ${g.value}`);
  }
  return `${lines.join('\n')}\n`;
}

/** Test helper. */
export function resetMetricsForTests(): void {
  counters.clear();
  gauges.clear();
  latency.clear();
  seedKnownSeries();
}
