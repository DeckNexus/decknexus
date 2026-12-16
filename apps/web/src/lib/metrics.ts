/**
 * Minimal in-process Prometheus metrics (WS2 §5.3): counters and
 * latency summaries for upstream calls, policy sync, and rate limiting.
 * Single-instance by design (see plan §5.5).
 */

type Labels = Record<string, string>;

interface Series {
  name: string;
  labels: Labels;
  value: number;
}

const counters = new Map<string, Series>();
const latency = new Map<string, { labels: Labels; count: number; sumMs: number; maxMs: number }>();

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
  for (const s of counters.values()) {
    if (!seenTypes.has(s.name)) {
      lines.push(`# TYPE ${s.name} counter`);
      seenTypes.add(s.name);
    }
    lines.push(`${s.name}${formatLabels(s.labels)} ${s.value}`);
  }
  for (const [key, s] of latency.entries()) {
    const name = key.slice(0, key.indexOf('{'));
    if (!seenTypes.has(name)) {
      lines.push(`# TYPE ${name} summary`);
      seenTypes.add(name);
    }
    lines.push(`${name}_count${formatLabels(s.labels)} ${s.count}`);
    lines.push(`${name}_sum${formatLabels(s.labels)} ${(s.sumMs / 1000).toFixed(6)}`);
    lines.push(`${name}_max${formatLabels(s.labels)} ${(s.maxMs / 1000).toFixed(6)}`);
  }
  for (const g of extraGauges) {
    if (!seenTypes.has(g.name)) {
      lines.push(`# TYPE ${g.name} gauge`);
      seenTypes.add(g.name);
    }
    lines.push(`${g.name}${formatLabels(g.labels ?? {})} ${g.value}`);
  }
  return lines.join('\n') + '\n';
}

/** Test helper. */
export function resetMetricsForTests(): void {
  counters.clear();
  latency.clear();
}
