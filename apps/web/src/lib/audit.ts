import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { type DeckNexusConfig, loadConfig } from './config';
import { logger, redactValue, requestIdFrom } from './logger';
import { incCounter } from './metrics';

/**
 * Audit log (WS2 §5.1, Plan II P2-12). Every security-relevant action
 * emits one structured JSON event to stdout (journald) and appends it to
 * a JSONL file in the state directory, read via readAuditEvents().
 * Persisted events form a SHA-256 hash chain (prevHash/hash, assigned by
 * the single append writer) so tampering/reordering is detectable, the
 * file rotates at cfg.auditMaxBytes keeping 3 generations, and the
 * reader tail-reads instead of loading the whole file.
 */

export type AuditOutcome = 'success' | 'failure' | 'denied';

export interface AuditEvent {
  ts: string;
  /** Hash-chain fields, present on persisted events (assigned at append). */
  prevHash?: string;
  hash?: string;
  actor: string;
  action: string;
  target?: string;
  sourceIp?: string;
  requestId?: string;
  outcome: AuditOutcome;
  detail?: Record<string, unknown>;
}

export interface AuditInput {
  actor: string;
  action: string;
  target?: string;
  sourceIp?: string;
  requestId?: string;
  outcome?: AuditOutcome;
  detail?: Record<string, unknown>;
}

const MAX_RING = 1000;

/**
 * Strip control characters (incl. CR/LF) and cap length on every string
 * that lands in the audit record, so user-influenced fields (actor, target,
 * detail values) cannot forge additional log lines or bloat the file. The
 * record is additionally JSON-encoded as a single line at write time.
 */
function sanitizeAuditValue(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') {
    // biome-ignore lint/suspicious/noControlCharactersInRegex: stripping control chars is the point
    return value.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 512);
  }
  if (Array.isArray(value)) return depth > 4 ? [] : value.slice(0, 32).map((v) => sanitizeAuditValue(v, depth + 1));
  if (value && typeof value === 'object') {
    if (depth > 4) return {};
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .slice(0, 32)
        .map(([k, v]) => [sanitizeAuditValue(k) as string, sanitizeAuditValue(v, depth + 1)]),
    );
  }
  return value;
}
const ring: AuditEvent[] = [];
let appendChain: Promise<unknown> = Promise.resolve();
const AUDIT_KEEP_GENERATIONS = 3;
/** Last persisted event hash per file path (single-writer chain state). */
const lastHashByPath = new Map<string, string>();

function hashAuditEvent(event: AuditEvent, prevHash: string): string {
  const { hash: _hash, prevHash: _prev, ...rest } = event;
  return crypto.createHash('sha256').update(prevHash).update('\n').update(JSON.stringify(rest)).digest('hex');
}

/** Verify a sequence of persisted events (oldest first) against the chain. */
export function verifyAuditChain(events: AuditEvent[]): { ok: boolean; brokenAt?: number } {
  let prev = '';
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (!e.hash) continue; // pre-chain legacy line
    if ((e.prevHash ?? '') !== prev && prev !== '') return { ok: false, brokenAt: i };
    if (hashAuditEvent(e, e.prevHash ?? '') !== e.hash) return { ok: false, brokenAt: i };
    prev = e.hash;
  }
  return { ok: true };
}

async function readTailText(filePath: string, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  const handle = await fs.open(filePath, 'r');
  try {
    const stat = await handle.stat();
    const start = Math.max(0, stat.size - maxBytes);
    const length = stat.size - start;
    const buf = Buffer.alloc(length);
    await handle.read(buf, 0, length, start);
    let text = buf.toString('utf8');
    if (start > 0) {
      // Drop the partial first line.
      const nl = text.indexOf('\n');
      text = nl >= 0 ? text.slice(nl + 1) : '';
    }
    return { text, truncated: start > 0 };
  } finally {
    await handle.close();
  }
}

async function initLastHash(filePath: string): Promise<string> {
  const known = lastHashByPath.get(filePath);
  if (known !== undefined) return known;
  let last = '';
  try {
    const { text } = await readTailText(filePath, 65_536);
    const lines = text.split('\n').filter((l) => l.trim());
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        const parsed = JSON.parse(lines[i]) as AuditEvent;
        if (typeof parsed.hash === 'string') {
          last = parsed.hash;
          break;
        }
      } catch {
        // torn line; keep scanning
      }
    }
  } catch {
    last = '';
  }
  lastHashByPath.set(filePath, last);
  return last;
}

async function rotateIfNeeded(filePath: string, incomingBytes: number, maxBytes: number): Promise<void> {
  let size = 0;
  try {
    size = (await fs.stat(filePath)).size;
  } catch {
    return;
  }
  if (size === 0 || size + incomingBytes <= maxBytes) return;
  for (let gen = AUDIT_KEEP_GENERATIONS; gen >= 1; gen--) {
    const from = gen === 1 ? filePath : `${filePath}.${gen - 1}`;
    const to = `${filePath}.${gen}`;
    await fs.rename(from, to).catch(() => undefined);
  }
}

export function auditLogPath(cfg: DeckNexusConfig = loadConfig()): string {
  return cfg.auditLogPath;
}

/**
 * Record an audit event. Never throws into the caller's path: a failed
 * append is logged loudly and counted, but does not roll back the action
 * that already happened.
 */
export function audit(input: AuditInput, cfg?: DeckNexusConfig): AuditEvent {
  const event: AuditEvent = {
    ts: new Date().toISOString(),
    actor: sanitizeAuditValue(input.actor) as string,
    action: sanitizeAuditValue(input.action) as string,
    ...(input.target ? { target: sanitizeAuditValue(input.target) as string } : {}),
    ...(input.sourceIp ? { sourceIp: sanitizeAuditValue(input.sourceIp) as string } : {}),
    ...(input.requestId ? { requestId: sanitizeAuditValue(input.requestId) as string } : {}),
    outcome: input.outcome ?? 'success',
    ...(input.detail ? { detail: sanitizeAuditValue(redactValue(input.detail)) as Record<string, unknown> } : {}),
  };
  ring.push(event);
  if (ring.length > MAX_RING) ring.splice(0, ring.length - MAX_RING);
  incCounter('decknexus_audit_events_total', { action: event.action, outcome: event.outcome });
  logger.info('audit', { audit: event });

  let filePath: string | null = null;
  let maxBytes = 10 * 1024 * 1024;
  try {
    const resolved = cfg ?? loadConfig();
    filePath = auditLogPath(resolved);
    maxBytes = resolved.auditMaxBytes;
  } catch {
    // No writable audit file (config unreadable): that is an audit
    // write failure, not a silent drop — count it like an append error.
    filePath = null;
    incCounter('decknexus_audit_append_failures_total');
  }
  if (filePath) {
    const target = filePath;
    appendChain = appendChain
      .then(async () => {
        await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o750 });
        const prevHash = await initLastHash(target);
        event.prevHash = prevHash;
        event.hash = hashAuditEvent(event, prevHash);
        const line = JSON.stringify(event) + '\n';
        await rotateIfNeeded(target, Buffer.byteLength(line), maxBytes);
        // Path is operator configuration only (cfg.auditLogPath, resolved
        // absolute in config.ts); content is the sanitized, JSON-encoded
        // single-line audit record above. Recording who did what is the
        // purpose of this file.
        // codeql[js/http-to-file-access]
        await fs.appendFile(target, line, { mode: 0o640 });
        lastHashByPath.set(target, event.hash);
      })
      .catch((err) => {
        incCounter('decknexus_audit_append_failures_total');
        logger.error('audit append failed', { path: target, error: err });
      });
  }
  return event;
}

/** Convenience: audit with request context (ip + request id) filled in. */
export function auditFromRequest(
  req: Request | undefined,
  sourceIp: string | undefined,
  input: AuditInput,
  cfg?: DeckNexusConfig,
): AuditEvent {
  return audit(
    {
      ...input,
      sourceIp: input.sourceIp ?? sourceIp,
      requestId: input.requestId ?? (req ? requestIdFrom(req) : undefined),
    },
    cfg,
  );
}

export interface ReadAuditOptions {
  limit?: number;
  action?: string;
  actor?: string;
  since?: string;
}

/**
 * Reader for the admin audit viewer. Reads the JSONL file (newest last on
 * disk), returns newest first. Falls back to the in-memory ring when the
 * file does not exist yet.
 */
export async function readAuditEvents(
  opts: ReadAuditOptions = {},
  cfg: DeckNexusConfig = loadConfig(),
): Promise<AuditEvent[]> {
  const limit = Math.min(Math.max(opts.limit ?? 200, 1), 5000);
  const matches = (e: AuditEvent): boolean =>
    (!opts.action || e.action === opts.action) &&
    (!opts.actor || e.actor.toLowerCase() === opts.actor.toLowerCase()) &&
    (!opts.since || e.ts >= opts.since);
  const parseLines = (text: string): AuditEvent[] => {
    const out: AuditEvent[] = [];
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as AuditEvent;
        if (parsed && typeof parsed.action === 'string' && typeof parsed.ts === 'string') out.push(parsed);
      } catch {
        // Skip torn/corrupt lines rather than failing the whole read.
      }
    }
    return out;
  };
  // Tail-read the live file first (window sized to the request, growing
  // x4 while filters starve the result, capped 32 MiB), then walk rotated
  // generations newest-to-oldest until the limit is satisfied. Never
  // loads an unbounded log into memory.
  const base = auditLogPath(cfg);
  const generations = [base, `${base}.1`, `${base}.2`, `${base}.3`];
  let events: AuditEvent[] = [];
  let sawAnyFile = false;
  for (const file of generations) {
    if (events.filter(matches).length >= limit) break;
    try {
      let window = Math.max(262_144, limit * 2048);
      let fileEvents: AuditEvent[] = [];
      for (;;) {
        const { text, truncated } = await readTailText(file, window);
        fileEvents = parseLines(text);
        const matchedHere = fileEvents.filter(matches).length + events.filter(matches).length;
        if (!truncated || matchedHere >= limit || window >= 32 * 1024 * 1024) break;
        window *= 4;
      }
      sawAnyFile = true;
      events = [...fileEvents, ...events];
    } catch (err) {
      if (!(err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT')) {
        throw err;
      }
    }
  }
  if (!sawAnyFile) events = [...ring];
  return events.filter(matches).slice(-limit).reverse();
}

/** Wait for queued appends (tests / graceful shutdown). */
export async function flushAuditLog(): Promise<void> {
  await appendChain.catch(() => undefined);
}

/** Test helper. */
export function recentAuditEventsForTests(): AuditEvent[] {
  return [...ring];
}

/** Alias matching the integration contract name. */
export const auditEvent = audit;

/** Map legacy Slice C outcome strings onto AuditOutcome, preserving raw. */
export function mapAuditOutcome(raw: string | undefined): { outcome: AuditOutcome; detail?: Record<string, unknown> } {
  if (!raw || raw === 'ok' || raw === 'success') return { outcome: 'success' };
  if (raw === 'partial') return { outcome: 'success', detail: { rawOutcome: raw } };
  if (raw === 'denied') return { outcome: 'denied' };
  return { outcome: 'failure', detail: { rawOutcome: raw } };
}
