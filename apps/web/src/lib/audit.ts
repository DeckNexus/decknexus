import fs from 'node:fs/promises';
import path from 'node:path';
import { type DeckNexusConfig, loadConfig } from './config';
import { logger, redactValue, requestIdFrom } from './logger';
import { incCounter } from './metrics';

/**
 * Audit log (WS2 §5.1). Every security-relevant action emits one structured
 * JSON event to stdout (journald) and appends it to an append-only JSONL
 * file in the state directory, which the admin audit viewer (another
 * slice) reads via readAuditEvents().
 */

export type AuditOutcome = 'success' | 'failure' | 'denied';

export interface AuditEvent {
  ts: string;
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
  try {
    filePath = auditLogPath(cfg ?? loadConfig());
  } catch {
    filePath = null;
  }
  if (filePath) {
    const target = filePath;
    appendChain = appendChain
      .then(async () => {
        await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o750 });
        // Path is operator configuration only (cfg.auditLogPath, resolved
        // absolute in config.ts); content is the sanitized, JSON-encoded
        // single-line audit record above. Recording who did what is the
        // purpose of this file.
        // codeql[js/http-to-file-access]
        await fs.appendFile(target, JSON.stringify(event) + '\n', { mode: 0o640 });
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
  let events: AuditEvent[] = [];
  try {
    const raw = await fs.readFile(auditLogPath(cfg), 'utf8');
    for (const line of raw.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as AuditEvent;
        if (parsed && typeof parsed.action === 'string' && typeof parsed.ts === 'string') {
          events.push(parsed);
        }
      } catch {
        // Skip torn/corrupt lines rather than failing the whole read.
      }
    }
  } catch (err) {
    if (!(err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT')) {
      throw err;
    }
    events = [...ring];
  }
  if (opts.action) events = events.filter((e) => e.action === opts.action);
  if (opts.actor) events = events.filter((e) => e.actor.toLowerCase() === (opts.actor as string).toLowerCase());
  if (opts.since) events = events.filter((e) => e.ts >= (opts.since as string));
  return events.slice(-limit).reverse();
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
