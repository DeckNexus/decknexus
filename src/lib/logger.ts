/**
 * Structured JSON logger (WS2 §5.3). One JSON object per line to stdout so
 * journald / container log drivers can index fields. Secrets are redacted
 * by key name and by common credential shapes in string values.
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const SECRET_KEY_RE =
  /(pass(word)?|secret|token|api[-_]?key|authkey|authorization|cookie|credential|private[-_]?key)/i;
const SECRET_VALUE_RES: Array<[RegExp, string]> = [
  [/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[redacted]'],
  [/(hskey-[A-Za-z0-9-]*)/g, '[redacted]'],
  [/(elx_[A-Za-z0-9._-]+)/g, '[redacted]'],
  [/((?:password|secret|token|api[_-]?key)\s*[:=]\s*)\S+/gi, '$1[redacted]'],
];

export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[truncated]';
  if (typeof value === 'string') {
    let out = value;
    for (const [re, repl] of SECRET_VALUE_RES) out = out.replace(re, repl);
    return out.length > 2000 ? `${out.slice(0, 2000)}…` : out;
  }
  if (value instanceof Error) {
    return { name: value.name, message: redactValue(value.message, depth + 1) };
  }
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SECRET_KEY_RE.test(k) ? '[redacted]' : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

export interface LogFields {
  [key: string]: unknown;
}

function emit(level: LogLevel, msg: string, fields?: LogFields): void {
  const record = {
    ts: new Date().toISOString(),
    level,
    service: 'decknexus',
    msg,
    ...(fields ? (redactValue(fields) as Record<string, unknown>) : {}),
  };
  const line = JSON.stringify(record);
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
}

export const logger = {
  debug: (msg: string, fields?: LogFields) => emit('debug', msg, fields),
  info: (msg: string, fields?: LogFields) => emit('info', msg, fields),
  warn: (msg: string, fields?: LogFields) => emit('warn', msg, fields),
  error: (msg: string, fields?: LogFields) => emit('error', msg, fields),
};

let requestCounter = 0;

/** Request id from an inbound header when sane, else generated. */
export function requestIdFrom(req?: Request): string {
  const inbound = req?.headers.get('x-request-id')?.trim();
  if (inbound && /^[A-Za-z0-9._-]{1,64}$/.test(inbound)) return inbound;
  requestCounter = (requestCounter + 1) % 1_000_000;
  return `req-${Date.now().toString(36)}-${requestCounter.toString(36)}-${Math.random()
    .toString(36)
    .slice(2, 8)}`;
}
