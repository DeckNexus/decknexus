import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { type DeckNexusConfig, loadConfig } from './config';
import { logger } from './logger';
import { saveJsonState } from './state-file';

/**
 * Webhook notifications (Plan I §7.4, §11 Q6: webhook transport).
 *
 * Delivery is best-effort and never throws into the caller's mutation path:
 * `notify()` resolves with a result object describing whether the event was
 * delivered, skipped (no webhook configured), or failed. Callers that care
 * (invite / password-reset token delivery) must check `delivered`.
 *
 * Config (validated in src/lib/config.ts; opts.env overrides for tests):
 *   DECKNEXUS_WEBHOOK_URL     POST target; unset = notifications disabled
 *   DECKNEXUS_WEBHOOK_SECRET  REQUIRED when a URL is set (payloads can
 *                             carry invite/reset tokens); requests carry
 *                             `x-decknexus-signature: sha256=<hex>` over
 *                             the exact JSON body bytes.
 *
 * Payload: { type, ts, portal, ...eventFields }. Token-bearing events
 * (user.invited, auth.password_reset) include the single-use token + URL so
 * the operator's mailer/chat bridge can deliver it; treat the webhook
 * endpoint as a trusted secret-bearing channel.
 */
/**
 * Shared webhook signer: HMAC-SHA256 over the exact JSON body bytes.
 * This is a message-authentication signature, not password storage —
 * the single sink for every webhook call site (notify + status test).
 */
export function signWebhookBody(secret: string, body: string): string {
  // codeql[js/insufficient-password-hash]
  return crypto.createHmac('sha256', secret).update(body).digest('hex');
}

export type NotificationEventType =
  | 'device.new'
  | 'device.quarantined'
  | 'device.blocked'
  | 'device.bulk_action'
  | 'acl.changed'
  | 'access.requested'
  | 'device.key_expiring'
  | 'watch.pairing_complete'
  | 'user.invited'
  | 'auth.password_reset'
  | 'route.approved'
  | 'route.rejected';

export interface NotificationResult {
  delivered: boolean;
  skipped?: boolean;
  status?: number;
  error?: string;
}

export interface NotifyOptions {
  env?: Record<string, string | undefined>;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export async function notify(
  type: NotificationEventType,
  fields: Record<string, unknown> = {},
  opts: NotifyOptions = {},
): Promise<NotificationResult> {
  const env = opts.env;
  let url = '';
  let secretFromCfg = '';
  let portalFromCfg = '';
  if (env) {
    url = (env.DECKNEXUS_WEBHOOK_URL || '').trim();
  } else {
    try {
      const cfg = loadConfig();
      url = cfg.webhookUrl;
      secretFromCfg = cfg.webhookSecret;
      portalFromCfg = cfg.portalName;
    } catch {
      return { delivered: false, error: 'Invalid DeckNexus configuration' };
    }
  }
  if (!url) return { delivered: false, skipped: true };

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { delivered: false, error: 'DECKNEXUS_WEBHOOK_URL is not a valid URL' };
  }
  const loopback = ['127.0.0.1', 'localhost', '::1'].includes(parsed.hostname.toLowerCase());
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
    return {
      delivered: false,
      error: 'Refusing cleartext http:// webhook to non-loopback host; use https://',
    };
  }

  const body = JSON.stringify({
    type,
    ts: new Date().toISOString(),
    portal: (env?.DECKNEXUS_PORTAL_NAME || portalFromCfg || 'DeckNexus').trim(),
    ...fields,
  });
  const secret = (env?.DECKNEXUS_WEBHOOK_SECRET || secretFromCfg || '').trim();
  if (!secret) {
    return {
      delivered: false,
      error: 'DECKNEXUS_WEBHOOK_SECRET is required when DECKNEXUS_WEBHOOK_URL is set; refusing unsigned webhook',
    };
  }
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (secret) {
    const sig = signWebhookBody(secret, body);
    headers['x-decknexus-signature'] = `sha256=${sig}`;
  }

  const fetchFn = opts.fetchFn ?? fetch;
  try {
    const res = await fetchFn(url, {
      method: 'POST',
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(opts.timeoutMs ?? 5_000),
    });
    // Drain (capped) so the socket can be reused/closed cleanly without
    // buffering an unbounded response body.
    if (res.body) {
      const reader = res.body.getReader();
      let drained = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        drained += value?.byteLength ?? 0;
        if (drained > 65_536) {
          await reader.cancel().catch(() => undefined);
          break;
        }
      }
    }
    if (!res.ok) {
      return { delivered: false, status: res.status, error: `Webhook HTTP ${res.status}` };
    }
    return { delivered: true, status: res.status };
  } catch (err) {
    return {
      delivered: false,
      error: err instanceof Error ? err.message : 'Webhook delivery failed',
    };
  }
}

export interface ExpiringDevice {
  nodeId: string;
  nodeName: string;
  owner: string;
  expiry: string;
  daysRemaining: number;
  /** 7 or 1 — the warning threshold this device has crossed. */
  thresholdDays: 7 | 1;
}

/**
 * Pure expiry-warning selector (§7.4: 7d/1d warnings). A device is reported
 * once per call at the tightest threshold it has crossed; already-expired
 * devices are excluded (they need re-auth, not a warning). Scheduling /
 * de-duplication across runs is the caller's job — see report notes.
 */
export function findExpiringDevices(
  nodes: Array<{ id: string; givenName?: string; name?: string; user?: string; expiry?: string }>,
  now: Date = new Date(),
): ExpiringDevice[] {
  const out: ExpiringDevice[] = [];
  for (const n of nodes) {
    if (!n.expiry) continue;
    const expiryMs = Date.parse(n.expiry);
    if (!Number.isFinite(expiryMs)) continue;
    const msRemaining = expiryMs - now.getTime();
    if (msRemaining <= 0) continue;
    const daysRemaining = msRemaining / 86_400_000;
    if (daysRemaining > 7) continue;
    out.push({
      nodeId: String(n.id),
      nodeName: n.givenName || n.name || String(n.id),
      owner: n.user || '',
      expiry: n.expiry,
      daysRemaining: Math.round(daysRemaining * 10) / 10,
      thresholdDays: daysRemaining <= 1 ? 1 : 7,
    });
  }
  return out.sort((a, b) => a.daysRemaining - b.daysRemaining);
}

/** Fire one `device.key_expiring` webhook per expiring device. */
export async function notifyExpiringDevices(
  nodes: Array<{ id: string; givenName?: string; name?: string; user?: string; expiry?: string }>,
  opts: NotifyOptions & { now?: Date } = {},
): Promise<{ warnings: ExpiringDevice[]; results: NotificationResult[] }> {
  const warnings = findExpiringDevices(nodes, opts.now ?? new Date());
  const results: NotificationResult[] = [];
  for (const w of warnings) {
    results.push(await notify('device.key_expiring', { ...w }, opts));
  }
  return { warnings, results };
}

// --- Expiry notification dedup + scheduling (integration seam 6) ---

interface ExpiryNotifyState {
  version: 1;
  notified: Record<string, string>;
}

async function loadJsonFile<T>(file: string, fallback: T): Promise<T> {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8')) as T;
  } catch {
    return fallback;
  }
}
async function saveJsonFile(file: string, data: unknown): Promise<void> {
  await saveJsonState(file, data);
}

export function expiryNotifyStatePath(cfg: DeckNexusConfig): string {
  return path.join(cfg.stateDir, 'expiry-notifications.json');
}

/**
 * Notify expiring devices once per (device, threshold, expiry) — dedup
 * state on disk so restarts/daily runs don't re-notify. Only delivered
 * notifications are recorded; skipped/failed retry on the next run.
 */
export async function runExpiryNotificationCheck(
  cfg: DeckNexusConfig,
  nodes: Array<{ id: string; givenName?: string; name?: string; user?: string; expiry?: string }>,
  opts: NotifyOptions & { now?: Date } = {},
): Promise<{ warnings: ExpiringDevice[]; notified: number }> {
  const warnings = findExpiringDevices(nodes, opts.now ?? new Date());
  const file = expiryNotifyStatePath(cfg);
  const state = await loadJsonFile<ExpiryNotifyState>(file, { version: 1, notified: {} });
  let notified = 0;
  let changed = false;
  for (const w of warnings) {
    const key = `${w.nodeId}:${w.thresholdDays}:${w.expiry}`;
    if (state.notified[key]) continue;
    const res = await notify('device.key_expiring', { ...w }, opts);
    if (res.delivered) {
      state.notified[key] = new Date().toISOString();
      notified += 1;
      changed = true;
    }
  }
  // Prune entries whose expiry has passed.
  const nowMs = Date.now();
  for (const key of Object.keys(state.notified)) {
    const expiry = key.split(':').slice(2).join(':');
    if (Date.parse(expiry) <= nowMs) {
      delete state.notified[key];
      changed = true;
    }
  }
  if (changed)
    await saveJsonFile(file, state).catch((err) => logger.warn('expiry notify state save failed', { error: err }));
  return { warnings, notified };
}

let expiryTimer: ReturnType<typeof setInterval> | null = null;

/** Periodic expiry check; failures never crash startup or the process. */
export function startExpiryNotifier(
  cfg: DeckNexusConfig,
  listNodes: () => Promise<Array<{ id: string; givenName?: string; name?: string; user?: string; expiry?: string }>>,
  intervalMs = 6 * 60 * 60 * 1000,
): void {
  if (expiryTimer) return;
  const tick = async () => {
    try {
      if (!cfg.webhookUrl || !cfg.headscaleApiKey) return;
      const nodes = await listNodes();
      const { notified } = await runExpiryNotificationCheck(cfg, nodes);
      if (notified > 0) logger.info('device expiry notifications sent', { notified });
    } catch (err) {
      logger.warn('expiry notification check failed; will retry', { error: err });
    }
  };
  expiryTimer = setInterval(() => void tick(), intervalMs);
  expiryTimer.unref?.();
  setTimeout(() => void tick(), 30_000).unref?.();
}

// --- Watch pairing completion detection ---

interface WatchSeenState {
  version: 1;
  users: Record<string, string[]>;
}

/**
 * Detect newly paired watch devices for a user (pairing completion has no
 * upstream callback; GET /api/watches polling is the observation point).
 * First observation baselines existing devices without notifying.
 * Returns device ids that newly appeared (and fires the webhook).
 */
export async function detectNewWatchDevices(
  cfg: DeckNexusConfig,
  username: string,
  deviceIds: string[],
  opts: NotifyOptions = {},
): Promise<string[]> {
  const file = path.join(cfg.stateDir, 'watch-pairing-seen.json');
  const state = await loadJsonFile<WatchSeenState>(file, { version: 1, users: {} });
  const key = username.trim().toLowerCase();
  const known = state.users[key];
  if (!known) {
    state.users[key] = deviceIds;
    await saveJsonFile(file, state).catch(() => undefined);
    return [];
  }
  const fresh = deviceIds.filter((id) => !known.includes(id));
  if (fresh.length > 0) {
    state.users[key] = Array.from(new Set([...known, ...deviceIds]));
    await saveJsonFile(file, state).catch(() => undefined);
    for (const deviceId of fresh) {
      void notify('watch.pairing_complete', { username, deviceId }, opts);
    }
  }
  return fresh;
}
