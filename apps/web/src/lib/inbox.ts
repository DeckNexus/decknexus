import crypto from 'node:crypto';
import path from 'node:path';
import { z } from 'zod';
import { type DeckNexusConfig, loadConfig } from './config';
import { loadJsonState, saveJsonState, withKeyedLock } from './state-file';

/**
 * Unified Approvals/Inbox state (Plan II §4.3, Slice B-owned).
 *
 * One state file (<stateDir>/inbox.json, atomic 0640 via state-file.ts,
 * fail-closed on corrupt state) holding:
 *  - accessRequests: stored network-access requests (previously these
 *    evaporated into a webhook + audit line). Approve = add requester to
 *    a granting group; deny records the decision. Both notify in-portal.
 *  - notifications: per-user in-portal notifications (read/unread).
 *  - prefs: per-user notification preferences.
 *  - keyLabels: pre-auth key label/purpose by key id (Headscale has no
 *    label field), so outstanding keys are identifiable.
 *
 * The queue item shape exposed by /api/inbox is generic and
 * Secretary-ready: { id, type, requester, evidence, createdAt,
 * actions: { approve, deny } } — a future Secretary agent can triage
 * the same queue the admin UI renders.
 */

export const AccessRequestStatusSchema = z.enum(['pending', 'approved', 'denied']);
export type AccessRequestStatus = z.infer<typeof AccessRequestStatusSchema>;

export const AccessRequestSchema = z.object({
  id: z.string().min(1).max(64),
  username: z.string().min(1).max(63),
  prefix: z.string().min(3).max(64),
  nodeName: z.string().max(128).optional(),
  reason: z.string().max(500).optional(),
  status: AccessRequestStatusSchema.default('pending'),
  createdAt: z.string(),
  decidedAt: z.string().optional(),
  decidedBy: z.string().max(63).optional(),
  grantedGroup: z.string().max(63).optional(),
  denyReason: z.string().max(500).optional(),
  webhookDelivered: z.boolean().optional(),
});
export type AccessRequest = z.infer<typeof AccessRequestSchema>;

export const InboxNotificationSchema = z.object({
  id: z.string().min(1).max(64),
  username: z.string().min(1).max(63),
  kind: z.string().min(1).max(64),
  title: z.string().min(1).max(200),
  body: z.string().max(1000).optional(),
  href: z.string().max(200).optional(),
  createdAt: z.string(),
  readAt: z.string().optional(),
});
export type InboxNotification = z.infer<typeof InboxNotificationSchema>;

export const NotificationPrefsSchema = z.object({
  accessDecisions: z.boolean().default(true),
  deviceAlerts: z.boolean().default(true),
  keyExpiry: z.boolean().default(true),
  adminQueue: z.boolean().default(true),
});
export type NotificationPrefs = z.infer<typeof NotificationPrefsSchema>;
export const DEFAULT_NOTIFICATION_PREFS: NotificationPrefs = {
  accessDecisions: true,
  deviceAlerts: true,
  keyExpiry: true,
  adminQueue: true,
};

export const KeyLabelSchema = z.object({
  label: z.string().max(120).default(''),
  purpose: z.string().max(300).default(''),
  owner: z.string().max(63),
  createdAt: z.string(),
});
export type KeyLabel = z.infer<typeof KeyLabelSchema>;

const InboxFileSchema = z.object({
  version: z.literal(1).default(1),
  accessRequests: z.array(AccessRequestSchema).max(2000).default([]),
  notifications: z.array(InboxNotificationSchema).max(5000).default([]),
  prefs: z.record(z.string(), NotificationPrefsSchema).default({}),
  keyLabels: z.record(z.string(), KeyLabelSchema).default({}),
});
type InboxFile = z.infer<typeof InboxFileSchema>;

const EMPTY: InboxFile = { version: 1, accessRequests: [], notifications: [], prefs: {}, keyLabels: {} };
const MAX_NOTIFICATIONS_PER_USER = 100;
const MAX_DECIDED_KEPT = 500;

export function inboxStatePath(cfg: DeckNexusConfig = loadConfig()): string {
  return path.join(cfg.stateDir, 'inbox.json');
}

function withInboxLock<T>(fn: () => Promise<T>): Promise<T> {
  return withKeyedLock('inbox', fn);
}

async function loadInbox(cfg: DeckNexusConfig): Promise<InboxFile> {
  return loadJsonState(inboxStatePath(cfg), InboxFileSchema, structuredClone(EMPTY));
}

async function mutateInbox<T>(cfg: DeckNexusConfig, fn: (state: InboxFile) => T): Promise<T> {
  return withInboxLock(async () => {
    const state = await loadInbox(cfg);
    const result = fn(state);
    // Bound growth: keep all pending + newest decided; cap notifications.
    const pending = state.accessRequests.filter((r) => r.status === 'pending');
    const decided = state.accessRequests
      .filter((r) => r.status !== 'pending')
      .sort((a, b) => (b.decidedAt || b.createdAt).localeCompare(a.decidedAt || a.createdAt))
      .slice(0, MAX_DECIDED_KEPT);
    state.accessRequests = [...pending, ...decided].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    const byUser = new Map<string, InboxNotification[]>();
    for (const n of state.notifications) {
      const list = byUser.get(n.username) || [];
      list.push(n);
      byUser.set(n.username, list);
    }
    state.notifications = [...byUser.values()].flatMap((list) =>
      list.sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, MAX_NOTIFICATIONS_PER_USER),
    );
    await saveJsonState(inboxStatePath(cfg), InboxFileSchema.parse(state));
    return result;
  });
}

/* ---------------- Access requests ---------------- */

export async function createAccessRequest(
  input: { username: string; prefix: string; nodeName?: string; reason?: string },
  cfg: DeckNexusConfig = loadConfig(),
): Promise<{ request: AccessRequest; duplicate: boolean }> {
  return mutateInbox(cfg, (state) => {
    const existing = state.accessRequests.find(
      (r) => r.status === 'pending' && r.username === input.username && r.prefix === input.prefix,
    );
    if (existing) return { request: existing, duplicate: true };
    const request: AccessRequest = {
      id: crypto.randomUUID(),
      username: input.username,
      prefix: input.prefix,
      nodeName: input.nodeName,
      reason: input.reason,
      status: 'pending',
      createdAt: new Date().toISOString(),
    };
    state.accessRequests.unshift(request);
    return { request, duplicate: false };
  });
}

export async function listAccessRequests(
  cfg: DeckNexusConfig = loadConfig(),
  opts: { username?: string; status?: AccessRequestStatus } = {},
): Promise<AccessRequest[]> {
  const state = await loadInbox(cfg);
  return state.accessRequests.filter(
    (r) => (!opts.username || r.username === opts.username) && (!opts.status || r.status === opts.status),
  );
}

export async function getAccessRequest(id: string, cfg: DeckNexusConfig = loadConfig()): Promise<AccessRequest | null> {
  const state = await loadInbox(cfg);
  return state.accessRequests.find((r) => r.id === id) || null;
}

export async function decideAccessRequest(
  id: string,
  decision: { status: 'approved' | 'denied'; decidedBy: string; grantedGroup?: string; denyReason?: string },
  cfg: DeckNexusConfig = loadConfig(),
): Promise<AccessRequest | null> {
  return mutateInbox(cfg, (state) => {
    const req = state.accessRequests.find((r) => r.id === id);
    if (req?.status !== 'pending') return null;
    req.status = decision.status;
    req.decidedAt = new Date().toISOString();
    req.decidedBy = decision.decidedBy;
    req.grantedGroup = decision.grantedGroup;
    req.denyReason = decision.denyReason;
    return { ...req };
  });
}

export async function markAccessRequestWebhook(
  id: string,
  delivered: boolean,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<void> {
  await mutateInbox(cfg, (state) => {
    const req = state.accessRequests.find((r) => r.id === id);
    if (req) req.webhookDelivered = delivered;
  });
}

/* ---------------- Notifications + prefs ---------------- */

export async function getNotificationPrefs(
  username: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<NotificationPrefs> {
  const state = await loadInbox(cfg);
  return state.prefs[username.toLowerCase()] || { ...DEFAULT_NOTIFICATION_PREFS };
}

export async function setNotificationPrefs(
  username: string,
  prefs: NotificationPrefs,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<NotificationPrefs> {
  return mutateInbox(cfg, (state) => {
    state.prefs[username.toLowerCase()] = NotificationPrefsSchema.parse(prefs);
    return state.prefs[username.toLowerCase()];
  });
}

/** Add an in-portal notification, honoring the recipient's prefs.
 *  Returns true when stored (false when suppressed by prefs). */
export async function pushNotification(
  input: { username: string; kind: string; title: string; body?: string; href?: string },
  cfg: DeckNexusConfig = loadConfig(),
): Promise<boolean> {
  return mutateInbox(cfg, (state) => {
    const prefs = state.prefs[input.username.toLowerCase()] || DEFAULT_NOTIFICATION_PREFS;
    const gate: Record<string, boolean> = {
      'access.approved': prefs.accessDecisions,
      'access.denied': prefs.accessDecisions,
      'access.requested': prefs.adminQueue,
      'device.quarantined': prefs.deviceAlerts,
      'device.key_expiring': prefs.keyExpiry,
    };
    if (gate[input.kind] === false) return false;
    state.notifications.unshift({
      id: crypto.randomUUID(),
      username: input.username,
      kind: input.kind,
      title: input.title,
      body: input.body,
      href: input.href,
      createdAt: new Date().toISOString(),
    });
    return true;
  });
}

export async function listNotifications(
  username: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<InboxNotification[]> {
  const state = await loadInbox(cfg);
  return state.notifications
    .filter((n) => n.username.toLowerCase() === username.toLowerCase())
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function markNotificationsRead(
  username: string,
  ids: string[] | 'all',
  cfg: DeckNexusConfig = loadConfig(),
): Promise<number> {
  return mutateInbox(cfg, (state) => {
    let count = 0;
    const now = new Date().toISOString();
    for (const n of state.notifications) {
      if (n.username.toLowerCase() !== username.toLowerCase() || n.readAt) continue;
      if (ids === 'all' || ids.includes(n.id)) {
        n.readAt = now;
        count++;
      }
    }
    return count;
  });
}

/* ---------------- Pre-auth key labels ---------------- */

/** Headscale pre-auth key ids are numeric; anything else (incl.
 *  '__proto__'/'constructor') can never be a key-label key. */
export const KEY_ID_PATTERN = /^\d{1,20}$/;

export async function setKeyLabel(
  keyId: string,
  input: { label: string; purpose: string; owner: string },
  cfg: DeckNexusConfig = loadConfig(),
): Promise<KeyLabel> {
  if (!KEY_ID_PATTERN.test(keyId)) throw new Error(`Invalid pre-auth key id: ${keyId}`);
  return mutateInbox(cfg, (state) => {
    const record: KeyLabel = { ...input, createdAt: new Date().toISOString() };
    // Map rebuild so the property name is never a raw user-controlled
    // write (same pattern as quarantine.ts).
    const byId = new Map(Object.entries(state.keyLabels));
    byId.set(keyId, record);
    state.keyLabels = Object.fromEntries(byId) as Record<string, KeyLabel>;
    return record;
  });
}

export async function listKeyLabels(
  owner: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<Record<string, KeyLabel>> {
  const state = await loadInbox(cfg);
  return Object.fromEntries(
    Object.entries(state.keyLabels).filter(([, v]) => v.owner.toLowerCase() === owner.toLowerCase()),
  );
}

export async function deleteKeyLabel(keyId: string, cfg: DeckNexusConfig = loadConfig()): Promise<void> {
  if (!KEY_ID_PATTERN.test(keyId)) return;
  await mutateInbox(cfg, (state) => {
    const byId = new Map(Object.entries(state.keyLabels));
    if (byId.delete(keyId)) {
      state.keyLabels = Object.fromEntries(byId) as Record<string, KeyLabel>;
    }
  });
}
