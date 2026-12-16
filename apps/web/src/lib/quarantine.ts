import { z } from 'zod';
import { type DeckNexusConfig, loadConfig } from './config';
import type { HeadscaleClient, HeadscaleNode } from './headscale';
import { sanitizeHeadscaleUsername, userReleaseTagFor } from './ident';
import type { SessionUser } from './session';
import { loadJsonState, saveJsonState, withKeyedLock } from './state-file';

export const QuarantineStatusSchema = z.enum(['quarantined', 'blocked', 'released']);
export type QuarantineStatus = z.infer<typeof QuarantineStatusSchema>;

export const QuarantineRecordSchema = z.object({
  nodeId: z.string().regex(/^\d+$/),
  originalOwner: z.string().min(1).max(63),
  previousTags: z.array(z.string()).default([]),
  status: QuarantineStatusSchema,
  updatedAt: z.string(),
});
export type QuarantineRecord = z.infer<typeof QuarantineRecordSchema>;

const QuarantineFileSchema = z.object({
  version: z.literal(1).default(1),
  records: z.record(z.string(), QuarantineRecordSchema).default({}),
});

export function withDeviceStateLock<T>(fn: () => Promise<T>): Promise<T> {
  return withKeyedLock('device-state', fn);
}

/** Tag-safe, injective release tag (plan §4.5). Plain names unchanged. */
export function userReleaseTag(username: string): string {
  return userReleaseTagFor(username);
}

export function isNodeQuarantined(node: HeadscaleNode, record?: QuarantineRecord): boolean {
  const tags = [...node.forcedTags, ...node.validTags].map((t) => t.toLowerCase());
  if (tags.includes('tag:quarantined')) return true;
  return record?.status === 'quarantined' || record?.status === 'blocked';
}

export function effectiveNodeOwner(node: HeadscaleNode, record?: QuarantineRecord): string {
  const rawUser = node.user?.trim().toLowerCase() || '';
  if (record?.originalOwner && (!rawUser || rawUser === 'tagged-devices')) {
    return record.originalOwner.trim().toLowerCase();
  }
  if (!rawUser || rawUser === 'tagged-devices') return rawUser;
  try {
    return sanitizeHeadscaleUsername(rawUser);
  } catch {
    return rawUser;
  }
}

/** Fail-closed: ENOENT = empty, corrupt/unreadable throws StateLoadError. */
export async function loadQuarantineMap(
  cfg: DeckNexusConfig = loadConfig(),
): Promise<Record<string, QuarantineRecord>> {
  const data = await loadJsonState(cfg.deviceStatePath, QuarantineFileSchema, {
    version: 1 as const,
    records: {},
  });
  return data.records;
}

async function saveQuarantineMap(records: Record<string, QuarantineRecord>, cfg: DeckNexusConfig): Promise<void> {
  const validated = QuarantineFileSchema.parse({ version: 1, records });
  await saveJsonState(cfg.deviceStatePath, validated);
}

export async function upsertQuarantineRecord(
  record: QuarantineRecord,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<Record<string, QuarantineRecord>> {
  return withDeviceStateLock(async () => {
    const parsed = QuarantineRecordSchema.parse(record);
    // nodeId is schema-constrained to ^\d+$ (so '__proto__'/'constructor'
    // can never be a key); assert again at the write site and go through a
    // Map so the property name is never a raw user-controlled write.
    if (!/^\d+$/.test(parsed.nodeId)) throw new Error(`Invalid quarantine nodeId: ${parsed.nodeId}`);
    const byId = new Map(Object.entries(await loadQuarantineMap(cfg)));
    byId.set(parsed.nodeId, parsed);
    const records = Object.fromEntries(byId) as Record<string, QuarantineRecord>;
    await saveQuarantineMap(records, cfg);
    return records;
  });
}

export async function removeQuarantineRecord(
  nodeId: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<Record<string, QuarantineRecord>> {
  return withDeviceStateLock(async () => {
    const byId = new Map(Object.entries(await loadQuarantineMap(cfg)));
    if (/^\d+$/.test(nodeId) && byId.delete(nodeId)) {
      const records = Object.fromEntries(byId) as Record<string, QuarantineRecord>;
      await saveQuarantineMap(records, cfg);
      return records;
    }
    return Object.fromEntries(byId) as Record<string, QuarantineRecord>;
  });
}

/**
 * Enrollment gate. Fail-closed on state/upstream errors (throws; callers
 * map to 503/502) — a degraded read must never look like "not quarantined"
 * or "zero unused keys" (plan §4.2). Serialized per user so gate+mint
 * cannot race past the device cap when the caller uses withEnrollmentLock.
 */
export async function assertUserCanEnrollDevice(
  hs: HeadscaleClient,
  cfg: DeckNexusConfig,
  user: SessionUser,
  opts: { includeUnusedPreAuthKeys: boolean },
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  if (user.isAdmin) return { ok: true };
  const owner = sanitizeHeadscaleUsername(user.username);
  const [allNodes, qMap] = await Promise.all([hs.listNodes(), loadQuarantineMap(cfg)]);

  const ownedNodes = allNodes.filter((n) => effectiveNodeOwner(n, qMap[n.id]) === owner);
  if (ownedNodes.some((n) => isNodeQuarantined(n, qMap[n.id]))) {
    return {
      ok: false,
      status: 403,
      error: 'Device enrollment is suspended while one of your devices is quarantined. Contact an administrator.',
    };
  }

  let activeUnusedPreAuthKeys = 0;
  if (opts.includeUnusedPreAuthKeys) {
    const now = Date.now();
    const keys = await hs.listPreAuthKeys(user.username); // throws -> fail closed
    activeUnusedPreAuthKeys = keys.filter((k) => !k.used && (!k.expiration || Date.parse(k.expiration) > now)).length;
  }

  if (ownedNodes.length + activeUnusedPreAuthKeys >= cfg.maxDevicesPerUser) {
    return {
      ok: false,
      status: 409,
      error: `Device limit reached (${cfg.maxDevicesPerUser} max devices including active unused keys). Remove an old deck first.`,
    };
  }
  return { ok: true };
}

export function withEnrollmentLock<T>(username: string, fn: () => Promise<T>): Promise<T> {
  return withKeyedLock(`enroll:${username.trim().toLowerCase()}`, fn);
}

/**
 * Verify-after-write for quarantine (plan §4.5): compare records against
 * live node tags; returns drift descriptions (empty = consistent).
 */
export function quarantineDrift(nodes: HeadscaleNode[], qMap: Record<string, QuarantineRecord>): string[] {
  const drift: string[] = [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const rec of Object.values(qMap)) {
    const node = byId.get(rec.nodeId);
    if (!node) {
      if (rec.status !== 'released') drift.push(`node ${rec.nodeId}: record ${rec.status} but node missing`);
      continue;
    }
    const tags = [...node.forcedTags, ...node.validTags].map((t) => t.toLowerCase());
    if ((rec.status === 'quarantined' || rec.status === 'blocked') && !tags.includes('tag:quarantined')) {
      drift.push(`node ${rec.nodeId}: record ${rec.status} but tag:quarantined missing on node`);
    }
    if (rec.status === 'released' && tags.includes('tag:quarantined')) {
      drift.push(`node ${rec.nodeId}: record released but tag:quarantined still on node`);
    }
  }
  return drift;
}
