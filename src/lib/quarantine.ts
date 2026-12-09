import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { loadConfig, type DeckNexusConfig } from './config';
import { HeadscaleClient, sanitizeHeadscaleUsername, type HeadscaleNode } from './headscale';
import type { SessionUser } from './session';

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

let stateLock: Promise<unknown> = Promise.resolve();

export function withDeviceStateLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = stateLock.then(fn, fn);
  stateLock = next.catch(() => undefined);
  return next;
}

export function userReleaseTag(username: string): string {
  return `tag:user-${sanitizeHeadscaleUsername(username)}`.slice(0, 63);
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
  if (!rawUser || rawUser === 'tagged-devices') {
    return rawUser;
  }
  try {
    return sanitizeHeadscaleUsername(rawUser);
  } catch {
    return rawUser;
  }
}

export async function loadQuarantineMap(
  cfg: DeckNexusConfig = loadConfig()
): Promise<Record<string, QuarantineRecord>> {
  try {
    const raw = await fs.readFile(cfg.deviceStatePath, 'utf8');
    const parsed = QuarantineFileSchema.parse(JSON.parse(raw));
    return parsed.records;
  } catch (err: unknown) {
    if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT') {
      return {};
    }
    throw err;
  }
}

async function saveQuarantineMap(
  records: Record<string, QuarantineRecord>,
  cfg: DeckNexusConfig = loadConfig()
): Promise<void> {
  const validated = QuarantineFileSchema.parse({ version: 1, records });
  await fs.mkdir(path.dirname(cfg.deviceStatePath), { recursive: true, mode: 0o750 });
  const tmpPath = `${cfg.deviceStatePath}.tmp.${process.pid}.${crypto.randomUUID()}`;
  await fs.writeFile(tmpPath, JSON.stringify(validated, null, 2) + '\n', { mode: 0o640 });
  await fs.rename(tmpPath, cfg.deviceStatePath);
}

export async function upsertQuarantineRecord(
  record: QuarantineRecord,
  cfg: DeckNexusConfig = loadConfig()
): Promise<Record<string, QuarantineRecord>> {
  return withDeviceStateLock(async () => {
    const records = await loadQuarantineMap(cfg);
    records[record.nodeId] = QuarantineRecordSchema.parse(record);
    await saveQuarantineMap(records, cfg);
    return records;
  });
}

export async function removeQuarantineRecord(
  nodeId: string,
  cfg: DeckNexusConfig = loadConfig()
): Promise<Record<string, QuarantineRecord>> {
  return withDeviceStateLock(async () => {
    const records = await loadQuarantineMap(cfg);
    if (nodeId in records) {
      delete records[nodeId];
      await saveQuarantineMap(records, cfg);
    }
    return records;
  });
}

export async function assertUserCanEnrollDevice(
  hs: HeadscaleClient,
  cfg: DeckNexusConfig,
  user: SessionUser,
  opts: { includeUnusedPreAuthKeys: boolean }
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  if (user.isAdmin) {
    return { ok: true };
  }

  const owner = sanitizeHeadscaleUsername(user.username);
  const [allNodes, qMap] = await Promise.all([
    hs.listNodes(),
    loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>)),
  ]);

  const ownedNodes = allNodes.filter((n) => effectiveNodeOwner(n, qMap[n.id]) === owner);
  if (ownedNodes.some((n) => isNodeQuarantined(n, qMap[n.id]))) {
    return {
      ok: false,
      status: 403,
      error:
        'Device enrollment is suspended while one of your devices is quarantined. Contact an administrator.',
    };
  }

  let activeUnusedPreAuthKeys = 0;
  if (opts.includeUnusedPreAuthKeys) {
    const now = Date.now();
    const keys = await hs.listPreAuthKeys(user.username).catch(() => []);
    activeUnusedPreAuthKeys = keys.filter(
      (k) => !k.used && (!k.expiration || Date.parse(k.expiration) > now)
    ).length;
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
