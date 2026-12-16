import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { z } from 'zod';

/**
 * Shared state-file primitives (WS1 §4.2, WS2 §5.2): atomic 0640 writes,
 * ENOENT-vs-corrupt distinction, and keyed in-process locks.
 *
 * Fail-closed contract: a missing file means "empty state"; a present but
 * unreadable/unparseable file throws StateLoadError so callers can refuse
 * mutations instead of compiling/pushing from a degraded read.
 */

export class StateLoadError extends Error {
  readonly statePath: string;
  constructor(statePath: string, cause: unknown) {
    super(
      `DeckNexus state file is unreadable or corrupt: ${statePath} (${
        cause instanceof Error ? cause.message : String(cause)
      }). Refusing to proceed from degraded state; inspect or repair the file.`,
    );
    this.name = 'StateLoadError';
    this.statePath = statePath;
  }
}

export function isStateLoadError(err: unknown): err is StateLoadError {
  return err instanceof StateLoadError;
}

function isEnoent(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT');
}

export async function loadJsonState<S extends z.ZodTypeAny>(
  statePath: string,
  schema: S,
  emptyValue: z.output<S>,
): Promise<z.output<S>> {
  let raw: string;
  try {
    raw = await fs.readFile(statePath, 'utf8');
  } catch (err) {
    if (isEnoent(err)) return emptyValue;
    throw new StateLoadError(statePath, err);
  }
  try {
    return schema.parse(JSON.parse(raw));
  } catch (err) {
    throw new StateLoadError(statePath, err);
  }
}

export async function saveJsonState(statePath: string, value: unknown): Promise<void> {
  // statePath is operator configuration only (config.ts resolves it to an
  // absolute path; request data never reaches it). The value may contain
  // user-influenced fields, but it is JSON-encoded state, written to a
  // fresh O_EXCL temp file and renamed over the destination.
  if (!path.isAbsolute(statePath) || statePath.includes('\0')) {
    throw new StateLoadError(statePath, new Error('state path must be an absolute operator-configured path'));
  }
  await fs.mkdir(path.dirname(statePath), { recursive: true, mode: 0o750 });
  const tmpPath = `${statePath}.tmp.${process.pid}.${crypto.randomUUID()}`;
  // codeql[js/http-to-file-access]
  await fs.writeFile(tmpPath, JSON.stringify(value, null, 2) + '\n', { mode: 0o640, flag: 'wx' }); // codeql[js/http-to-file-access]
  await fs.rename(tmpPath, statePath);
}

const locks = new Map<string, Promise<unknown>>();

/** Serialize async work per key (single-process; see plan §5.5). */
export function withKeyedLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = locks.get(key) ?? Promise.resolve();
  const next = prev.then(fn, fn);
  locks.set(
    key,
    next.catch(() => undefined),
  );
  return next;
}
