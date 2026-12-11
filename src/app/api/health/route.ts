import { jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';

export const dynamic = 'force-dynamic';

/** Liveness only: process is up. Dependency state is /api/health/readiness. */
export async function GET() {
  let version = 'unknown';
  let commit = '';
  try {
    const cfg = loadConfig();
    version = cfg.buildVersion;
    commit = cfg.buildCommit;
  } catch {
    // Liveness must not fail on config; readiness reports it.
  }
  return jsonOk({
    status: 'ok',
    service: 'decknexus',
    version,
    ...(commit ? { commit } : {}),
    timestamp: new Date().toISOString(),
  });
}
