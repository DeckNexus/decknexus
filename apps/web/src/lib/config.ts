import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { assertSecureUrl } from './http';
import { logger } from './logger';

/**
 * Configuration (WS2 §5.4): strict validation, fail-fast on invalid explicit
 * values, unknown-key typo warnings, VOXNEXUS_* legacy-alias warnings,
 * memoized process config with secret-file mtime checks.
 * Plan II: VOXNEXUS_* aliases removed (warned + ignored); webhook secret
 * required with a webhook URL; proxy shared-secret for peer-IP trust.
 */

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export const ELUVIX_TIERS = [
  'auto',
  'eluvix/fast-local',
  'eluvix/code-specialist',
  'eluvix/heavy-reasoning',
  'eluvix/frontier-verified',
] as const;

export const GroupCreationPolicySchema = z.enum(['admins', 'delegated', 'disabled']);
export type GroupCreationPolicy = z.infer<typeof GroupCreationPolicySchema>;
export const AuthModeSchema = z.enum(['ldap', 'standalone']);
export type AuthMode = z.infer<typeof AuthModeSchema>;

export interface DeckNexusConfig {
  portalName: string;
  publicUrl: string;
  headscalePublicUrl: string;
  headscaleApiUrl: string;
  headscaleApiKey: string;
  watchtalkApiUrl: string;
  watchtalkAdminToken: string;
  watchtalkTailnetWsUrl: string;
  watchtalkWanWsUrl: string;
  eluvixApiUrl: string;
  eluvixClientUrl: string;
  eluvixAdminKey: string;
  eluvixBrainUrl: string;
  eluvixBrainPublicUrl: string;
  eluvixBrainGatewaySecret: string;
  eluvixBrainGroup: string;
  defaultTier: string;
  defaultDailySpendUsd: number;
  edgeAccessClientId: string;
  edgeAccessClientSecret: string;
  authMode: AuthMode;
  ldapUrl: string;
  ldapBaseDn: string;
  ldapUsersOu: string;
  ldapGroupsOu: string;
  ldapBindDn: string;
  ldapBindPassword: string;
  ldapCaFile: string;
  ldapStartTls: boolean;
  adminGroups: string[];
  sessionSecret: string;
  sessionSecretPrevious: string;
  sessionTtlSeconds: number;
  sessionIdleSeconds: number;
  stepUpMaxAgeSeconds: number;
  trustedProxies: string[];
  /** Shared secret the reverse proxy presents (x-decknexus-proxy-secret)
   * to authenticate its x-decknexus-peer-ip assertion. Empty = peer header
   * honored only via the explicit `header` trusted-proxies opt-in. */
  proxySharedSecret: string;
  /** Optional bearer token for GET /api/metrics (scraper auth). */
  metricsToken: string;
  allowSignup: boolean;
  allowPasswordReset: boolean;
  allowPasswordChange: boolean;
  allowSshKeyManagement: boolean;
  allowDeviceRegistration: boolean;
  allowInsecureLdap: boolean;
  allowInsecureUpstream: boolean;
  groupCreationPolicy: GroupCreationPolicy;
  maxDevicesPerUser: number;
  groupRulesPath: string;
  deviceStatePath: string;
  headscalePolicyPath: string;
  stateDir: string;
  auditLogPath: string;
  revocationStatePath: string;
  policyDirtyPath: string;
  policySnapshotDir: string;
  policyShrinkThreshold: number;
  upstreamTimeoutMs: number;
  buildVersion: string;
  buildCommit: string;
  standaloneAdminUser: string;
  standaloneAdminPassword: string;
  magicDnsSuffix: string;
  dnsNameservers: string[];
  dnsSplit: string;
  dnsSearchDomains: string[];
  webhookUrl: string;
  webhookSecret: string;
  tokenStatePath: string;
  mfaStatePath: string;
  auditMaxBytes: number;
  inviteTtlHours: number;
  passwordResetTtlMinutes: number;
}

export const KNOWN_ENV_KEYS = new Set([
  'DECKNEXUS_PORTAL_NAME',
  'DECKNEXUS_PUBLIC_URL',
  'DECKNEXUS_HEADSCALE_PUBLIC_URL',
  'DECKNEXUS_HEADSCALE_API_URL',
  'DECKNEXUS_HEADSCALE_API_KEY',
  'DECKNEXUS_HEADSCALE_API_KEY_FILE',
  'DECKNEXUS_WATCHTALK_API_URL',
  'DECKNEXUS_WATCHTALK_ADMIN_TOKEN',
  'DECKNEXUS_WATCHTALK_ADMIN_TOKEN_FILE',
  'DECKNEXUS_WATCHTALK_TAILNET_WS_URL',
  'DECKNEXUS_WATCHTALK_WAN_WS_URL',
  'DECKNEXUS_ELUVIX_API_URL',
  'DECKNEXUS_ELUVIX_CLIENT_URL',
  'DECKNEXUS_ELUVIX_ADMIN_KEY',
  'DECKNEXUS_ELUVIX_ADMIN_KEY_FILE',
  'DECKNEXUS_ELUVIX_BRAIN_URL',
  'DECKNEXUS_ELUVIX_BRAIN_PUBLIC_URL',
  'DECKNEXUS_ELUVIX_BRAIN_GATEWAY_SECRET',
  'DECKNEXUS_ELUVIX_BRAIN_GATEWAY_SECRET_FILE',
  'DECKNEXUS_ELUVIX_BRAIN_GROUP',
  'DECKNEXUS_DEFAULT_TIER',
  'DECKNEXUS_DEFAULT_DAILY_SPEND_USD',
  'DECKNEXUS_EDGE_ACCESS_CLIENT_ID',
  'DECKNEXUS_EDGE_ACCESS_CLIENT_ID_FILE',
  'DECKNEXUS_EDGE_ACCESS_CLIENT_SECRET',
  'DECKNEXUS_EDGE_ACCESS_CLIENT_SECRET_FILE',
  'DECKNEXUS_AUTH_MODE',
  'DECKNEXUS_LDAP_URL',
  'DECKNEXUS_LDAP_BASE_DN',
  'DECKNEXUS_LDAP_USERS_OU',
  'DECKNEXUS_LDAP_GROUPS_OU',
  'DECKNEXUS_LDAP_BIND_DN',
  'DECKNEXUS_LDAP_BIND_PASSWORD',
  'DECKNEXUS_LDAP_BIND_PASSWORD_FILE',
  'DECKNEXUS_LDAP_CA_FILE',
  'DECKNEXUS_LDAP_START_TLS',
  'DECKNEXUS_ADMIN_GROUPS',
  'DECKNEXUS_SESSION_SECRET',
  'DECKNEXUS_SESSION_SECRET_FILE',
  'DECKNEXUS_SESSION_SECRET_PREVIOUS',
  'DECKNEXUS_SESSION_SECRET_PREVIOUS_FILE',
  'DECKNEXUS_SESSION_TTL_SECONDS',
  'DECKNEXUS_SESSION_IDLE_SECONDS',
  'DECKNEXUS_STEP_UP_MAX_AGE_SECONDS',
  'DECKNEXUS_TRUSTED_PROXIES',
  'DECKNEXUS_PROXY_SHARED_SECRET',
  'DECKNEXUS_PROXY_SHARED_SECRET_FILE',
  'DECKNEXUS_METRICS_TOKEN',
  'DECKNEXUS_METRICS_TOKEN_FILE',
  'DECKNEXUS_MFA_STATE_PATH',
  'DECKNEXUS_AUDIT_MAX_BYTES',
  'DECKNEXUS_ALLOW_SIGNUP',
  'DECKNEXUS_ALLOW_PASSWORD_RESET',
  'DECKNEXUS_ALLOW_PASSWORD_CHANGE',
  'DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT',
  'DECKNEXUS_ALLOW_DEVICE_REGISTRATION',
  'DECKNEXUS_ALLOW_INSECURE_LDAP',
  'DECKNEXUS_ALLOW_INSECURE_UPSTREAM',
  'DECKNEXUS_GROUP_CREATION_POLICY',
  'DECKNEXUS_MAX_DEVICES_PER_USER',
  'DECKNEXUS_GROUP_RULES_PATH',
  'DECKNEXUS_DEVICE_STATE_PATH',
  'DECKNEXUS_HEADSCALE_POLICY_PATH',
  'DECKNEXUS_STATE_DIR',
  'DECKNEXUS_AUDIT_LOG_PATH',
  'DECKNEXUS_POLICY_SHRINK_THRESHOLD',
  'DECKNEXUS_UPSTREAM_TIMEOUT_MS',
  'DECKNEXUS_BUILD_VERSION',
  'DECKNEXUS_BUILD_COMMIT',
  'DECKNEXUS_STANDALONE_ADMIN_USER',
  'DECKNEXUS_STANDALONE_ADMIN_PASSWORD',
  'DECKNEXUS_STANDALONE_ADMIN_PASSWORD_FILE',
  'DECKNEXUS_CADDY_PATH',
  'DECKNEXUS_ENV_FILE',
  'DECKNEXUS_ENV_PATH',
  'DECKNEXUS_MAGICDNS_SUFFIX',
  'DECKNEXUS_DNS_NAMESERVERS',
  'DECKNEXUS_DNS_SPLIT',
  'DECKNEXUS_DNS_SEARCH_DOMAINS',
  'DECKNEXUS_WEBHOOK_URL',
  'DECKNEXUS_WEBHOOK_SECRET',
  'DECKNEXUS_WEBHOOK_SECRET_FILE',
  'DECKNEXUS_TOKEN_STATE_PATH',
  'DECKNEXUS_INVITE_TTL_HOURS',
  'DECKNEXUS_PASSWORD_RESET_TTL_MINUTES',
]);

const warnedKeys = new Set<string>();
function warnOnce(key: string, msg: string, fields: Record<string, unknown>): void {
  if (warnedKeys.has(key)) return;
  warnedKeys.add(key);
  logger.warn(msg, fields);
}

type Env = Record<string, string | undefined>;

function pick(env: Env, deckKey: string): string | undefined {
  // VOXNEXUS_* aliases were removed in Plan II (the old warning promised
  // removal in v0.3.0); parseConfig warns once per VOXNEXUS_* key present
  // so a stale deployment notices instead of silently losing config.
  return env[deckKey];
}

function parseBool(env: Env, key: string, defaultVal: boolean): boolean {
  const val = pick(env, key);
  if (val === undefined || val.trim() === '') return defaultVal;
  const norm = val.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(norm)) return true;
  if (['0', 'false', 'no', 'off'].includes(norm)) return false;
  throw new ConfigError(`Invalid boolean for ${key}: "${val}" (expected true/false)`);
}

function parseIntStrict(env: Env, key: string, defaultVal: number, min: number, max: number): number {
  const val = pick(env, key);
  if (val === undefined || val.trim() === '') return defaultVal;
  if (!/^-?\d+$/.test(val.trim())) throw new ConfigError(`Invalid integer for ${key}: "${val}"`);
  const num = Number.parseInt(val.trim(), 10);
  if (num < min || num > max) throw new ConfigError(`${key}=${num} is out of range [${min}, ${max}]`);
  return num;
}

function parseFloatStrict(env: Env, key: string, defaultVal: number, min: number, max: number): number {
  const val = pick(env, key);
  if (val === undefined || val.trim() === '') return defaultVal;
  const num = Number.parseFloat(val.trim());
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new ConfigError(`Invalid number for ${key}: "${val}" (range [${min}, ${max}])`);
  }
  return num;
}

const secretFileMtimes = new Map<string, number>();

function readSecret(env: Env, key: string): string {
  const envVal = pick(env, key);
  if (envVal && envVal.trim()) return envVal.trim();
  const filePath = pick(env, `${key}_FILE`);
  if (filePath && filePath.trim()) {
    const trimmed = filePath.trim();
    let fd: number | undefined;
    try {
      // Open first, then fstat+read through the same descriptor: the mtime
      // we record and the bytes we read are guaranteed to be the same file
      // (no stat-then-read TOCTOU window).
      fd = fs.openSync(trimmed, 'r');
      secretFileMtimes.set(trimmed, fs.fstatSync(fd).mtimeMs);
      return fs.readFileSync(fd, 'utf8').trim();
    } catch (err) {
      throw new ConfigError(
        `Cannot read secret file for ${key} (${trimmed}): ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
  }
  return '';
}

export function normalizeEluvixUrl(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/\/+$/, '')
    .replace(/\/api\/v1$/i, '');
  return cleaned.replace(/^(https?:\/\/)localhost(?=(?::\d+)?(?:\/|$))/i, '$1127.0.0.1');
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export function assertSecureLdapUrl(ldapUrl: string, allowInsecureLdap = false, startTls = false): void {
  let parsed: URL;
  try {
    parsed = new URL(ldapUrl);
  } catch {
    throw new Error('Invalid DECKNEXUS_LDAP_URL');
  }
  if (parsed.protocol === 'ldaps:') return;
  if (parsed.protocol === 'ldap:') {
    if (LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()) || allowInsecureLdap) return;
    // StartTLS upgrades ldap:// before any credential is sent, so it is a
    // secure transport — but only when actually configured (Plan II P3:
    // the flag used to be ignored here, forcing allowInsecureLdap).
    if (startTls) return;
    throw new Error(
      'Refusing cleartext ldap:// connection to non-loopback host; use ldaps:// or DECKNEXUS_LDAP_START_TLS=true',
    );
  }
  throw new Error(`Unsupported LDAP protocol: ${parsed.protocol}`);
}

function parseUrl(env: Env, key: string, defaultVal: string): string {
  const raw = (pick(env, key) || defaultVal).trim().replace(/\/+$/, '');
  try {
    new URL(raw);
  } catch {
    throw new ConfigError(`Invalid URL for ${key}: "${raw}"`);
  }
  return raw;
}

const EnvSchema = z.object({
  authMode: AuthModeSchema,
  groupCreationPolicy: GroupCreationPolicySchema,
  defaultTier: z.enum(ELUVIX_TIERS),
});

let cachedConfig: DeckNexusConfig | null = null;

function secretFilesChanged(): boolean {
  for (const [filePath, mtime] of secretFileMtimes.entries()) {
    try {
      if (fs.statSync(filePath).mtimeMs !== mtime) return true;
    } catch {
      return true;
    }
  }
  return false;
}

export function loadConfig(env: Env = process.env): DeckNexusConfig {
  if (env === process.env && cachedConfig && !secretFilesChanged()) return cachedConfig;
  const cfg = parseConfig(env);
  if (env === process.env) cachedConfig = cfg;
  return cfg;
}

export function resetConfigCacheForTests(): void {
  cachedConfig = null;
  secretFileMtimes.clear();
  warnedKeys.clear();
}

function parseConfig(env: Env): DeckNexusConfig {
  for (const key of Object.keys(env)) {
    if (key.startsWith('DECKNEXUS_') && !KNOWN_ENV_KEYS.has(key)) {
      warnOnce(key, 'Unknown DECKNEXUS_* env key (possible typo); it has no effect', { key });
    }
    if (key.startsWith('VOXNEXUS_')) {
      warnOnce(key, 'VOXNEXUS_* env aliases were removed; this key is IGNORED — rename to DECKNEXUS_*', { key });
    }
  }

  const authModeRaw = (pick(env, 'DECKNEXUS_AUTH_MODE') || 'ldap').trim().toLowerCase();
  const groupPolicyRaw = (pick(env, 'DECKNEXUS_GROUP_CREATION_POLICY') || 'admins').trim().toLowerCase();
  const tierRaw = (pick(env, 'DECKNEXUS_DEFAULT_TIER') || 'auto').trim();
  const enums = EnvSchema.safeParse({
    authMode: authModeRaw,
    groupCreationPolicy: groupPolicyRaw,
    defaultTier: tierRaw,
  });
  if (!enums.success) {
    throw new ConfigError(
      `Invalid enum config (authMode="${authModeRaw}", groupCreationPolicy="${groupPolicyRaw}", defaultTier="${tierRaw}"): ` +
        enums.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '),
    );
  }

  const publicUrl = parseUrl(env, 'DECKNEXUS_PUBLIC_URL', 'http://localhost:3100');
  if (process.env.NODE_ENV === 'production') {
    const parsed = new URL(publicUrl);
    if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
      throw new ConfigError('DECKNEXUS_PUBLIC_URL must be https:// in production (non-loopback http refused)');
    }
  }
  const headscalePublicUrl = parseUrl(env, 'DECKNEXUS_HEADSCALE_PUBLIC_URL', 'https://mesh.axonwall.com');
  if (!/^[A-Za-z0-9:/?#[\]@!$&'()*+,;=%._~-]+$/.test(headscalePublicUrl)) {
    throw new ConfigError('DECKNEXUS_HEADSCALE_PUBLIC_URL contains characters unsafe for shell commands');
  }

  const allowInsecureUpstream = parseBool(env, 'DECKNEXUS_ALLOW_INSECURE_UPSTREAM', false);
  const headscaleApiUrl = parseUrl(env, 'DECKNEXUS_HEADSCALE_API_URL', 'http://127.0.0.1:8080');
  const watchtalkApiUrl = parseUrl(env, 'DECKNEXUS_WATCHTALK_API_URL', 'http://127.0.0.1:8765');
  const eluvixApiUrl = normalizeEluvixUrl(pick(env, 'DECKNEXUS_ELUVIX_API_URL') || 'https://127.0.0.1:3588');
  try {
    new URL(eluvixApiUrl);
  } catch {
    throw new ConfigError(`Invalid URL for DECKNEXUS_ELUVIX_API_URL: "${eluvixApiUrl}"`);
  }
  const eluvixClientUrl = normalizeEluvixUrl(pick(env, 'DECKNEXUS_ELUVIX_CLIENT_URL') || 'http://10.80.0.200:3588');
  try {
    const parsedClientUrl = new URL(eluvixClientUrl);
    if (parsedClientUrl.protocol !== 'http:' && parsedClientUrl.protocol !== 'https:') {
      throw new Error('unsupported protocol');
    }
  } catch {
    throw new ConfigError(`Invalid URL for DECKNEXUS_ELUVIX_CLIENT_URL: "${eluvixClientUrl}"`);
  }
  const eluvixBrainUrl = (pick(env, 'DECKNEXUS_ELUVIX_BRAIN_URL') || '').trim().replace(/\/+$/, '');
  const eluvixBrainPublicUrl = parseUrl(env, 'DECKNEXUS_ELUVIX_BRAIN_PUBLIC_URL', 'https://brain.eluvix.com');
  const eluvixBrainGroup = (pick(env, 'DECKNEXUS_ELUVIX_BRAIN_GROUP') ?? 'eluvix-brain').trim().toLowerCase();
  const watchtalkTailnetWsUrl = parseUrl(
    env,
    'DECKNEXUS_WATCHTALK_TAILNET_WS_URL',
    'wss://watch.mesh.axonwall.local/ws',
  );
  const watchtalkWanWsUrl = parseUrl(env, 'DECKNEXUS_WATCHTALK_WAN_WS_URL', 'wss://watch.axonwall.local/ws');
  if (!allowInsecureUpstream) {
    assertSecureUrl(headscaleApiUrl, 'DECKNEXUS_HEADSCALE_API_URL');
    assertSecureUrl(watchtalkApiUrl, 'DECKNEXUS_WATCHTALK_API_URL');
    assertSecureUrl(eluvixApiUrl, 'DECKNEXUS_ELUVIX_API_URL');
    assertSecureUrl(watchtalkTailnetWsUrl, 'DECKNEXUS_WATCHTALK_TAILNET_WS_URL');
    assertSecureUrl(watchtalkWanWsUrl, 'DECKNEXUS_WATCHTALK_WAN_WS_URL');
  } else {
    warnOnce('insecure-upstream', 'DECKNEXUS_ALLOW_INSECURE_UPSTREAM is set; cleartext upstream URLs allowed', {});
  }

  const ldapBaseDn = (pick(env, 'DECKNEXUS_LDAP_BASE_DN') || 'dc=axonwall,dc=local').trim();
  const allowInsecureLdap = parseBool(env, 'DECKNEXUS_ALLOW_INSECURE_LDAP', false);
  const ldapUrl = (pick(env, 'DECKNEXUS_LDAP_URL') || 'ldap://127.0.0.1:389').trim();
  const ldapStartTls = parseBool(env, 'DECKNEXUS_LDAP_START_TLS', false);
  assertSecureLdapUrl(ldapUrl, allowInsecureLdap, ldapStartTls);
  if (ldapStartTls && ldapUrl.startsWith('ldaps://')) {
    warnOnce(
      'ldap-starttls-ldaps',
      'DECKNEXUS_LDAP_START_TLS is set with ldaps://; StartTLS is redundant and skipped',
      {},
    );
  }

  const adminGroups = (pick(env, 'DECKNEXUS_ADMIN_GROUPS') || 'decknexus-admins,axonwall-admin,axonwall-admins')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (adminGroups.length === 0) throw new ConfigError('DECKNEXUS_ADMIN_GROUPS must not be empty');

  let sessionTtlSeconds = parseIntStrict(env, 'DECKNEXUS_SESSION_TTL_SECONDS', 43200, 300, 31_536_000);
  if (sessionTtlSeconds > 86_400) {
    warnOnce('session-ttl-cap', 'DECKNEXUS_SESSION_TTL_SECONDS capped at 86400 (24h)', {
      configured: sessionTtlSeconds,
    });
    sessionTtlSeconds = 86_400;
  }
  const sessionIdleSeconds = Math.min(
    parseIntStrict(env, 'DECKNEXUS_SESSION_IDLE_SECONDS', 3600, 60, 86_400),
    sessionTtlSeconds,
  );

  // Operator-configured file paths are normalized to absolute paths here;
  // request data never influences them (see state-file.ts/audit.ts).
  const groupRulesPath = path.resolve(
    (pick(env, 'DECKNEXUS_GROUP_RULES_PATH') || '/var/lib/decknexus/group-rules.json').trim(),
  );
  const stateDir = path.resolve((pick(env, 'DECKNEXUS_STATE_DIR') || path.dirname(groupRulesPath)).trim());
  const deviceStatePath = path.resolve(
    (pick(env, 'DECKNEXUS_DEVICE_STATE_PATH') || path.join(stateDir, 'device-quarantine.json')).trim(),
  );
  const trustedProxies = (pick(env, 'DECKNEXUS_TRUSTED_PROXIES') || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const magicDnsSuffix = (pick(env, 'DECKNEXUS_MAGICDNS_SUFFIX') || '')
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, '');
  if (
    magicDnsSuffix &&
    !/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/.test(
      magicDnsSuffix,
    )
  ) {
    throw new ConfigError(`Invalid hostname for DECKNEXUS_MAGICDNS_SUFFIX: "${magicDnsSuffix}"`);
  }
  const splitCsv = (key: string) =>
    (pick(env, key) || '')
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean);
  const dnsNameservers = splitCsv('DECKNEXUS_DNS_NAMESERVERS');
  for (const ns of dnsNameservers) {
    const v4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ns) && ns.split('.').every((o) => Number(o) <= 255);
    const v6 = /^[0-9a-fA-F:]+$/.test(ns) && ns.includes(':');
    if (!v4 && !v6) throw new ConfigError(`Invalid nameserver IP in DECKNEXUS_DNS_NAMESERVERS: "${ns}"`);
  }
  const dnsSearchDomains = splitCsv('DECKNEXUS_DNS_SEARCH_DOMAINS').map((d) =>
    d.toLowerCase().replace(/^\.+|\.+$/g, ''),
  );
  const webhookUrlRaw = (pick(env, 'DECKNEXUS_WEBHOOK_URL') || '').trim().replace(/\/+$/, '');
  if (webhookUrlRaw) {
    let parsedWebhook: URL;
    try {
      parsedWebhook = new URL(webhookUrlRaw);
    } catch {
      throw new ConfigError(`Invalid URL for DECKNEXUS_WEBHOOK_URL: "${webhookUrlRaw}"`);
    }
    const loopback = LOOPBACK_HOSTS.has(parsedWebhook.hostname.toLowerCase());
    if (parsedWebhook.protocol !== 'https:' && !(parsedWebhook.protocol === 'http:' && loopback)) {
      throw new ConfigError('DECKNEXUS_WEBHOOK_URL must be https:// (http allowed only for loopback)');
    }
    // Webhook payloads can carry invite/reset tokens: an unsigned endpoint
    // cannot authenticate DeckNexus, so the HMAC secret is mandatory.
    if (!readSecret(env, 'DECKNEXUS_WEBHOOK_SECRET')) {
      throw new ConfigError('DECKNEXUS_WEBHOOK_SECRET is required when DECKNEXUS_WEBHOOK_URL is set');
    }
  }

  return {
    portalName: (pick(env, 'DECKNEXUS_PORTAL_NAME') || 'DeckNexus').trim(),
    publicUrl,
    headscalePublicUrl,
    headscaleApiUrl,
    headscaleApiKey: readSecret(env, 'DECKNEXUS_HEADSCALE_API_KEY'),
    watchtalkApiUrl,
    watchtalkAdminToken: readSecret(env, 'DECKNEXUS_WATCHTALK_ADMIN_TOKEN'),
    watchtalkTailnetWsUrl,
    watchtalkWanWsUrl,
    eluvixApiUrl,
    eluvixClientUrl,
    eluvixAdminKey: readSecret(env, 'DECKNEXUS_ELUVIX_ADMIN_KEY'),
    eluvixBrainUrl,
    eluvixBrainPublicUrl,
    eluvixBrainGatewaySecret: readSecret(env, 'DECKNEXUS_ELUVIX_BRAIN_GATEWAY_SECRET'),
    eluvixBrainGroup,
    defaultTier: enums.data.defaultTier,
    defaultDailySpendUsd: parseFloatStrict(env, 'DECKNEXUS_DEFAULT_DAILY_SPEND_USD', 5, 0, 100_000),
    edgeAccessClientId: readSecret(env, 'DECKNEXUS_EDGE_ACCESS_CLIENT_ID'),
    edgeAccessClientSecret: readSecret(env, 'DECKNEXUS_EDGE_ACCESS_CLIENT_SECRET'),
    authMode: enums.data.authMode,
    ldapUrl,
    ldapBaseDn,
    ldapUsersOu: (pick(env, 'DECKNEXUS_LDAP_USERS_OU') || `ou=users,${ldapBaseDn}`).trim(),
    ldapGroupsOu: (pick(env, 'DECKNEXUS_LDAP_GROUPS_OU') || `ou=groups,${ldapBaseDn}`).trim(),
    ldapBindDn: (pick(env, 'DECKNEXUS_LDAP_BIND_DN') || `cn=decknexus,ou=services,${ldapBaseDn}`).trim(),
    ldapBindPassword: readSecret(env, 'DECKNEXUS_LDAP_BIND_PASSWORD'),
    ldapCaFile: (pick(env, 'DECKNEXUS_LDAP_CA_FILE') || '').trim(),
    ldapStartTls,
    adminGroups,
    sessionSecret: readSecret(env, 'DECKNEXUS_SESSION_SECRET'),
    sessionSecretPrevious: readSecret(env, 'DECKNEXUS_SESSION_SECRET_PREVIOUS'),
    sessionTtlSeconds,
    sessionIdleSeconds,
    stepUpMaxAgeSeconds: parseIntStrict(env, 'DECKNEXUS_STEP_UP_MAX_AGE_SECONDS', 900, 60, 86_400),
    trustedProxies,
    proxySharedSecret: readSecret(env, 'DECKNEXUS_PROXY_SHARED_SECRET'),
    metricsToken: readSecret(env, 'DECKNEXUS_METRICS_TOKEN'),
    allowSignup: parseBool(env, 'DECKNEXUS_ALLOW_SIGNUP', false),
    allowPasswordReset: parseBool(env, 'DECKNEXUS_ALLOW_PASSWORD_RESET', false),
    allowPasswordChange: parseBool(env, 'DECKNEXUS_ALLOW_PASSWORD_CHANGE', false),
    allowSshKeyManagement: parseBool(env, 'DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT', false),
    allowDeviceRegistration: parseBool(env, 'DECKNEXUS_ALLOW_DEVICE_REGISTRATION', true),
    allowInsecureLdap,
    allowInsecureUpstream,
    groupCreationPolicy: enums.data.groupCreationPolicy,
    maxDevicesPerUser: parseIntStrict(env, 'DECKNEXUS_MAX_DEVICES_PER_USER', 10, 1, 500),
    groupRulesPath,
    deviceStatePath,
    headscalePolicyPath: path.resolve(
      (pick(env, 'DECKNEXUS_HEADSCALE_POLICY_PATH') || '/var/lib/decknexus/acl.hujson').trim(),
    ),
    stateDir,
    auditLogPath: path.resolve((pick(env, 'DECKNEXUS_AUDIT_LOG_PATH') || path.join(stateDir, 'audit.log')).trim()),
    revocationStatePath: path.join(stateDir, 'session-revocations.json'),
    policyDirtyPath: path.join(stateDir, 'policy-dirty.json'),
    policySnapshotDir: path.join(stateDir, 'policy-snapshots'),
    policyShrinkThreshold: parseFloatStrict(env, 'DECKNEXUS_POLICY_SHRINK_THRESHOLD', 0.5, 0, 1),
    upstreamTimeoutMs: parseIntStrict(env, 'DECKNEXUS_UPSTREAM_TIMEOUT_MS', 8000, 500, 60_000),
    buildVersion: (pick(env, 'DECKNEXUS_BUILD_VERSION') || process.env.npm_package_version || '0.3.1').trim(),
    buildCommit: (pick(env, 'DECKNEXUS_BUILD_COMMIT') || '').trim(),
    standaloneAdminUser: (pick(env, 'DECKNEXUS_STANDALONE_ADMIN_USER') || 'admin').trim(),
    standaloneAdminPassword: readSecret(env, 'DECKNEXUS_STANDALONE_ADMIN_PASSWORD'),
    magicDnsSuffix,
    dnsNameservers,
    dnsSplit: (pick(env, 'DECKNEXUS_DNS_SPLIT') || '').trim(),
    dnsSearchDomains,
    webhookUrl: webhookUrlRaw,
    webhookSecret: readSecret(env, 'DECKNEXUS_WEBHOOK_SECRET'),
    tokenStatePath: path.resolve(
      (pick(env, 'DECKNEXUS_TOKEN_STATE_PATH') || path.join(stateDir, 'auth-tokens.json')).trim(),
    ),
    mfaStatePath: path.resolve((pick(env, 'DECKNEXUS_MFA_STATE_PATH') || path.join(stateDir, 'mfa.json')).trim()),
    auditMaxBytes: parseIntStrict(env, 'DECKNEXUS_AUDIT_MAX_BYTES', 10 * 1024 * 1024, 1024, 1024 * 1024 * 1024),
    inviteTtlHours: parseIntStrict(env, 'DECKNEXUS_INVITE_TTL_HOURS', 72, 1, 24 * 30),
    passwordResetTtlMinutes: parseIntStrict(env, 'DECKNEXUS_PASSWORD_RESET_TTL_MINUTES', 60, 5, 24 * 60),
  };
}

/** Unauthenticated pre-login config: only what the login page needs (§4.6). */
export function getPublicConfig(cfg: DeckNexusConfig = loadConfig()) {
  return {
    portalName: cfg.portalName,
    authMode: cfg.authMode,
    features: {
      allowSignup: cfg.allowSignup,
      allowPasswordReset: cfg.allowPasswordReset,
    },
  };
}

/** Authenticated config (full feature surface, no secrets / internal URLs). */
export function getAuthenticatedConfig(cfg: DeckNexusConfig = loadConfig()) {
  return {
    portalName: cfg.portalName,
    publicUrl: cfg.publicUrl,
    headscalePublicUrl: cfg.headscalePublicUrl,
    watchtalkTailnetWsUrl: cfg.watchtalkTailnetWsUrl,
    watchtalkWanWsUrl: cfg.watchtalkWanWsUrl,
    eluvixClientUrl: cfg.eluvixClientUrl,
    defaultTier: cfg.defaultTier,
    tiers: [...ELUVIX_TIERS],
    authMode: cfg.authMode,
    features: {
      allowSignup: cfg.allowSignup,
      allowPasswordReset: cfg.allowPasswordReset,
      allowPasswordChange: cfg.allowPasswordChange,
      allowSshKeyManagement: cfg.allowSshKeyManagement,
      allowDeviceRegistration: cfg.allowDeviceRegistration,
      groupCreationPolicy: cfg.groupCreationPolicy,
      maxDevicesPerUser: cfg.maxDevicesPerUser,
    },
  };
}
