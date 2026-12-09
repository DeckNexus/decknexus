import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';

function parseBoolEnv(val: string | undefined, defaultVal: boolean): boolean {
  if (val === undefined || val.trim() === '') return defaultVal;
  const norm = val.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(norm)) return true;
  if (['0', 'false', 'no', 'off'].includes(norm)) return false;
  return defaultVal;
}

function readSecretFromEnvOrFile(envVal: string | undefined, filePath: string | undefined): string {
  if (envVal && envVal.trim()) return envVal.trim();
  if (filePath && filePath.trim()) {
    try {
      return fs.readFileSync(filePath.trim(), 'utf8').trim();
    } catch {
      return '';
    }
  }
  return '';
}

export function normalizeEluvixUrl(raw: string): string {
  const cleaned = raw.trim().replace(/\/+$/, '').replace(/\/api\/v1$/i, '');
  return cleaned.replace(/^(https?:\/\/)localhost(?=(?::\d+)?(?:\/|$))/i, '$1127.0.0.1');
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
  eluvixAdminKey: string;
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
  adminGroups: string[];
  sessionSecret: string;
  sessionTtlSeconds: number;
  allowSignup: boolean;
  allowPasswordReset: boolean;
  allowPasswordChange: boolean;
  allowSshKeyManagement: boolean;
  allowDeviceRegistration: boolean;
  allowInsecureLdap: boolean;
  groupCreationPolicy: GroupCreationPolicy;
  maxDevicesPerUser: number;
  groupRulesPath: string;
  deviceStatePath: string;
  headscalePolicyPath: string;
  standaloneAdminUser: string;
  standaloneAdminPassword: string;
}

const LOOPBACK_LDAP_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export function assertSecureLdapUrl(ldapUrl: string, allowInsecureLdap = false): void {
  let parsed: URL;
  try {
    parsed = new URL(ldapUrl);
  } catch {
    throw new Error('Invalid DECKNEXUS_LDAP_URL');
  }
  if (parsed.protocol === 'ldaps:') return;
  if (parsed.protocol === 'ldap:') {
    const host = parsed.hostname.toLowerCase();
    if (LOOPBACK_LDAP_HOSTS.has(host) || allowInsecureLdap) return;
    throw new Error('Refusing cleartext ldap:// connection to non-loopback host; use ldaps://');
  }
  throw new Error(`Unsupported LDAP protocol: ${parsed.protocol}`);
}

export function loadConfig(env: Record<string, string | undefined> = process.env): DeckNexusConfig {
  const publicUrl = (env.DECKNEXUS_PUBLIC_URL || env.VOXNEXUS_PUBLIC_URL || 'http://localhost:3100').replace(/\/+$/, '');
  const headscalePublicUrl = (env.DECKNEXUS_HEADSCALE_PUBLIC_URL || env.VOXNEXUS_HEADSCALE_PUBLIC_URL || 'https://mesh.axonwall.com').replace(/\/+$/, '');
  const headscaleApiUrl = (env.DECKNEXUS_HEADSCALE_API_URL || env.VOXNEXUS_HEADSCALE_API_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
  const headscaleApiKey = readSecretFromEnvOrFile(
    env.DECKNEXUS_HEADSCALE_API_KEY || env.VOXNEXUS_HEADSCALE_API_KEY,
    env.DECKNEXUS_HEADSCALE_API_KEY_FILE || env.VOXNEXUS_HEADSCALE_API_KEY_FILE
  );

  const authModeParsed = AuthModeSchema.safeParse((env.DECKNEXUS_AUTH_MODE || env.VOXNEXUS_AUTH_MODE || 'ldap').toLowerCase());
  const authMode: AuthMode = authModeParsed.success ? authModeParsed.data : 'ldap';

  const ldapBaseDn = (env.DECKNEXUS_LDAP_BASE_DN || env.VOXNEXUS_LDAP_BASE_DN || 'dc=axonwall,dc=local').trim();
  const ldapBindPassword = readSecretFromEnvOrFile(
    env.DECKNEXUS_LDAP_BIND_PASSWORD || env.VOXNEXUS_LDAP_BIND_PASSWORD,
    env.DECKNEXUS_LDAP_BIND_PASSWORD_FILE || env.VOXNEXUS_LDAP_BIND_PASSWORD_FILE
  );
  const sessionSecret = readSecretFromEnvOrFile(
    env.DECKNEXUS_SESSION_SECRET || env.VOXNEXUS_SESSION_SECRET,
    env.DECKNEXUS_SESSION_SECRET_FILE || env.VOXNEXUS_SESSION_SECRET_FILE
  );

  const adminGroupsRaw = env.DECKNEXUS_ADMIN_GROUPS || env.VOXNEXUS_ADMIN_GROUPS || 'decknexus-admins,axonwall-admin,axonwall-admins,admins';
  const adminGroups = adminGroupsRaw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const policyParsed = GroupCreationPolicySchema.safeParse(
    (env.DECKNEXUS_GROUP_CREATION_POLICY || 'admins').toLowerCase()
  );
  const groupCreationPolicy: GroupCreationPolicy = policyParsed.success ? policyParsed.data : 'admins';

  const maxDevicesRaw = Number.parseInt(env.DECKNEXUS_MAX_DEVICES_PER_USER || '10', 10);
  const maxDevicesPerUser = Number.isFinite(maxDevicesRaw) && maxDevicesRaw >= 1 && maxDevicesRaw <= 500
    ? maxDevicesRaw
    : 10;

  const spendRaw = Number.parseFloat(env.DECKNEXUS_DEFAULT_DAILY_SPEND_USD || env.VOXNEXUS_DEFAULT_DAILY_SPEND_USD || '5');
  const defaultDailySpendUsd = Number.isFinite(spendRaw) && spendRaw >= 0 ? spendRaw : 5;

  const sessionTtlRaw = Number.parseInt(env.DECKNEXUS_SESSION_TTL_SECONDS || env.VOXNEXUS_SESSION_TTL_SECONDS || '43200', 10);
  const sessionTtlSeconds = Number.isFinite(sessionTtlRaw) && sessionTtlRaw >= 300 ? sessionTtlRaw : 43200;

  return {
    portalName: (env.DECKNEXUS_PORTAL_NAME || env.VOXNEXUS_PORTAL_NAME || 'DeckNexus').trim(),
    publicUrl,
    headscalePublicUrl,
    headscaleApiUrl,
    headscaleApiKey,
    watchtalkApiUrl: (env.DECKNEXUS_WATCHTALK_API_URL || env.VOXNEXUS_WATCHTALK_API_URL || 'http://127.0.0.1:8765').replace(/\/+$/, ''),
    watchtalkAdminToken: readSecretFromEnvOrFile(
      env.DECKNEXUS_WATCHTALK_ADMIN_TOKEN || env.VOXNEXUS_WATCHTALK_ADMIN_TOKEN,
      env.DECKNEXUS_WATCHTALK_ADMIN_TOKEN_FILE || env.VOXNEXUS_WATCHTALK_ADMIN_TOKEN_FILE
    ),
    watchtalkTailnetWsUrl: (env.DECKNEXUS_WATCHTALK_TAILNET_WS_URL || env.VOXNEXUS_WATCHTALK_TAILNET_WS_URL || 'wss://watch.mesh.axonwall.local/ws').trim(),
    watchtalkWanWsUrl: (env.DECKNEXUS_WATCHTALK_WAN_WS_URL || env.VOXNEXUS_WATCHTALK_WAN_WS_URL || 'wss://watch.axonwall.local/ws').trim(),
    eluvixApiUrl: normalizeEluvixUrl(env.DECKNEXUS_ELUVIX_API_URL || env.VOXNEXUS_ELUVIX_API_URL || 'https://127.0.0.1:3588'),
    eluvixAdminKey: readSecretFromEnvOrFile(
      env.DECKNEXUS_ELUVIX_ADMIN_KEY || env.VOXNEXUS_ELUVIX_ADMIN_KEY,
      env.DECKNEXUS_ELUVIX_ADMIN_KEY_FILE || env.VOXNEXUS_ELUVIX_ADMIN_KEY_FILE
    ),
    defaultTier: (env.DECKNEXUS_DEFAULT_TIER || env.VOXNEXUS_DEFAULT_TIER || 'auto').trim(),
    defaultDailySpendUsd,
    edgeAccessClientId: readSecretFromEnvOrFile(
      env.DECKNEXUS_EDGE_ACCESS_CLIENT_ID || env.VOXNEXUS_EDGE_ACCESS_CLIENT_ID,
      env.DECKNEXUS_EDGE_ACCESS_CLIENT_ID_FILE || env.VOXNEXUS_EDGE_ACCESS_CLIENT_ID_FILE
    ),
    edgeAccessClientSecret: readSecretFromEnvOrFile(
      env.DECKNEXUS_EDGE_ACCESS_CLIENT_SECRET || env.VOXNEXUS_EDGE_ACCESS_CLIENT_SECRET,
      env.DECKNEXUS_EDGE_ACCESS_CLIENT_SECRET_FILE || env.VOXNEXUS_EDGE_ACCESS_CLIENT_SECRET_FILE
    ),
    authMode,
    ldapUrl: (env.DECKNEXUS_LDAP_URL || env.VOXNEXUS_LDAP_URL || 'ldap://127.0.0.1:389').trim(),
    ldapBaseDn,
    ldapUsersOu: (env.DECKNEXUS_LDAP_USERS_OU || env.VOXNEXUS_LDAP_USERS_OU || `ou=users,${ldapBaseDn}`).trim(),
    ldapGroupsOu: (env.DECKNEXUS_LDAP_GROUPS_OU || env.VOXNEXUS_LDAP_GROUPS_OU || `ou=groups,${ldapBaseDn}`).trim(),
    ldapBindDn: (env.DECKNEXUS_LDAP_BIND_DN || env.VOXNEXUS_LDAP_BIND_DN || `cn=decknexus,ou=services,${ldapBaseDn}`).trim(),
    ldapBindPassword,
    adminGroups,
    sessionSecret,
    sessionTtlSeconds,
    // Fail-closed defaults: all self-service account/password/SSH key mutations OFF unless explicitly enabled.
    allowSignup: parseBoolEnv(env.DECKNEXUS_ALLOW_SIGNUP, false),
    allowPasswordReset: parseBoolEnv(env.DECKNEXUS_ALLOW_PASSWORD_RESET, false),
    allowPasswordChange: parseBoolEnv(env.DECKNEXUS_ALLOW_PASSWORD_CHANGE, false),
    allowSshKeyManagement: parseBoolEnv(env.DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT, false),
    allowDeviceRegistration: parseBoolEnv(env.DECKNEXUS_ALLOW_DEVICE_REGISTRATION, true),
    allowInsecureLdap: parseBoolEnv(env.DECKNEXUS_ALLOW_INSECURE_LDAP, false),
    groupCreationPolicy,
    maxDevicesPerUser,
    groupRulesPath: (env.DECKNEXUS_GROUP_RULES_PATH || '/var/lib/decknexus/group-rules.json').trim(),
    deviceStatePath: (
      env.DECKNEXUS_DEVICE_STATE_PATH ||
      path.join(path.dirname((env.DECKNEXUS_GROUP_RULES_PATH || '/var/lib/decknexus/group-rules.json').trim()), 'device-quarantine.json')
    ).trim(),
    headscalePolicyPath: (env.DECKNEXUS_HEADSCALE_POLICY_PATH || env.VOXNEXUS_HEADSCALE_POLICY_PATH || '/var/lib/decknexus/acl.hujson').trim(),
    standaloneAdminUser: (env.DECKNEXUS_STANDALONE_ADMIN_USER || env.VOXNEXUS_STANDALONE_ADMIN_USER || 'admin').trim(),
    standaloneAdminPassword: readSecretFromEnvOrFile(
      env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD || env.VOXNEXUS_STANDALONE_ADMIN_PASSWORD,
      env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD_FILE || env.VOXNEXUS_STANDALONE_ADMIN_PASSWORD_FILE
    ),
  };
}

export function getPublicConfig(cfg: DeckNexusConfig = loadConfig()) {
  return {
    portalName: cfg.portalName,
    publicUrl: cfg.publicUrl,
    headscalePublicUrl: cfg.headscalePublicUrl,
    watchtalkTailnetWsUrl: cfg.watchtalkTailnetWsUrl,
    watchtalkWanWsUrl: cfg.watchtalkWanWsUrl,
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
