import fs from 'node:fs';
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
  allowDeviceRegistration: boolean;
  groupCreationPolicy: GroupCreationPolicy;
  maxDevicesPerUser: number;
  groupRulesPath: string;
  headscalePolicyPath: string;
  standaloneAdminUser: string;
  standaloneAdminPassword: string;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): DeckNexusConfig {
  const publicUrl = (env.DECKNEXUS_PUBLIC_URL || 'http://localhost:3100').replace(/\/+$/, '');
  const headscalePublicUrl = (env.DECKNEXUS_HEADSCALE_PUBLIC_URL || 'https://mesh.axonwall.com').replace(/\/+$/, '');
  const headscaleApiUrl = (env.DECKNEXUS_HEADSCALE_API_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
  const headscaleApiKey = readSecretFromEnvOrFile(
    env.DECKNEXUS_HEADSCALE_API_KEY,
    env.DECKNEXUS_HEADSCALE_API_KEY_FILE
  );

  const authModeParsed = AuthModeSchema.safeParse((env.DECKNEXUS_AUTH_MODE || 'ldap').toLowerCase());
  const authMode: AuthMode = authModeParsed.success ? authModeParsed.data : 'ldap';

  const ldapBaseDn = (env.DECKNEXUS_LDAP_BASE_DN || 'dc=axonwall,dc=local').trim();
  const ldapBindPassword = readSecretFromEnvOrFile(
    env.DECKNEXUS_LDAP_BIND_PASSWORD,
    env.DECKNEXUS_LDAP_BIND_PASSWORD_FILE
  );
  const sessionSecret = readSecretFromEnvOrFile(
    env.DECKNEXUS_SESSION_SECRET,
    env.DECKNEXUS_SESSION_SECRET_FILE
  );

  const adminGroupsRaw = env.DECKNEXUS_ADMIN_GROUPS || 'decknexus-admins,axonwall-admins,admins';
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

  const sessionTtlRaw = Number.parseInt(env.DECKNEXUS_SESSION_TTL_SECONDS || '43200', 10);
  const sessionTtlSeconds = Number.isFinite(sessionTtlRaw) && sessionTtlRaw >= 300 ? sessionTtlRaw : 43200;

  return {
    portalName: (env.DECKNEXUS_PORTAL_NAME || 'DeckNexus').trim(),
    publicUrl,
    headscalePublicUrl,
    headscaleApiUrl,
    headscaleApiKey,
    authMode,
    ldapUrl: (env.DECKNEXUS_LDAP_URL || 'ldap://127.0.0.1:389').trim(),
    ldapBaseDn,
    ldapUsersOu: (env.DECKNEXUS_LDAP_USERS_OU || `ou=users,${ldapBaseDn}`).trim(),
    ldapGroupsOu: (env.DECKNEXUS_LDAP_GROUPS_OU || `ou=groups,${ldapBaseDn}`).trim(),
    ldapBindDn: (env.DECKNEXUS_LDAP_BIND_DN || `cn=decknexus,ou=services,${ldapBaseDn}`).trim(),
    ldapBindPassword,
    adminGroups,
    sessionSecret,
    sessionTtlSeconds,
    // Fail-closed defaults: all self-service account/password mutations OFF unless explicitly enabled.
    allowSignup: parseBoolEnv(env.DECKNEXUS_ALLOW_SIGNUP, false),
    allowPasswordReset: parseBoolEnv(env.DECKNEXUS_ALLOW_PASSWORD_RESET, false),
    allowPasswordChange: parseBoolEnv(env.DECKNEXUS_ALLOW_PASSWORD_CHANGE, false),
    allowDeviceRegistration: parseBoolEnv(env.DECKNEXUS_ALLOW_DEVICE_REGISTRATION, true),
    groupCreationPolicy,
    maxDevicesPerUser,
    groupRulesPath: (env.DECKNEXUS_GROUP_RULES_PATH || '/var/lib/decknexus/group-rules.json').trim(),
    headscalePolicyPath: (env.DECKNEXUS_HEADSCALE_POLICY_PATH || '/etc/headscale/acl.hujson').trim(),
    standaloneAdminUser: (env.DECKNEXUS_STANDALONE_ADMIN_USER || 'admin').trim(),
    standaloneAdminPassword: readSecretFromEnvOrFile(
      env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD,
      env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD_FILE
    ),
  };
}

export function getPublicConfig(cfg: DeckNexusConfig = loadConfig()) {
  return {
    portalName: cfg.portalName,
    publicUrl: cfg.publicUrl,
    headscalePublicUrl: cfg.headscalePublicUrl,
    authMode: cfg.authMode,
    features: {
      allowSignup: cfg.allowSignup,
      allowPasswordReset: cfg.allowPasswordReset,
      allowPasswordChange: cfg.allowPasswordChange,
      allowDeviceRegistration: cfg.allowDeviceRegistration,
      groupCreationPolicy: cfg.groupCreationPolicy,
      maxDevicesPerUser: cfg.maxDevicesPerUser,
    },
  };
}
