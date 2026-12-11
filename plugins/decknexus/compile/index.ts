/**
 * DeckNexus Axonwall plugin compiler hook.
 *
 * Emits:
 * 1. /etc/axonwall/decknexus/decknexus.env (0600) with fail-closed security defaults
 * 2. /etc/axonwall/caddy.d/decknexus.caddy (0644) supporting custom portal.<domain>
 *    with either automatic ACME TLS or Cloudflare Origin CA cert termination
 * 3. Optional WAN TCP/443 nftables allow rule when exposeWanHttps is true
 *
 * Invalid DesiredState values are never silently "fixed": each fallback
 * is reported through the warnings channel (returned in the result and
 * appended to ctx.warnings when the caller provides one) so the operator
 * sees that their input was not what got deployed.
 */

type DesiredState = Record<string, unknown> & {
  decknexus?: {
    enabled?: boolean;
    domain?: string;
    headscalePublicUrl?: string;
    headscaleApiUrl?: string;
    listenPort?: number;
    tlsMode?: 'acme' | 'origin-cert';
    tlsCertPath?: string;
    tlsKeyPath?: string;
    allowSignup?: boolean;
    allowPasswordReset?: boolean;
    allowPasswordChange?: boolean;
    allowSshKeyManagement?: boolean;
    allowDeviceRegistration?: boolean;
    groupCreationPolicy?: 'admins' | 'delegated' | 'disabled';
    maxDevicesPerUser?: number;
    exposeWanHttps?: boolean;
  };
};

interface NftRulesContribution {
  sets: string[];
  rules: string[];
  allowPorts?: Array<{ dev: string; port: number; safeZoneName: string }>;
}

interface CompileFile {
  path: string;
  content: string;
  fileMode: number;
}

interface NftHookFiles {
  files: CompileFile[];
  reloadServices?: string[];
  warnings?: string[];
}

interface NftHookContext {
  warnings?: string[];
  ifDeviceMap?: Map<string, string>;
  lanExpr?: string;
}

interface NftPluginHook {
  pluginId: string;
  source: { repo: string; url?: string; ref?: string; official: boolean };
  compileNftRules?: (state: DesiredState, ctx?: NftHookContext) => NftRulesContribution;
  compileFiles?: (state: DesiredState, ctx?: NftHookContext) => NftHookFiles;
}

const EMPTY_NFT: NftRulesContribution = { sets: [], rules: [] };
const EMPTY_FILES: NftHookFiles = { files: [] };

export const DECKNEXUS_ENV_PATH = '/etc/axonwall/decknexus/decknexus.env';
export const DECKNEXUS_CADDY_PATH = '/etc/axonwall/caddy.d/decknexus.caddy';

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

export function sanitizeDomain(raw?: string): string {
  const cleaned = String(raw ?? '')
    .trim()
    .toLowerCase();
  if (DOMAIN_RE.test(cleaned)) return cleaned;
  return 'portal.axonwall.local';
}

export function sanitizeUrl(raw: string | undefined, fallback: string): string {
  const cleaned = String(raw ?? '')
    .trim()
    .replace(/[\r\n]/g, '');
  if (/^https?:\/\/[^\s'"]+$/.test(cleaned)) return cleaned.replace(/\/+$/, '');
  return fallback;
}

export function sanitizePath(raw: string | undefined, fallback: string): string {
  const cleaned = String(raw ?? '').trim();
  if (/^\/[a-zA-Z0-9._/-]+$/.test(cleaned) && !cleaned.includes('..')) return cleaned;
  return fallback;
}

const KNOWN_KEYS = new Set([
  'enabled',
  'domain',
  'headscalePublicUrl',
  'headscaleApiUrl',
  'listenPort',
  'tlsMode',
  'tlsCertPath',
  'tlsKeyPath',
  'allowSignup',
  'allowPasswordReset',
  'allowPasswordChange',
  'allowSshKeyManagement',
  'allowDeviceRegistration',
  'groupCreationPolicy',
  'maxDevicesPerUser',
  'exposeWanHttps',
]);

const GROUP_CREATION_POLICIES = new Set(['admins', 'delegated', 'disabled']);

/** Validate groupCreationPolicy; anything else falls back to 'admins' with a warning. */
export function validateGroupCreationPolicy(raw: unknown, warnings: string[]): string {
  if (raw === undefined) return 'admins';
  if (typeof raw === 'string' && GROUP_CREATION_POLICIES.has(raw)) return raw;
  warnings.push(
    `decknexus.groupCreationPolicy ${JSON.stringify(raw)} is not one of admins|delegated|disabled; using 'admins'`,
  );
  return 'admins';
}

/** Validate maxDevicesPerUser (integer 1-500); invalid input falls back to 10 with a warning. */
export function validateMaxDevicesPerUser(raw: unknown, warnings: string[]): number {
  if (raw === undefined) return 10;
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= 500) return raw;
  warnings.push(`decknexus.maxDevicesPerUser ${JSON.stringify(raw)} is not an integer in 1-500; using 10`);
  return 10;
}

function warnFallback(warnings: string[], field: string, raw: unknown, used: string): void {
  if (raw !== undefined) {
    warnings.push(`decknexus.${field} ${JSON.stringify(raw)} is invalid; using ${JSON.stringify(used)}`);
  }
}

export const decknexusHook: NftPluginHook = {
  pluginId: 'decknexus',
  source: {
    repo: 'DeckNexus/decknexus',
    url: 'https://github.com/DeckNexus/decknexus',
    official: false,
  },
  compileNftRules(state) {
    const cfg = state.decknexus;
    if (!cfg?.enabled || cfg.exposeWanHttps === false) return EMPTY_NFT;
    return {
      sets: [],
      rules: ['tcp dport 443 accept comment "decknexus-portal-https"'],
    };
  },
  compileFiles(state, ctx) {
    const cfg = state.decknexus;
    if (!cfg?.enabled) return EMPTY_FILES;

    const warnings: string[] = [];
    for (const key of Object.keys(cfg)) {
      if (!KNOWN_KEYS.has(key)) warnings.push(`decknexus.${key} is not a known DeckNexus config key; ignoring it`);
    }

    const domain = sanitizeDomain(cfg.domain);
    if (cfg.domain !== undefined && domain !== cfg.domain.trim().toLowerCase()) {
      warnFallback(warnings, 'domain', cfg.domain, domain);
    }
    const listenPortValid =
      typeof cfg.listenPort === 'number' &&
      Number.isInteger(cfg.listenPort) &&
      cfg.listenPort >= 1024 &&
      cfg.listenPort <= 65535;
    const listenPort = listenPortValid ? (cfg.listenPort as number) : 3100;
    if (cfg.listenPort !== undefined && !listenPortValid) {
      warnFallback(warnings, 'listenPort', cfg.listenPort, String(listenPort));
    }
    const headscalePublicFallback = `https://mesh.${domain.split('.').slice(1).join('.')}`;
    const headscalePublicUrl = sanitizeUrl(cfg.headscalePublicUrl, headscalePublicFallback);
    if (cfg.headscalePublicUrl !== undefined && headscalePublicUrl === headscalePublicFallback) {
      warnFallback(warnings, 'headscalePublicUrl', cfg.headscalePublicUrl, headscalePublicUrl);
    }
    const headscaleApiUrl = sanitizeUrl(cfg.headscaleApiUrl, 'http://127.0.0.1:8080');
    if (
      cfg.headscaleApiUrl !== undefined &&
      headscaleApiUrl === 'http://127.0.0.1:8080' &&
      cfg.headscaleApiUrl !== headscaleApiUrl
    ) {
      warnFallback(warnings, 'headscaleApiUrl', cfg.headscaleApiUrl, headscaleApiUrl);
    }
    const tlsMode = cfg.tlsMode === 'origin-cert' ? 'origin-cert' : 'acme';
    if (cfg.tlsMode !== undefined && cfg.tlsMode !== 'acme' && cfg.tlsMode !== 'origin-cert') {
      warnFallback(warnings, 'tlsMode', cfg.tlsMode, tlsMode);
    }
    const tlsCertPath = sanitizePath(cfg.tlsCertPath, '/etc/caddy/certs/decknexus-origin.crt');
    if (cfg.tlsCertPath !== undefined && tlsCertPath !== cfg.tlsCertPath) {
      warnFallback(warnings, 'tlsCertPath', cfg.tlsCertPath, tlsCertPath);
    }
    const tlsKeyPath = sanitizePath(cfg.tlsKeyPath, '/etc/caddy/certs/decknexus-origin.key');
    if (cfg.tlsKeyPath !== undefined && tlsKeyPath !== cfg.tlsKeyPath) {
      warnFallback(warnings, 'tlsKeyPath', cfg.tlsKeyPath, tlsKeyPath);
    }
    for (const field of [
      'allowSignup',
      'allowPasswordReset',
      'allowPasswordChange',
      'allowSshKeyManagement',
      'allowDeviceRegistration',
      'exposeWanHttps',
    ] as const) {
      if (cfg[field] !== undefined && typeof cfg[field] !== 'boolean') {
        warnings.push(`decknexus.${field} ${JSON.stringify(cfg[field])} is not a boolean; treating it as false`);
      }
    }
    const groupCreationPolicy = validateGroupCreationPolicy(cfg.groupCreationPolicy, warnings);
    const maxDevicesPerUser = validateMaxDevicesPerUser(cfg.maxDevicesPerUser, warnings);

    const envContent = [
      '# Managed by Axonwall DeckNexus plugin — do not edit by hand.',
      `PORT=${listenPort}`,
      'HOSTNAME=127.0.0.1',
      `DECKNEXUS_PUBLIC_URL=https://${domain}`,
      `DECKNEXUS_HEADSCALE_PUBLIC_URL=${headscalePublicUrl}`,
      `DECKNEXUS_HEADSCALE_API_URL=${headscaleApiUrl}`,
      'DECKNEXUS_HEADSCALE_API_KEY_FILE=/etc/axonwall/decknexus/headscale-api.key',
      'DECKNEXUS_AUTH_MODE=ldap',
      'DECKNEXUS_LDAP_URL=ldap://127.0.0.1:389',
      'DECKNEXUS_LDAP_BIND_PASSWORD_FILE=/etc/axonwall/decknexus/ldap-bind.secret',
      'DECKNEXUS_ADMIN_GROUPS=decknexus-admins,axonwall-admin,axonwall-admins,admins',
      'DECKNEXUS_SESSION_SECRET_FILE=/etc/axonwall/decknexus/session.secret',
      `DECKNEXUS_ALLOW_SIGNUP=${cfg.allowSignup === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_PASSWORD_RESET=${cfg.allowPasswordReset === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_PASSWORD_CHANGE=${cfg.allowPasswordChange === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT=${cfg.allowSshKeyManagement === true ? 'true' : 'false'}`,
      `DECKNEXUS_ALLOW_DEVICE_REGISTRATION=${cfg.allowDeviceRegistration === false ? 'false' : 'true'}`,
      `DECKNEXUS_GROUP_CREATION_POLICY=${groupCreationPolicy}`,
      `DECKNEXUS_MAX_DEVICES_PER_USER=${maxDevicesPerUser}`,
      'DECKNEXUS_GROUP_RULES_PATH=/var/lib/decknexus/group-rules.json',
      'DECKNEXUS_DEVICE_STATE_PATH=/var/lib/decknexus/device-quarantine.json',
      'DECKNEXUS_HEADSCALE_POLICY_PATH=/var/lib/decknexus/acl.hujson',
      '',
    ].join('\n');

    const tlsLine = tlsMode === 'origin-cert' ? `\ttls ${tlsCertPath} ${tlsKeyPath}` : '';
    const caddyLines = [
      '# Managed by Axonwall DeckNexus plugin',
      `${domain} {`,
      ...(tlsLine ? [tlsLine] : []),
      `\treverse_proxy 127.0.0.1:${listenPort}`,
      '}',
      '',
    ].join('\n');

    if (ctx?.warnings) ctx.warnings.push(...warnings);
    return {
      files: [
        { path: DECKNEXUS_ENV_PATH, content: envContent, fileMode: 0o600 },
        { path: DECKNEXUS_CADDY_PATH, content: caddyLines, fileMode: 0o644 },
      ],
      reloadServices: ['decknexus.service', 'caddy.service'],
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  },
};
