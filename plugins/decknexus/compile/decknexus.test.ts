import { describe, expect, it } from 'vitest';
import { DECKNEXUS_CADDY_PATH, DECKNEXUS_ENV_PATH, decknexusHook } from './index';

describe('decknexus Axonwall plugin compiler', () => {
  it('emits nothing when disabled', () => {
    expect(decknexusHook.compileFiles?.({ decknexus: { enabled: false } }).files).toEqual([]);
    expect(decknexusHook.compileNftRules?.({ decknexus: { enabled: false } }).rules).toEqual([]);
  });

  it('emits fail-closed env and Cloudflare Origin CA Caddy vhost when configured', () => {
    const out = decknexusHook.compileFiles?.({
      decknexus: {
        enabled: true,
        domain: 'portal.axonwall.com',
        headscalePublicUrl: 'https://mesh.axonwall.com',
        tlsMode: 'origin-cert',
      },
    });
    expect(out?.files).toHaveLength(2);
    const envFile = out?.files.find((f) => f.path === DECKNEXUS_ENV_PATH);
    const caddyFile = out?.files.find((f) => f.path === DECKNEXUS_CADDY_PATH);
    expect(envFile?.fileMode).toBe(0o600);
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_SIGNUP=false');
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_PASSWORD_RESET=false');
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_PASSWORD_CHANGE=false');
    expect(envFile?.content).toContain('DECKNEXUS_ALLOW_SSH_KEY_MANAGEMENT=false');
    expect(envFile?.content).toContain('DECKNEXUS_ADMIN_GROUPS=decknexus-admins,axonwall-admin,axonwall-admins,admins');
    expect(caddyFile?.content).toContain('portal.axonwall.com {');
    expect(caddyFile?.content).toContain(
      'tls /etc/caddy/certs/decknexus-origin.crt /etc/caddy/certs/decknexus-origin.key',
    );
  });
});

describe('decknexus compiler input validation & warnings', () => {
  it('warns instead of silently fixing invalid domain/port/tlsMode', () => {
    const ctx: { warnings: string[] } = { warnings: [] };
    const out = decknexusHook.compileFiles?.(
      // Deliberately invalid DesiredState, as an operator typo would produce.
      { decknexus: { enabled: true, domain: 'not a domain!', listenPort: 80, tlsMode: 'bogus' } } as never,
      ctx,
    );
    expect(out?.warnings?.join('\n')).toMatch(/domain .* is invalid/);
    expect(out?.warnings?.join('\n')).toMatch(/listenPort 80 is invalid/);
    expect(out?.warnings?.join('\n')).toMatch(/tlsMode "bogus" is invalid/);
    expect(ctx.warnings).toEqual(out?.warnings);
    const env = out?.files.find((f) => f.path === DECKNEXUS_ENV_PATH)?.content ?? '';
    expect(env).toContain('PORT=3100');
    expect(env).toContain('DECKNEXUS_PUBLIC_URL=https://portal.axonwall.local');
  });

  it('rejects env-injection via groupCreationPolicy and non-integer maxDevicesPerUser', () => {
    const out = decknexusHook.compileFiles?.({
      decknexus: {
        enabled: true,
        groupCreationPolicy: 'admins\nDECKNEXUS_ALLOW_SIGNUP=true',
        maxDevicesPerUser: '10; rm -rf /',
      },
    } as never);
    const env = out?.files.find((f) => f.path === DECKNEXUS_ENV_PATH)?.content ?? '';
    expect(env).toContain('DECKNEXUS_GROUP_CREATION_POLICY=admins');
    expect(env).toContain('DECKNEXUS_MAX_DEVICES_PER_USER=10');
    expect(env).not.toContain('rm -rf');
    expect(out?.warnings).toHaveLength(2);
  });

  it('warns on unknown config keys and non-boolean flags', () => {
    const out = decknexusHook.compileFiles?.({
      decknexus: { enabled: true, allowSignup: 'yes', typoKey: true },
    } as never);
    expect(out?.warnings?.join('\n')).toMatch(/allowSignup "yes" is not a boolean/);
    expect(out?.warnings?.join('\n')).toMatch(/typoKey is not a known DeckNexus config key/);
    const env = out?.files.find((f) => f.path === DECKNEXUS_ENV_PATH)?.content ?? '';
    expect(env).toContain('DECKNEXUS_ALLOW_SIGNUP=false');
  });

  it('accepts valid delegated policy and device cap without warnings', () => {
    const out = decknexusHook.compileFiles?.({
      decknexus: { enabled: true, groupCreationPolicy: 'delegated', maxDevicesPerUser: 25 },
    });
    expect(out?.warnings).toBeUndefined();
    const env = out?.files.find((f) => f.path === DECKNEXUS_ENV_PATH)?.content ?? '';
    expect(env).toContain('DECKNEXUS_GROUP_CREATION_POLICY=delegated');
    expect(env).toContain('DECKNEXUS_MAX_DEVICES_PER_USER=25');
  });

  it('snapshot: default enabled compile output', () => {
    const out = decknexusHook.compileFiles?.({ decknexus: { enabled: true, domain: 'portal.example.com' } });
    expect(out).toMatchSnapshot();
  });
});
