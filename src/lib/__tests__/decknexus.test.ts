import { describe, expect, it } from 'vitest';
import { loadConfig } from '../config';
import { extractNodeRegistrationKey, sanitizeHeadscaleUsername } from '../headscale';
import { assertValidLdapIdent, escapeLdapFilterValue } from '../ldap';
import { compileHeadscaleAclPolicy, evaluateUserNetworkAccess } from '../policy';

describe('DeckNexus fail-closed config defaults', () => {
  it('defaults signup, password reset, and password change to false', () => {
    const cfg = loadConfig({});
    expect(cfg.allowSignup).toBe(false);
    expect(cfg.allowPasswordReset).toBe(false);
    expect(cfg.allowPasswordChange).toBe(false);
    expect(cfg.allowDeviceRegistration).toBe(true);
    expect(cfg.groupCreationPolicy).toBe('admins');
    expect(cfg.maxDevicesPerUser).toBe(10);
  });

  it('allows explicit opt-in via environment variables', () => {
    const cfg = loadConfig({
      DECKNEXUS_ALLOW_SIGNUP: 'true',
      DECKNEXUS_ALLOW_PASSWORD_RESET: '1',
      DECKNEXUS_ALLOW_PASSWORD_CHANGE: 'yes',
      DECKNEXUS_GROUP_CREATION_POLICY: 'delegated',
    });
    expect(cfg.allowSignup).toBe(true);
    expect(cfg.allowPasswordReset).toBe(true);
    expect(cfg.allowPasswordChange).toBe(true);
    expect(cfg.groupCreationPolicy).toBe('delegated');
  });
});

describe('Headscale key & LDAP sanitization', () => {
  it('extracts mkey from raw token or full headscale command', () => {
    const mkey = 'mkey:' + 'a'.repeat(64);
    expect(extractNodeRegistrationKey(mkey)).toBe(mkey);
    expect(
      extractNodeRegistrationKey(`headscale nodes register --user alice --key ${mkey}`)
    ).toBe(mkey);
    expect(() => extractNodeRegistrationKey('bad; rm -rf /')).toThrow();
  });

  it('sanitizes usernames and escapes LDAP filter injection characters', () => {
    expect(sanitizeHeadscaleUsername('Alice.Smith')).toBe('alice.smith');
    expect(() => assertValidLdapIdent('admin)(|(uid=*', 'username')).toThrow();
    expect(escapeLdapFilterValue('a*(b)\\c')).toBe('a\\2a\\28b\\29\\5cc');
  });
});

describe('Headscale ACL policy compilation & Nexus access evaluation', () => {
  it('compiles LDAP groups and firewall subnet rules into HuJSON policy', () => {
    const policy = compileHeadscaleAclPolicy(
      [
        { cn: 'decknexus-admins', dn: 'cn=decknexus-admins,ou=groups,dc=axonwall,dc=local', members: ['alice'] },
        { cn: 'ops-oltorf', dn: 'cn=ops-oltorf,ou=groups,dc=axonwall,dc=local', members: ['bob', 'carol'] },
      ],
      [
        {
          groupCn: 'ops-oltorf',
          destinations: ['10.11.5.0/24'],
          ports: ['22', '443'],
        },
      ]
    );

    expect(policy.groups['group:ops-oltorf']).toEqual(['bob@', 'carol@']);
    expect(policy.tagOwners['tag:quarantined']).toContain('group:decknexus-admins');
    expect(policy.acls.some((rule) => rule.src.includes('tag:quarantined'))).toBe(false);
    expect(policy.acls).toContainEqual({
      action: 'accept',
      src: ['group:ops-oltorf'],
      dst: ['10.11.5.0/24:22', '10.11.5.0/24:443'],
    });
  });

  it('evaluates per-user network access matrix accurately', () => {
    const matrix = evaluateUserNetworkAccess(
      ['ops-oltorf'],
      false,
      [{ groupCn: 'ops-oltorf', destinations: ['10.11.5.0/24'], ports: ['*'] }],
      [
        { prefix: '10.11.5.0/24', nodeName: 'ichabod', enabled: true },
        { prefix: '10.80.0.0/24', nodeName: 'klaxon', enabled: true },
      ]
    );

    expect(matrix[0].granted).toBe(true);
    expect(matrix[0].grantedBy).toEqual(['ops-oltorf']);
    expect(matrix[1].granted).toBe(false);
  });
});
