import { describe, expect, it } from 'vitest';
import { loadConfig } from '../config';
import { extractNodeRegistrationKey, sanitizeHeadscaleUsername } from '../headscale';
import { assertValidLdapIdent, escapeLdapFilterValue, normalizeSshPublicKeys, validateSshPublicKey } from '../ldap';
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

describe('LDAP SSH public key validation & normalization', () => {
  const validPayload = 'A'.repeat(68);

  it('accepts supported OpenSSH key types and normalizes whitespace and comments', () => {
    const edKey = `  ssh-ed25519   ${validPayload}   alice@laptop  workstation  `;
    expect(validateSshPublicKey(edKey)).toBe(`ssh-ed25519 ${validPayload} alice@laptop workstation`);

    const rsaKey = `ssh-rsa ${validPayload}`;
    expect(validateSshPublicKey(rsaKey)).toBe(rsaKey);

    const ecdsaKey = `ecdsa-sha2-nistp256 ${validPayload} yubikey`;
    expect(validateSshPublicKey(ecdsaKey)).toBe(ecdsaKey);

    const skEdKey = `sk-ssh-ed25519@openssh.com ${validPayload} fido2`;
    expect(validateSshPublicKey(skEdKey)).toBe(skEdKey);

    const skEcdsaKey = `sk-ecdsa-sha2-nistp256@openssh.com ${validPayload} fido2`;
    expect(validateSshPublicKey(skEcdsaKey)).toBe(skEcdsaKey);
  });

  it('rejects private keys, control characters, unsupported types, and invalid base64', () => {
    expect(() =>
      validateSshPublicKey('-----BEGIN OPENSSH PRIVATE KEY-----')
    ).toThrow();
    expect(() =>
      validateSshPublicKey(`ssh-ed25519 ${validPayload}\nssh-ed25519 ${validPayload}`)
    ).toThrow(/control characters/i);
    expect(() =>
      validateSshPublicKey(`ssh-dss ${validPayload} legacy`)
    ).toThrow(/Unsupported SSH key type/i);
    expect(() =>
      validateSshPublicKey('ssh-ed25519 not-valid-base64!')
    ).toThrow(/base64/i);
    expect(() =>
      validateSshPublicKey('ssh-ed25519 AAAA')
    ).toThrow(/base64/i);
    expect(() => validateSshPublicKey('   ')).toThrow(/empty/i);
  });

  it('deduplicates keys while preserving order and enforces maxKeys limit', () => {
    const k1 = `ssh-ed25519 ${validPayload} one`;
    const k2 = `ssh-rsa ${'B'.repeat(68)} two`;
    expect(normalizeSshPublicKeys([`  ${k1} `, k2, k1])).toEqual([k1, k2]);

    const tooMany = Array.from({ length: 21 }, (_, i) => `ssh-ed25519 ${validPayload} k${i}`);
    expect(() => normalizeSshPublicKeys(tooMany)).toThrow(/Maximum of 20/i);
  });
});
