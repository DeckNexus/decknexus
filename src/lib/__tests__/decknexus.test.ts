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
  const edKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC4GOmynVSbV8rd1D5TRHbsQGJt8TAvn/bzZGDwqg6Od alice@laptop';
  const rsaKey = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDumFmQSfjp1PgIjnS9K56W97HKNIVBYxiVl7tzzwnZ6LJrnc33MbBXq49B3VJ8BfjOktbFM8wH5DrQc5YqhYAcKMnMp55gXoYF4YcCMyQlKH4F6jR6/SpMpzSzeTgg9JtdjmypkcCJHYE4Jslz+O0+M0uMFijJOQKJI53xpsAvJupgf7R/d/mkr8YOjurHojT+uVS1slXb6mnD7CIHZ/PKUUvEeOj7eN9RSvdqfr4HvIjetgoiciz7XkpQk8h4cLmJcON1mhr0h4JwvI1DGrDIx/3pATotO4n6BccC2CbUUrWl3lvntA1fR3/FQ3Hv73qv0HqOj7oJijPsr85HfU4Sv3eqru84PUFcYxQBiGkzT0O1+6DHlT9FBk7UMeCqYqmJi8nVvVKMsIYm71a4n1O6NFJ0a14DJWXhj0Y4IXJwErc66Wwpa4q1bG4JaM7m4Kk3yVCf1YbthUkOQJqtbzWZ0IRdeyzNSmIXRVDRgBtlaBcwOF7FwUJKP4T1A+BUgIs= alice@laptop';
  const ecdsaKey = 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO1EHCAep4eascVnCUL3RP3Ls9Aj76oo3K41c2Y6bzEC2e/sp1NUTBOUgucP6/TQcYxGPnmiiUel9YBhfXlFMUY= alice@laptop';

  it('accepts real OpenSSH keys and normalizes whitespace and comments', () => {
    const spaced = '  ' + edKey.replace(' ', '   ') + '  workstation  ';
    expect(validateSshPublicKey(spaced)).toBe(edKey + ' workstation');
    expect(validateSshPublicKey(rsaKey)).toBe(rsaKey);
    expect(validateSshPublicKey(ecdsaKey)).toBe(ecdsaKey);
  });

  it('rejects algorithm mismatch, fake payloads, and weak RSA', () => {
    const edPayload = edKey.split(' ')[1];
    expect(() => validateSshPublicKey(`ssh-rsa ${edPayload}`)).toThrow(/algorithm mismatch/i);
    expect(() => validateSshPublicKey('ssh-ed25519 ' + 'A'.repeat(68))).toThrow();
  });

  it('rejects private keys, control characters, unsupported types, and invalid base64', () => {
    expect(() => validateSshPublicKey('-----BEGIN OPENSSH PRIVATE KEY-----')).toThrow();
    expect(() => validateSshPublicKey(edKey + '\n' + edKey)).toThrow(/control characters/i);
    expect(() => validateSshPublicKey('ssh-dss ' + 'A'.repeat(68) + ' legacy')).toThrow(/Unsupported SSH key type/i);
    expect(() => validateSshPublicKey('ssh-ed25519 not-valid-base64!')).toThrow(/base64/i);
    expect(() => validateSshPublicKey('ssh-ed25519 AAAA')).toThrow(/base64/i);
    expect(() => validateSshPublicKey('   ')).toThrow(/empty/i);
  });

  it('deduplicates keys while preserving order and enforces maxKeys limit', () => {
    expect(normalizeSshPublicKeys(['  ' + edKey + ' ', rsaKey, edKey])).toEqual([edKey, rsaKey]);
    const tooMany = Array.from({ length: 21 }, (_, i) => edKey + ' k' + i);
    expect(() => normalizeSshPublicKeys(tooMany)).toThrow(/Maximum of 20/i);
  });
});
