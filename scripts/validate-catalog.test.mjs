/**
 * Tests for scripts/validate-catalog.mjs.
 *
 * Dependency-free: node:test + node:assert only, so the plugins repo CI
 * can run them with `node --test scripts/` and no package manager.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { validateManifest } from './validate-catalog.mjs';

/** @param {Record<string, any>} [overrides] @returns {Record<string, any>} */
function baseManifest(overrides = {}) {
  return {
    id: 'example-plugin',
    name: 'Example Plugin',
    version: '0.1.0',
    category: 'extension',
    defaultEnabled: false,
    dependencies: [],
    description: 'An example plugin.',
    author: 'Axonwall Community',
    systemdUnits: [],
    privileges: [],
    packages: { debian: [], alpine: [], arch: [] },
    cliBinaries: [],
    binaries: [],
    binDirs: [],
    env: {},
    ...overrides,
  };
}

describe('validateManifest', () => {
  it('accepts a minimal valid manifest', () => {
    const errors = validateManifest({ id: 'my-plugin', name: 'My Plugin', version: '1.0.0' }, 'test');
    assert.deepEqual(errors, []);
  });

  it('accepts a full valid manifest with source and verification fields', () => {
    const errors = validateManifest(
      baseManifest({
        source: {
          repo: 'axonwall/plugins',
          url: 'https://github.com/axonwall/plugins',
          ref: '3c45442c6911547b52178b0f2b1dbef02466152575382e45a7c2a733e5dafedf',
          official: true,
          verification: {
            catalogSha256: '0'.repeat(64),
            signatureAlgorithm: 'RSA-PKCS1v15-SHA256',
            signingKeyFingerprint: 'AA:BB:CC',
          },
        },
        nftHooks: [{ table: 'inet filter', chain: 'input', priority: 10 }],
        menuEntry: { title: 'Example', path: '/services/example-plugin' },
      }),
      'test',
    );
    assert.deepEqual(errors, []);
  });

  it('rejects an unknown field (the Go reader uses DisallowUnknownFields)', () => {
    const errors = validateManifest(baseManifest({ typoField: true }), 'test');
    assert.equal(errors.length, 1);
    assert.match(errors[0], /unknown field "typoField"/);
  });

  it('rejects a bad id', () => {
    const errors = validateManifest(baseManifest({ id: 'Bad_Id!' }), 'test');
    assert.ok(errors.some((e) => e.includes('id must match')));
  });

  it('rejects a core- id', () => {
    const errors = validateManifest(baseManifest({ id: 'core-foo' }), 'test');
    assert.ok(errors.some((e) => e.includes('core id')));
  });

  it('rejects category core_role', () => {
    const errors = validateManifest(baseManifest({ category: 'core_role' }), 'test');
    assert.ok(errors.some((e) => e.includes('core_role')));
  });

  it('rejects a source ref that is a branch, not a pinned SHA', () => {
    const errors = validateManifest(
      baseManifest({
        source: { repo: 'example/repo', ref: 'main' },
      }),
      'test',
    );
    assert.ok(errors.some((e) => e.includes('pinned commit SHA')));
  });

  it('rejects a SHA256_TODO_* marker in binaries', () => {
    const errors = validateManifest(
      baseManifest({
        binaries: [
          {
            kind: 'binary',
            name: 'example',
            url: 'https://example.com/example',
            sha256: 'SHA256_TODO_example',
          },
        ],
      }),
      'test',
    );
    assert.ok(errors.some((e) => e.includes('SHA256_TODO_* marker')));
  });

  it('rejects a binaries entry with a non-hex sha256', () => {
    const errors = validateManifest(
      baseManifest({
        binaries: [
          {
            kind: 'binary',
            name: 'example',
            url: 'https://example.com/example',
            sha256: 'not-a-hash',
          },
        ],
      }),
      'test',
    );
    assert.ok(errors.some((e) => e.includes('64-char hex digest')));
  });

  it('rejects duplicate binary names', () => {
    const entry = {
      kind: 'binary',
      name: 'example',
      url: 'https://example.com/example',
      sha256: 'a'.repeat(64),
    };
    const errors = validateManifest(baseManifest({ binaries: [entry, { ...entry }] }), 'test');
    assert.ok(errors.some((e) => e.includes('unique names')));
  });

  it('rejects a distroPackage entry missing its distro fields', () => {
    const errors = validateManifest(
      baseManifest({
        binaries: [{ kind: 'distroPackage', name: 'foo', sha256: 'a'.repeat(64) }],
      }),
      'test',
    );
    assert.ok(errors.length > 0);
    assert.ok(errors.some((e) => e.includes('distro')));
  });

  it('rejects extract tree with pathInArchive', () => {
    const errors = validateManifest(
      baseManifest({
        binaries: [
          {
            kind: 'archive',
            name: 'foo',
            url: 'https://example.com/foo.tar.gz',
            sha256: 'a'.repeat(64),
            extract: 'tree',
            pathInArchive: 'foo',
          },
        ],
      }),
      'test',
    );
    assert.ok(errors.some((e) => e.includes('pathInArchive must be omitted')));
  });

  it('rejects an ldapIntegration without a service account', () => {
    const errors = validateManifest(baseManifest({ ldapIntegration: { groups: [] } }), 'test');
    assert.ok(errors.some((e) => e.includes('serviceAccountCn')));
  });

  it('rejects an ldap group with a gidNumber out of range', () => {
    const errors = validateManifest(
      baseManifest({
        ldapIntegration: {
          serviceAccountCn: 'example',
          groups: [{ cn: 'example', gidNumber: 999, role: 'readonly' }],
        },
      }),
      'test',
    );
    assert.ok(errors.some((e) => e.includes('gidNumber')));
  });

  it('rejects a binDir that escapes the plugin directory', () => {
    const errors = validateManifest(baseManifest({ binDirs: ['../escape'] }), 'test');
    assert.ok(errors.some((e) => e.includes('binDirs')));
  });

  it('rejects an env key that is not a valid env-var name', () => {
    const errors = validateManifest(baseManifest({ env: { 'not-a-key': 'x' } }), 'test');
    assert.ok(errors.some((e) => e.includes('env key')));
  });
});
