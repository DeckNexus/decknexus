#!/usr/bin/env node
import { existsSync } from 'node:fs';
/**
 * validate-catalog.mjs — validate every plugin.json in this repo and
 * regenerate catalog.json.
 *
 * This is the "are the three copies in sync" gate's plugins-repo half
 * (migration plan §1, Batch 0). It enforces the contract in
 * catalog.schema.json and in the Go manifest reader
 * (apps/axonwalld/engine/plugin_manifest_reader.go, monorepo PR #263):
 * the exact field set (unknown fields are rejected — nftHooks and
 * menuEntry are the only TS-side-only fields, accepted and ignored by
 * the reader), the id rule, and fail-closed sha256 pins.
 *
 * Rules enforced here that JSON Schema alone does not:
 *  - SHA256_TODO_* markers are REJECTED. The TS schema allows them as
 *    a temporary marker, but the Go reader rejects them at load time
 *    and a published catalog entry must be installable.
 *  - No plugin id may start with "core-" — core plugins stay in the
 *    monorepo and can never be provided by any repo in this catalog.
 *  - Every dependencies[] entry must resolve to an id in this catalog
 *    or to a monorepo core id (core-firewall, core-nas, core-k3s,
 *    core-virt, core-vigilante); anything else fails with the id named.
 *  - Duplicate ids across the catalog fail.
 *  - source.ref, when present, must be a pinned commit SHA (40 or 64
 *    hex) — never a branch.
 *
 * Usage:
 *   node scripts/validate-catalog.mjs        validate + regenerate catalog.json
 *                                             (a local run fixes the drift)
 *   node scripts/validate-catalog.mjs --check
 *                                             validate only, do not write;
 *                                             exits 1 if catalog.json is stale
 *                                             (this is what CI runs)
 *
 * No dependencies — Node built-ins only. The template's plugin.json
 * (templates/plugin-template/plugin.json) is validated for shape too,
 * but it is NOT included in catalog.json.
 */
import { readdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PLUGINS_DIR = path.join(REPO_ROOT, 'plugins');
const TEMPLATE_MANIFEST = path.join(REPO_ROOT, 'templates', 'plugin-template', 'plugin.json');
const CATALOG_PATH = path.join(REPO_ROOT, 'catalog.json');

// Monorepo core roles (stay in axonwall/axonwall; never in this catalog).
// A dependency on one of these is allowed — the core plugin exists, just
// not in this repo. See docs/plugin-contract.md.
// Plugins provided by the official Axonwall catalog (not this repo, not
// core roles) that entries here may legitimately depend on.
export const EXTERNAL_IDS = new Set(['headscale']);

const CORE_IDS = new Set(['core-firewall', 'core-nas', 'core-k3s', 'core-virt', 'core-vigilante']);

// The exact field set the Go manifest reader accepts. Anything else is
// rejected (DisallowUnknownFields), so a typo'd field fails loudly.
const MANIFEST_FIELDS = new Set([
  'id',
  'name',
  'version',
  'category',
  'description',
  'author',
  'defaultEnabled',
  'dependencies',
  'systemdUnits',
  'privileges',
  'ldapIntegration',
  'packages',
  'cliBinaries',
  'binaries',
  'binDirs',
  'env',
  'source',
  'nftHooks',
  'menuEntry',
]);

const SOURCE_FIELDS = new Set(['repo', 'url', 'ref', 'official', 'verification']);
const VERIFICATION_FIELDS = new Set(['catalogSha256', 'signatureAlgorithm', 'signingKeyFingerprint']);

const ID_RE = /^[a-z0-9-]+$/;
const SHA256_RE = /^[0-9a-fA-F]{64}$/;
const SHA256_TODO_RE = /^SHA256_TODO_[A-Za-z0-9_-]+$/;
const PIN_RE = /^[0-9a-f]{40}$|^[0-9a-f]{64}$/;
const BINARY_NAME_RE = /^[a-zA-Z0-9._-]+$/;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const DEBIAN_PACKAGE_RE = /^[a-z0-9][a-z0-9+.-]*$/;
const DEBIAN_VERSION_RE = /^(?:\d+:)?[0-9][a-zA-Z0-9.+~:-]*$/;
const DEBIAN_ARCH_RE = /^[a-z0-9][a-z0-9-]*$/;
const OS_VALUES = new Set(['debian', 'alpine', 'arch']);
const LDAP_ROLES = new Set(['admin', 'operator', 'readonly', 'vigil']);

/** @param {string[]} errors @param {string} message */
function fail(errors, message) {
  errors.push(message);
}

/** @param {unknown} v @returns {v is Record<string, any>} */
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** @param {unknown} v @returns {v is string[]} */
function isStringArray(v) {
  return Array.isArray(v) && v.every((x) => typeof x === 'string');
}

/** @param {Record<string, any>} obj @param {Set<string>} allowed @param {string} where @param {string[]} errors */
function checkUnknownFields(obj, allowed, where, errors) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      fail(errors, `${where}: unknown field ${JSON.stringify(key)} (the Go manifest reader rejects unknown fields)`);
    }
  }
}

/** @param {unknown} val @returns {boolean} */
function isValidHttpUrl(val) {
  if (typeof val !== 'string' || !val || /\s/.test(val)) return false;
  try {
    const parsed = new URL(val);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

/** @param {unknown} val @returns {boolean} */
function isValidRelativeArchivePath(val) {
  if (typeof val !== 'string' || !val || val.startsWith('/') || val.includes('\\') || /\s/.test(val)) return false;
  const segments = val.split('/');
  return !segments.some((seg) => seg === '' || seg === '..' || seg === '.');
}

/** @param {unknown} val @returns {boolean} */
function isValidBinDir(val) {
  if (typeof val !== 'string' || !val || val.startsWith('/') || val.includes('\\')) return false;
  return !val.split('/').some((seg) => seg === '' || seg === '..');
}

/** @param {unknown} oses @param {string} where @param {string[]} errors */
function validateOses(oses, where, errors) {
  if (oses === undefined) return;
  if (!Array.isArray(oses)) {
    fail(errors, `${where}: oses must be an array`);
    return;
  }
  for (const os of oses) {
    if (!OS_VALUES.has(os)) fail(errors, `${where}: unknown os ${JSON.stringify(os)} (want debian, alpine, or arch)`);
  }
  if (new Set(oses).size !== oses.length) fail(errors, `${where}: oses entries must be unique`);
}

/** @param {unknown} sha @param {string} where @param {string[]} errors */
function validateSha256(sha, where, errors) {
  if (typeof sha !== 'string') {
    fail(errors, `${where}: sha256 must be a string`);
    return;
  }
  if (SHA256_TODO_RE.test(sha)) {
    // The TS schema allows the marker; the reader and this catalog do not.
    fail(
      errors,
      `${where}: sha256 is a SHA256_TODO_* marker — replace it with the real 64-hex digest before publishing (the daemon fails closed on markers)`,
    );
    return;
  }
  if (!SHA256_RE.test(sha)) {
    fail(errors, `${where}: sha256 must be a 64-char hex digest`);
  }
}

/** @param {any} entry @param {string} where @param {string[]} errors */
function validateBundledBinary(entry, where, errors) {
  if (!isPlainObject(entry)) {
    fail(errors, `${where}: binaries entries must be objects`);
    return;
  }
  const kind = entry.kind;
  if (kind === 'archive') {
    checkUnknownFields(
      entry,
      new Set(['kind', 'name', 'url', 'sha256', 'format', 'pathInArchive', 'extract', 'stripComponents', 'oses']),
      where,
      errors,
    );
    if (
      typeof entry.name !== 'string' ||
      !BINARY_NAME_RE.test(entry.name) ||
      entry.name === '.' ||
      entry.name === '..'
    ) {
      fail(errors, `${where}: name must be a plain file name`);
    }
    if (!isValidHttpUrl(entry.url)) fail(errors, `${where}: url must be an http(s) URL`);
    validateSha256(entry.sha256, `${where}.sha256`, errors);
    if (entry.format !== undefined && !['tar', 'tar.gz', 'tgz', 'zip'].includes(entry.format)) {
      fail(errors, `${where}: format must be tar, tar.gz, tgz, or zip`);
    }
    if (entry.pathInArchive !== undefined && !isValidRelativeArchivePath(entry.pathInArchive)) {
      fail(errors, `${where}: pathInArchive must be a clean relative path with no '..'`);
    }
    if (entry.extract !== undefined && !['binary', 'tree'].includes(entry.extract)) {
      fail(errors, `${where}: extract must be binary or tree`);
    }
    if (entry.extract === 'tree' && entry.pathInArchive !== undefined) {
      fail(errors, `${where}: pathInArchive must be omitted with extract "tree"`);
    }
    if (entry.stripComponents !== undefined) {
      if (entry.extract !== 'tree') fail(errors, `${where}: stripComponents is only meaningful with extract "tree"`);
      if (!Number.isInteger(entry.stripComponents) || entry.stripComponents < 0 || entry.stripComponents > 8) {
        fail(errors, `${where}: stripComponents must be an integer in 0-8`);
      }
    }
    validateOses(entry.oses, where, errors);
  } else if (kind === 'binary') {
    // Strict: format, pathInArchive and every distro field are rejected.
    checkUnknownFields(entry, new Set(['kind', 'name', 'url', 'sha256', 'oses']), where, errors);
    if (
      typeof entry.name !== 'string' ||
      !BINARY_NAME_RE.test(entry.name) ||
      entry.name === '.' ||
      entry.name === '..'
    ) {
      fail(errors, `${where}: name must be a plain file name`);
    }
    if (!isValidHttpUrl(entry.url)) fail(errors, `${where}: url must be an http(s) URL`);
    validateSha256(entry.sha256, `${where}.sha256`, errors);
    validateOses(entry.oses, where, errors);
  } else if (kind === 'distroPackage') {
    checkUnknownFields(
      entry,
      new Set(['kind', 'name', 'sha256', 'distro', 'package', 'source', 'version', 'arch', 'oses']),
      where,
      errors,
    );
    if (
      typeof entry.name !== 'string' ||
      !BINARY_NAME_RE.test(entry.name) ||
      entry.name === '.' ||
      entry.name === '..'
    ) {
      fail(errors, `${where}: name must be a plain file name`);
    }
    validateSha256(entry.sha256, `${where}.sha256`, errors);
    if (entry.distro !== 'debian') fail(errors, `${where}: distro must be "debian"`);
    if (typeof entry.package !== 'string' || !DEBIAN_PACKAGE_RE.test(entry.package)) {
      fail(errors, `${where}: package is not a valid Debian package name`);
    }
    if (entry.source !== undefined && (typeof entry.source !== 'string' || !DEBIAN_PACKAGE_RE.test(entry.source))) {
      fail(errors, `${where}: source is not a valid Debian source package name`);
    }
    if (typeof entry.version !== 'string' || !DEBIAN_VERSION_RE.test(entry.version)) {
      fail(errors, `${where}: version is not a valid Debian version`);
    }
    if (typeof entry.arch !== 'string' || !DEBIAN_ARCH_RE.test(entry.arch)) {
      fail(errors, `${where}: arch is not a valid Debian architecture`);
    }
    validateOses(entry.oses, where, errors);
  } else {
    fail(errors, `${where}: kind must be archive, binary, or distroPackage (got ${JSON.stringify(kind)})`);
  }
}

/** @param {any} source @param {string} where @param {string[]} errors */
function validateSource(source, where, errors) {
  if (!isPlainObject(source)) {
    fail(errors, `${where}: source must be an object`);
    return;
  }
  checkUnknownFields(source, SOURCE_FIELDS, where, errors);
  if (typeof source.repo !== 'string' || source.repo.length === 0) {
    fail(errors, `${where}: source.repo must be a non-empty string`);
  }
  if (source.url !== undefined && !isValidHttpUrl(source.url)) {
    fail(errors, `${where}: source.url must be an http(s) URL`);
  }
  if (source.ref !== undefined && (typeof source.ref !== 'string' || !PIN_RE.test(source.ref))) {
    fail(errors, `${where}: source.ref must be a pinned commit SHA (40 or 64 hex), never a branch`);
  }
  if (source.official !== undefined && typeof source.official !== 'boolean') {
    fail(errors, `${where}: source.official must be a boolean`);
  }
  if (source.verification !== undefined) {
    const v = source.verification;
    const vWhere = `${where}.verification`;
    if (!isPlainObject(v)) {
      fail(errors, `${vWhere}: verification must be an object`);
    } else {
      checkUnknownFields(v, VERIFICATION_FIELDS, vWhere, errors);
      if (v.catalogSha256 !== undefined && (typeof v.catalogSha256 !== 'string' || !SHA256_RE.test(v.catalogSha256))) {
        fail(errors, `${vWhere}: catalogSha256 must be a 64-char hex digest`);
      }
      if (v.signatureAlgorithm !== undefined && typeof v.signatureAlgorithm !== 'string') {
        fail(errors, `${vWhere}: signatureAlgorithm must be a string`);
      }
      if (v.signingKeyFingerprint !== undefined && typeof v.signingKeyFingerprint !== 'string') {
        fail(errors, `${vWhere}: signingKeyFingerprint must be a string`);
      }
    }
  }
}

/** @param {any} spec @param {string} where @param {string[]} errors */
function validateLdapIntegration(spec, where, errors) {
  if (!isPlainObject(spec)) {
    fail(errors, `${where}: ldapIntegration must be an object`);
    return;
  }
  checkUnknownFields(
    spec,
    new Set(['enabledByDefault', 'serviceAccountCn', 'groups', 'inheritApplianceRoleGroups', 'envPrefix']),
    where,
    errors,
  );
  if (typeof spec.serviceAccountCn !== 'string' || spec.serviceAccountCn.length === 0) {
    fail(errors, `${where}: ldapIntegration.serviceAccountCn must not be empty`);
  }
  if (spec.enabledByDefault !== undefined && typeof spec.enabledByDefault !== 'boolean') {
    fail(errors, `${where}: enabledByDefault must be a boolean`);
  }
  if (spec.inheritApplianceRoleGroups !== undefined && typeof spec.inheritApplianceRoleGroups !== 'boolean') {
    fail(errors, `${where}: inheritApplianceRoleGroups must be a boolean`);
  }
  if (spec.envPrefix !== undefined && typeof spec.envPrefix !== 'string') {
    fail(errors, `${where}: envPrefix must be a string`);
  }
  if (spec.groups !== undefined) {
    if (!Array.isArray(spec.groups)) {
      fail(errors, `${where}: groups must be an array`);
    } else {
      spec.groups.forEach((g, i) => {
        const gw = `${where}.groups[${i}]`;
        if (!isPlainObject(g)) {
          fail(errors, `${gw}: group must be an object`);
          return;
        }
        checkUnknownFields(g, new Set(['cn', 'gidNumber', 'description', 'role']), gw, errors);
        if (typeof g.cn !== 'string' || g.cn.length === 0) fail(errors, `${gw}: cn must not be empty`);
        if (!Number.isInteger(g.gidNumber) || g.gidNumber < 1000 || g.gidNumber > 65535) {
          fail(errors, `${gw}: gidNumber must be an integer in 1000-65535`);
        }
        if (!LDAP_ROLES.has(g.role)) fail(errors, `${gw}: role must be admin, operator, readonly, or vigil`);
        if (g.description !== undefined && typeof g.description !== 'string') {
          fail(errors, `${gw}: description must be a string`);
        }
      });
    }
  }
}

/**
 * Validate one parsed plugin.json. Returns an array of error strings
 * (empty when valid). `where` names the file for error messages.
 */
/** @param {any} manifest @param {string} where @returns {string[]} */
export function validateManifest(manifest, where) {
  /** @type {string[]} */
  const errors = [];
  if (!isPlainObject(manifest)) {
    return [`${where}: plugin.json must be a JSON object`];
  }
  checkUnknownFields(manifest, MANIFEST_FIELDS, where, errors);

  if (typeof manifest.id !== 'string' || !ID_RE.test(manifest.id)) {
    fail(errors, `${where}: id must match ^[a-z0-9-]+$`);
  } else if (manifest.id.startsWith('core-')) {
    fail(
      errors,
      `${where}: id ${JSON.stringify(manifest.id)} is a core id — core plugins stay in the monorepo and can never be provided by any repo in this catalog`,
    );
  }
  if (typeof manifest.name !== 'string' || manifest.name.length === 0) {
    fail(errors, `${where}: name must not be empty`);
  }
  if (typeof manifest.version !== 'string' || manifest.version.length === 0) {
    fail(errors, `${where}: version must not be empty`);
  }
  if (manifest.category !== undefined && manifest.category !== 'core_role' && manifest.category !== 'extension') {
    fail(errors, `${where}: category must be core_role or extension`);
  }
  if (manifest.category === 'core_role') {
    fail(errors, `${where}: category core_role is not allowed in this catalog — core plugins stay in the monorepo`);
  }
  if (manifest.defaultEnabled !== undefined && typeof manifest.defaultEnabled !== 'boolean') {
    fail(errors, `${where}: defaultEnabled must be a boolean`);
  }
  if (manifest.dependencies !== undefined) {
    if (!isStringArray(manifest.dependencies)) {
      fail(errors, `${where}: dependencies must be an array of strings`);
    }
  }
  if (manifest.description !== undefined && typeof manifest.description !== 'string') {
    fail(errors, `${where}: description must be a string`);
  }
  if (manifest.author !== undefined && typeof manifest.author !== 'string') {
    fail(errors, `${where}: author must be a string`);
  }
  if (manifest.systemdUnits !== undefined && !isStringArray(manifest.systemdUnits)) {
    fail(errors, `${where}: systemdUnits must be an array of strings`);
  }
  if (manifest.privileges !== undefined && !isStringArray(manifest.privileges)) {
    fail(errors, `${where}: privileges must be an array of strings`);
  }
  if (manifest.ldapIntegration !== undefined) {
    validateLdapIntegration(manifest.ldapIntegration, `${where}.ldapIntegration`, errors);
  }
  if (manifest.packages !== undefined) {
    const p = manifest.packages;
    if (!isPlainObject(p)) {
      fail(errors, `${where}: packages must be an object`);
    } else {
      checkUnknownFields(p, new Set(['debian', 'alpine', 'arch']), `${where}.packages`, errors);
      for (const os of ['debian', 'alpine', 'arch']) {
        if (p[os] !== undefined && !isStringArray(p[os])) {
          fail(errors, `${where}: packages.${os} must be an array of strings`);
        }
      }
    }
  }
  if (manifest.cliBinaries !== undefined && !isStringArray(manifest.cliBinaries)) {
    fail(errors, `${where}: cliBinaries must be an array of strings`);
  }
  if (manifest.binaries !== undefined) {
    if (!Array.isArray(manifest.binaries)) {
      fail(errors, `${where}: binaries must be an array`);
    } else {
      const names = new Set();
      manifest.binaries.forEach((b, i) => {
        validateBundledBinary(b, `${where}.binaries[${i}]`, errors);
        if (isPlainObject(b) && typeof b.name === 'string') {
          if (names.has(b.name))
            fail(errors, `${where}: binaries entries must have unique names (duplicate ${JSON.stringify(b.name)})`);
          names.add(b.name);
        }
      });
    }
  }
  if (manifest.binDirs !== undefined) {
    if (!Array.isArray(manifest.binDirs)) {
      fail(errors, `${where}: binDirs must be an array of strings`);
    } else {
      manifest.binDirs.forEach((d, i) => {
        if (!isValidBinDir(d)) {
          fail(errors, `${where}: binDirs[${i}] must be a relative path with no ".." and no absolute paths`);
        }
      });
    }
  }
  if (manifest.env !== undefined) {
    if (!isPlainObject(manifest.env)) {
      fail(errors, `${where}: env must be an object`);
    } else {
      for (const [k, v] of Object.entries(manifest.env)) {
        if (!ENV_KEY_RE.test(k))
          fail(errors, `${where}: env key ${JSON.stringify(k)} is not a valid environment variable name`);
        if (typeof v !== 'string') fail(errors, `${where}: env.${k} must be a string`);
      }
    }
  }
  if (manifest.source !== undefined) {
    validateSource(manifest.source, `${where}.source`, errors);
  }
  if (manifest.nftHooks !== undefined) {
    if (!Array.isArray(manifest.nftHooks)) {
      fail(errors, `${where}: nftHooks must be an array`);
    } else {
      manifest.nftHooks.forEach((h, i) => {
        const hw = `${where}.nftHooks[${i}]`;
        if (!isPlainObject(h)) {
          fail(errors, `${hw}: nftHooks entries must be objects`);
          return;
        }
        checkUnknownFields(h, new Set(['table', 'chain', 'priority']), hw, errors);
        if (typeof h.table !== 'string') fail(errors, `${hw}: table must be a string`);
        if (typeof h.chain !== 'string') fail(errors, `${hw}: chain must be a string`);
        if (!Number.isInteger(h.priority)) fail(errors, `${hw}: priority must be an integer`);
      });
    }
  }
  if (manifest.menuEntry !== undefined) {
    const m = manifest.menuEntry;
    if (!isPlainObject(m)) {
      fail(errors, `${where}: menuEntry must be an object`);
    } else {
      checkUnknownFields(m, new Set(['title', 'path', 'icon']), `${where}.menuEntry`, errors);
      if (typeof m.title !== 'string') fail(errors, `${where}: menuEntry.title must be a string`);
      if (typeof m.path !== 'string') fail(errors, `${where}: menuEntry.path must be a string`);
      if (m.icon !== undefined && typeof m.icon !== 'string') {
        fail(errors, `${where}: menuEntry.icon must be a string`);
      }
    }
  }
  return errors;
}

async function discoverManifests() {
  if (!existsSync(PLUGINS_DIR)) return [];
  const entries = await readdir(PLUGINS_DIR, { withFileTypes: true });
  const dirs = entries
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
  const found = [];
  for (const dir of dirs) {
    const p = path.join(PLUGINS_DIR, dir, 'plugin.json');
    if (existsSync(p)) found.push({ dir, path: p });
  }
  return found;
}

/** @param {{ check?: boolean }} [opts] @returns {Promise<{ ok: boolean, errors: string[], count: number }>} */
export async function validateCatalog({ check = false } = {}) {
  /** @type {string[]} */
  const errors = [];

  // The schema itself must be valid JSON.
  let schema;
  try {
    schema = JSON.parse(await readFile(path.join(REPO_ROOT, 'catalog.schema.json'), 'utf8'));
  } catch (err) {
    return {
      ok: false,
      errors: [`catalog.schema.json: ${err instanceof Error ? err.message : String(err)}`],
      count: 0,
    };
  }
  if (!isPlainObject(schema) || schema.type !== 'object') {
    return { ok: false, errors: ['catalog.schema.json: not a JSON Schema object'], count: 0 };
  }

  // The template must validate for shape (it is the scaffold every new
  // plugin starts from), but it is not a catalog entry.
  if (existsSync(TEMPLATE_MANIFEST)) {
    try {
      const template = JSON.parse(await readFile(TEMPLATE_MANIFEST, 'utf8'));
      errors.push(...validateManifest(template, 'templates/plugin-template/plugin.json'));
    } catch (err) {
      errors.push(`templates/plugin-template/plugin.json: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const found = await discoverManifests();
  /** @type {any[]} */
  const manifests = [];
  /** @type {Map<string, string>} */
  const seenIds = new Map();
  for (const { dir, path: p } of found) {
    const where = `plugins/${dir}/plugin.json`;
    let manifest;
    try {
      manifest = JSON.parse(await readFile(p, 'utf8'));
    } catch (err) {
      errors.push(`${where}: ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }
    errors.push(...validateManifest(manifest, where));
    if (typeof manifest.id === 'string') {
      if (seenIds.has(manifest.id)) {
        errors.push(
          `${where}: duplicate plugin id ${JSON.stringify(manifest.id)} (also in ${seenIds.get(manifest.id)})`,
        );
      } else {
        seenIds.set(manifest.id, where);
      }
    }
    manifests.push(manifest);
  }

  // Dependencies must resolve: to an id in this catalog, or to a
  // monorepo core id. Anything else names a plugin that does not exist.
  for (const m of manifests) {
    if (!Array.isArray(m.dependencies)) continue;
    for (const dep of m.dependencies) {
      if (!seenIds.has(dep) && !CORE_IDS.has(dep) && !EXTERNAL_IDS.has(dep)) {
        errors.push(
          `plugins/${m.id}/plugin.json: unknown dependency ${JSON.stringify(dep)} (not in this catalog, not a monorepo core id, not a known external plugin)`,
        );
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors, count: manifests.length };
  }

  // Regenerate catalog.json: the single source of truth for id, version,
  // category, deps, packages, units, menu, and nftHooks. Sorted by id so
  // the output is deterministic.
  const sorted = [...manifests].sort((a, b) => a.id.localeCompare(b.id));
  const catalog = {
    schemaVersion: 1,
    generated: 'Generated by scripts/validate-catalog.mjs — do not edit by hand.',
    plugins: sorted,
  };
  const rendered = `${JSON.stringify(catalog, null, 2)}\n`;
  // Read directly and treat ENOENT as "changed": no exists-then-read
  // check-then-use window.
  let changed = false;
  try {
    changed = (await readFile(CATALOG_PATH, 'utf8')) !== rendered;
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') {
      changed = true;
    } else {
      throw err;
    }
  }
  if (!check) {
    // Plain run: regenerate catalog.json and succeed (a local run fixes
    // the drift). CI uses --check, which fails instead of writing.
    // Atomic: fresh temp file in the same directory + rename.
    const tmpPath = `${CATALOG_PATH}.tmp.${process.pid}`;
    await writeFile(tmpPath, rendered, { flag: 'wx' });
    await rename(tmpPath, CATALOG_PATH);
    return { ok: true, errors: [], count: manifests.length };
  }
  if (changed) {
    return {
      ok: false,
      errors: ['catalog.json is out of date — run `node scripts/validate-catalog.mjs` to regenerate it'],
      count: manifests.length,
    };
  }
  return { ok: true, errors: [], count: manifests.length };
}

const isMain = process.argv[1] === fileURLToPath(import.meta.url);
if (isMain) {
  const check = process.argv.includes('--check');
  const { ok, errors, count } = await validateCatalog({ check });
  if (!ok) {
    for (const e of errors) console.error(`error: ${e}`);
    console.error(`validation failed: ${errors.length} error(s)`);
    process.exit(1);
  }
  console.log(`catalog valid: ${count} plugin(s)`);
}
