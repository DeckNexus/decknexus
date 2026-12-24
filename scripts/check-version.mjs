#!/usr/bin/env node
/**
 * check-version.mjs — assert every hardcoded version agrees.
 *
 * Usage: node scripts/check-version.mjs [vX.Y.Z]
 * With a tag argument (release workflow), the tag must equal the version
 * everywhere below. Without an argument, the files must simply agree
 * with each other (root package.json is the reference).
 *
 * Covered: root + workspace package.json files, the Axonwall plugin
 * manifest, the generated catalog, both CHANGELOGs' top entries, and
 * the build-version fallback literals in next.config.ts / lib/config.ts
 * (those only surface when no build version is injected, which is
 * exactly when a stale literal would lie to operators).
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
/** @param {string} rel @returns {any} */
const readJson = (rel) => JSON.parse(readFileSync(path.join(ROOT, rel), 'utf8'));
/** @param {string} rel @returns {string} */
const readText = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');

/** @type {Array<[string, string]>} */
const found = [
  ['package.json', readJson('package.json').version],
  ['apps/web/package.json', readJson('apps/web/package.json').version],
  ['plugins/decknexus/package.json', readJson('plugins/decknexus/package.json').version],
  ['plugins/decknexus/plugin.json', readJson('plugins/decknexus/plugin.json').version],
  ['catalog.json', readJson('catalog.json').plugins?.[0]?.version],
];

for (const rel of ['CHANGELOG.md', 'plugins/decknexus/CHANGELOG.md']) {
  const version = readText(rel).match(/^## \[?(\d+\.\d+\.\d+)\]?/m)?.[1];
  found.push([`${rel} (top entry)`, version ?? '(missing)']);
}

// Fallback literals: `|| 'X.Y.Z'` on the build-version lines. If a file
// stops carrying a literal (fully build-injected), that check drops out.
for (const rel of ['apps/web/next.config.ts', 'apps/web/src/lib/config.ts']) {
  const literal = readText(rel).match(
    /BUILD_VERSION[^\n]*\|\|\s*'(\d+\.\d+\.\d+)'|npm_package_version\s*\|\|\s*'(\d+\.\d+\.\d+)'/,
  );
  const version = literal?.[1] ?? literal?.[2];
  if (version) found.push([`${rel} (fallback literal)`, version]);
}

const tag = process.argv[2]?.replace(/^v/, '');
const expected = tag ?? found[0][1];
const mismatches = found.filter(([, v]) => v !== expected);
for (const [where, v] of found) console.log(`${v === expected ? 'ok' : 'MISMATCH'} - ${where}: ${v}`);
if (tag) console.log(`expected (from tag): ${expected}`);
if (mismatches.length > 0) {
  console.error(`version check failed: ${mismatches.length} location(s) disagree with ${expected}`);
  process.exit(1);
}
console.log(`version check passed: ${expected}`);
