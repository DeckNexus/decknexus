#!/usr/bin/env node
/**
 * check-version.mjs — assert every hardcoded version agrees.
 *
 * Usage: node scripts/check-version.mjs [vX.Y.Z]
 * With a tag argument (release workflow), the tag must equal the version
 * in package.json, plugins/decknexus/plugin.json, catalog.json, the top
 * CHANGELOG.md entry, and any literal version in the health route.
 * Without an argument, the files must simply agree with each other.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
/** @param {string} rel @returns {any} */
const readJson = (rel) => JSON.parse(readFileSync(path.join(ROOT, rel), 'utf8'));

/** @type {Array<[string, string]>} */
const found = [
  ['package.json', readJson('package.json').version],
  ['plugins/decknexus/plugin.json', readJson('plugins/decknexus/plugin.json').version],
  ['catalog.json', readJson('catalog.json').plugins?.[0]?.version],
];

const changelog = readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
const changelogVersion = changelog.match(/^## \[?(\d+\.\d+\.\d+)\]?/m)?.[1];
found.push(['CHANGELOG.md (top entry)', changelogVersion ?? '(missing)']);

// The health route historically hardcoded the version; if a literal is
// still present it must agree (build-injected version removes this check).
const health = readFileSync(path.join(ROOT, 'src/app/api/health/route.ts'), 'utf8');
const healthVersion = health.match(/version:\s*'(\d+\.\d+\.\d+)'/)?.[1];
if (healthVersion) found.push(['src/app/api/health/route.ts', healthVersion]);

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
