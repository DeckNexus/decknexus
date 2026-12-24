#!/usr/bin/env bash
# ==============================================================================
# DeckNexus Release Tagger & Version Bumper
# Usage: ./scripts/release-tagger.sh <patch|minor|major|X.Y.Z> [--push]
#          [-y|--yes] [--highlight "<bullet>"] [--skip-ci-check] [--dry-run]
#
# Bumps every version location scripts/check-version.mjs enforces (root +
# workspace package.json files, plugin manifest, regenerated catalog,
# both CHANGELOGs, build-version fallback literals), formats touched
# files with Biome, and runs the full local gate set (lint, typecheck,
# tests, plugin catalog, build, smoke) BEFORE committing/tagging.
# History: the v0.3.0 tag shipped red because this script rewrote
# plugin.json with JSON.stringify (expanding arrays Biome collapses),
# never ran lint, and swallowed the version check with `|| true`.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PNPM="${PNPM:-pnpm}"

BUMP_ARG=""
AUTO_PUSH=false
AUTO_YES=false
SKIP_CI_CHECK=false
DRY_RUN=false
HIGHLIGHTS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --push) AUTO_PUSH=true; shift ;;
    -y|--yes) AUTO_YES=true; shift ;;
    --skip-ci-check) SKIP_CI_CHECK=true; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    --highlight)
      if [[ $# -lt 2 ]]; then
        echo "Error: --highlight requires an argument." >&2
        exit 1
      fi
      HIGHLIGHTS+=("$2")
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 <patch|minor|major|X.Y.Z> [--push] [-y|--yes] [--highlight \"<bullet>\"] [--skip-ci-check] [--dry-run]"
      exit 0
      ;;
    *)
      if [[ -z "${BUMP_ARG}" ]]; then
        BUMP_ARG="$1"
      else
        echo "Unknown argument: $1" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

if [[ -z "${BUMP_ARG}" ]]; then
  echo "Usage: $0 <patch|minor|major|X.Y.Z> [--push] [-y|--yes] [--highlight \"<bullet>\"] [--skip-ci-check] [--dry-run]" >&2
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Error: Git working tree is not clean. Commit your changes first (never stash in linked worktrees)." >&2
  git status -s
  exit 1
fi

# The tree must already be version-consistent before we bump it.
node scripts/check-version.mjs

CURRENT_VERSION="$(node -p "require('./package.json').version")"
IFS='.' read -r MAJOR MINOR PATCH <<< "${CURRENT_VERSION}"

case "${BUMP_ARG}" in
  patch) NEW_VERSION="${MAJOR}.${MINOR}.$((PATCH + 1))" ;;
  minor) NEW_VERSION="${MAJOR}.$((MINOR + 1)).0" ;;
  major) NEW_VERSION="$((MAJOR + 1)).0.0" ;;
  *)
    if [[ "${BUMP_ARG}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      NEW_VERSION="${BUMP_ARG}"
    else
      echo "Error: Invalid version or bump type '${BUMP_ARG}'." >&2
      exit 1
    fi
    ;;
esac

if [[ "${NEW_VERSION}" == "${CURRENT_VERSION}" ]]; then
  echo "Error: New version ${NEW_VERSION} equals current version." >&2
  exit 1
fi

NEW_TAG="v${NEW_VERSION}"
# Tag must not exist locally or on origin (a pushed failed tag, e.g.
# v0.3.0, is never moved or reused — bump past it instead).
if git rev-parse -q --verify "refs/tags/${NEW_TAG}" >/dev/null; then
  echo "Error: Git tag '${NEW_TAG}' already exists locally!" >&2
  exit 1
fi
if git ls-remote --exit-code --tags origin "refs/tags/${NEW_TAG}" >/dev/null 2>&1; then
  echo "Error: Git tag '${NEW_TAG}' already exists on origin!" >&2
  exit 1
fi

echo "============================================================"
echo " DeckNexus Release Tagger"
echo " Current Version: ${CURRENT_VERSION}"
echo " New Version:     ${NEW_VERSION} (${NEW_TAG})"
echo "============================================================"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "Dry run: would run lint/typecheck/tests/build/smoke, bump all"
  echo "version locations to ${NEW_VERSION}, regenerate catalog.json,"
  echo "format touched files, commit, and tag ${NEW_TAG}. No changes made."
  exit 0
fi

if [[ "${AUTO_YES}" != "true" ]]; then
  read -r -p "Proceed with checks, version bump, and tagging ${NEW_TAG}? [y/N] " CONFIRMATION
  if [[ ! "${CONFIRMATION}" =~ ^[yY]([eE][sS])?$ ]]; then
    echo "Release aborted."
    exit 1
  fi
fi

# CI for the current HEAD must be green before we tag on top of it.
# (The release workflow re-runs verify on the tag; this catches tagging
# a commit whose main CI is already red.) Override: --skip-ci-check.
if [[ "${SKIP_CI_CHECK}" != "true" ]]; then
  echo ">> Checking CI status for HEAD..."
  if ! command -v gh >/dev/null 2>&1; then
    echo "Error: gh CLI not found; install it or pass --skip-ci-check." >&2
    exit 1
  fi
  HEAD_SHA="$(git rev-parse HEAD)"
  CI_JSON="$(gh run list --commit "${HEAD_SHA}" --limit 20 \
    --json workflowName,status,conclusion 2>/dev/null || true)"
  if [[ -z "${CI_JSON}" || "${CI_JSON}" == "[]" ]]; then
    echo "Error: no CI runs found for HEAD ${HEAD_SHA}; push and wait for CI, or pass --skip-ci-check." >&2
    exit 1
  fi
  if ! node -e '
    const runs = JSON.parse(process.argv[1]);
    const ci = runs.filter((r) => r.workflowName === "CI");
    const bad = runs.filter((r) => r.status === "completed" && r.conclusion === "failure");
    if (bad.length > 0) {
      console.error(`failing workflows: ${bad.map((r) => r.workflowName).join(", ")}`);
      process.exit(1);
    }
    if (!ci.some((r) => r.status === "completed" && r.conclusion === "success")) {
      console.error("CI workflow has no successful run for HEAD yet");
      process.exit(1);
    }
  ' "${CI_JSON}"; then
    echo "Error: CI is not green for HEAD; fix it before tagging (or --skip-ci-check)." >&2
    exit 1
  fi
  echo ">> CI green for HEAD."
fi

echo ">> Running pre-release checks (lint, typecheck, tests, build, smoke)..."
"${PNPM}" lint
"${PNPM}" typecheck
"${PNPM}" typecheck:tools
"${PNPM}" test
"${PNPM}" test:plugin
"${PNPM}" build
"${PNPM}" smoke

echo ">> Bumping version to ${NEW_VERSION} everywhere..."
node -e '
  const fs = require("fs");
  const ver = process.argv[1];
  const manifests = [
    "package.json",
    "apps/web/package.json",
    "plugins/decknexus/package.json",
    "plugins/decknexus/plugin.json",
  ];
  for (const p of manifests) {
    const j = JSON.parse(fs.readFileSync(p, "utf8"));
    j.version = ver;
    fs.writeFileSync(p, JSON.stringify(j, null, 2) + "\n");
  }
  // Build-version fallback literals (check-version.mjs enforces these).
  for (const p of ["apps/web/next.config.ts", "apps/web/src/lib/config.ts"]) {
    const text = fs.readFileSync(p, "utf8");
    const next = text.replace(
      /(npm_package_version\s*\|\|\s*|BUILD_VERSION[^\n]*\|\|\s*)(\x27)\d+\.\d+\.\d+(\x27)/,
      `$1$2${ver}$3`,
    );
    if (next === text) {
      console.error(`warning: no fallback literal updated in ${p}`);
    }
    fs.writeFileSync(p, next);
  }
' "${NEW_VERSION}"

# Catalog is generated, never hand-edited.
node scripts/validate-catalog.mjs

TODAY="$(date +%Y-%m-%d)"
if [[ ${#HIGHLIGHTS[@]} -eq 0 ]]; then
  PREV_TAG="$(git describe --tags --abbrev=0 2>/dev/null || true)"
  RANGE="${PREV_TAG:+${PREV_TAG}..HEAD}"
  # shellcheck disable=SC2086
  while IFS= read -r line; do
    [[ -n "$line" ]] && HIGHLIGHTS+=("$line")
  done < <(git log ${RANGE} --pretty=format:"%s" --no-merges | head -n 10)
fi

# Insert the new entry directly above the first existing version heading
# in each CHANGELOG (no fixed header-length assumption).
for changelog in CHANGELOG.md plugins/decknexus/CHANGELOG.md; do
  echo ">> Updating ${changelog}..."
  HIGHLIGHT_TEXT="$(printf -- '- %s\n' "${HIGHLIGHTS[@]}")" \
  NEW_VERSION="${NEW_VERSION}" TODAY="${TODAY}" node -e '
    const fs = require("fs");
    const file = process.argv[1];
    const text = fs.readFileSync(file, "utf8");
    const entry = `## [${process.env.NEW_VERSION}] - ${process.env.TODAY}\n\n${process.env.HIGHLIGHT_TEXT}\n`;
    const idx = text.search(/^## \[?\d+\.\d+\.\d+/m);
    if (idx === -1) {
      console.error(`Error: no version heading found in ${file}`);
      process.exit(1);
    }
    // Keep the plugin changelog heading style (no brackets) as-is.
    const styled = file.startsWith("plugins/")
      ? entry.replace(`[${process.env.NEW_VERSION}]`, process.env.NEW_VERSION)
      : entry;
    fs.writeFileSync(file, text.slice(0, idx) + styled + text.slice(idx));
  ' "${changelog}"
done

# JSON.stringify expands arrays Biome wants collapsed — format every
# touched file, then prove lint + version consistency before tagging.
echo ">> Formatting touched files with Biome..."
"${PNPM}" exec biome format --write \
  package.json apps/web/package.json plugins/decknexus/package.json \
  plugins/decknexus/plugin.json apps/web/next.config.ts \
  apps/web/src/lib/config.ts

echo ">> Verifying version consistency and lint after bump..."
node scripts/check-version.mjs "${NEW_TAG}"
"${PNPM}" lint
"${PNPM}" test:plugin

# Stage exactly the files this script touched — never `git add -A`.
git add \
  package.json apps/web/package.json plugins/decknexus/package.json \
  plugins/decknexus/plugin.json catalog.json \
  CHANGELOG.md plugins/decknexus/CHANGELOG.md \
  apps/web/next.config.ts apps/web/src/lib/config.ts
if [[ -z "$(git diff --cached --name-only)" ]]; then
  echo "Error: nothing staged; bump produced no changes." >&2
  exit 1
fi
git commit -m "chore(release): bump version to ${NEW_VERSION}"
git tag -a "${NEW_TAG}" -m "Release ${NEW_TAG}"

echo ">> Created commit and tag ${NEW_TAG}."
if [[ "${AUTO_PUSH}" == "true" ]]; then
  git push origin HEAD
  git push origin "${NEW_TAG}"
  echo ">> Pushed HEAD and ${NEW_TAG} to origin!"
else
  echo ">> Run 'git push origin HEAD && git push origin ${NEW_TAG}' to publish."
fi
