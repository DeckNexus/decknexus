#!/usr/bin/env bash
# ==============================================================================
# DeckNexus Release Tagger & Version Bumper
# Usage: ./scripts/release-tagger.sh <patch|minor|major|X.Y.Z> [--push] [-y|--yes] [--highlight "<bullet>"]
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

BUMP_ARG=""
AUTO_PUSH=false
AUTO_YES=false
HIGHLIGHTS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --push)
      AUTO_PUSH=true
      shift
      ;;
    -y|--yes)
      AUTO_YES=true
      shift
      ;;
    --highlight)
      if [[ $# -lt 2 ]]; then
        echo "Error: --highlight requires an argument." >&2
        exit 1
      fi
      HIGHLIGHTS+=("$2")
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 <patch|minor|major|X.Y.Z> [--push] [-y|--yes] [--highlight \"<bullet>\"]"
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
  echo "Usage: $0 <patch|minor|major|X.Y.Z> [--push] [-y|--yes] [--highlight \"<bullet>\"]"
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Error: Git working tree is not clean. Commit or stash changes first." >&2
  git status -s
  exit 1
fi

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

NEW_TAG="v${NEW_VERSION}"
if git rev-parse "${NEW_TAG}" >/dev/null 2>&1; then
  echo "Error: Git tag '${NEW_TAG}' already exists!" >&2
  exit 1
fi

echo "============================================================"
echo " DeckNexus Release Tagger"
echo " Current Version: ${CURRENT_VERSION}"
echo " New Version:     ${NEW_VERSION} (${NEW_TAG})"
echo "============================================================"

if [[ "${AUTO_YES}" != "true" ]]; then
  read -r -p "Proceed with tests, version bump, and tagging ${NEW_TAG}? [y/N] " CONFIRMATION
  if [[ ! "${CONFIRMATION}" =~ ^[yY]([eE][sS])?$ ]]; then
    echo "Release aborted."
    exit 1
  fi
fi

echo ">> Running pre-release checks..."
pnpm test && pnpm typecheck && pnpm typecheck:tools && pnpm test:plugin

echo ">> Updating package.json, plugin.json, and catalog.json to ${NEW_VERSION}..."
node -e '
  const fs = require("fs");
  const ver = process.argv[1];
  for (const p of ["package.json", "plugins/decknexus/plugin.json"]) {
    if (fs.existsSync(p)) {
      const j = JSON.parse(fs.readFileSync(p, "utf8"));
      j.version = ver;
      fs.writeFileSync(p, JSON.stringify(j, null, 2) + "\n");
    }
  }
  if (fs.existsSync("catalog.json")) {
    const c = JSON.parse(fs.readFileSync("catalog.json", "utf8"));
    if (Array.isArray(c.plugins)) {
      for (const item of c.plugins) {
        if (item.id === "decknexus") item.version = ver;
      }
    } else if (c.id === "decknexus") {
      c.version = ver;
    }
    fs.writeFileSync("catalog.json", JSON.stringify(c, null, 2) + "\n");
  }
' "${NEW_VERSION}"

TODAY="$(date +%Y-%m-%d)"
if [[ ${#HIGHLIGHTS[@]} -eq 0 ]]; then
  PREV_TAG="$(git describe --tags --abbrev=0 2>/dev/null || true)"
  RANGE="${PREV_TAG:+${PREV_TAG}..HEAD}"
  while IFS= read -r line; do
    [[ -n "$line" ]] && HIGHLIGHTS+=("$line")
  done < <(git log ${RANGE} --pretty=format:"%s" --no-merges | head -n 10)
fi

if [[ -f CHANGELOG.md ]]; then
  echo ">> Updating CHANGELOG.md..."
  {
    head -n 7 CHANGELOG.md
    echo ""
    echo "## [${NEW_VERSION}] - ${TODAY}"
    echo ""
    for h in "${HIGHLIGHTS[@]}"; do
      echo "- ${h}"
    done
    tail -n +8 CHANGELOG.md
  } > CHANGELOG.md.tmp && mv CHANGELOG.md.tmp CHANGELOG.md
fi

if [[ -f scripts/check-version.mjs ]]; then
  echo ">> Verifying version consistency..."
  node scripts/check-version.mjs || true
fi

git add -A
git commit -m "chore(release): bump version to ${NEW_VERSION}"
git tag -a "${NEW_TAG}" -m "Release ${NEW_TAG}"

echo ">> Created commit and tag ${NEW_TAG}."
if [[ "${AUTO_PUSH}" == "true" ]]; then
  git push origin HEAD
  git push origin "${NEW_TAG}"
  echo ">> Pushed main and ${NEW_TAG} to origin!"
else
  echo ">> Run 'git push origin HEAD && git push origin ${NEW_TAG}' to publish."
fi
