# Contributing to DeckNexus

## Toolchain

- Node.js 22 (`.nvmrc`), pnpm 10 (`packageManager` in `package.json`).
  `corepack enable` gives you the pinned pnpm.

```bash
pnpm install --frozen-lockfile
pnpm check        # lint + typecheck + tests + plugin catalog + build + smoke
```

`pnpm check` mirrors CI (`.github/workflows/verify.yml`). Run it before
opening a PR; CI also runs CodeQL, gitleaks, actionlint, and
`systemd-analyze verify`. The Headscale+OpenLDAP integration harness
(`scripts/integration/run.sh`) runs nightly, not per PR. Recommended
branch protection for `main` is documented in `docs/RUNBOOK.md`.

## Conventions

- Biome is the lint/format tool (`pnpm lint`, `pnpm format`). Lint
  covers the whole repo (`biome check --error-on-warnings .`, see
  `biome.jsonc` for the generated-file exclusions and the narrow,
  per-file warning downgrades for in-flight Slice A/B sites).
- Fail closed: degraded reads block mutations, upstream failures surface
  to the caller, feature flags default off. See
  `docs/IMPROVEMENTS_PLAN.md` §3 for the principles.
- Secrets never go in code, tests, or fixtures. Use throwaway random
  values in tests (see `scripts/smoke.mjs`).
- Version bumps touch every location `scripts/check-version.mjs`
  enforces: root + `apps/web` + `plugins/decknexus` `package.json`,
  `plugins/decknexus/plugin.json`, `catalog.json` (regenerate with
  `node scripts/validate-catalog.mjs`, never hand-edit), both
  CHANGELOGs, and the build-version fallback literals. Use
  `scripts/release-tagger.sh` — it bumps all of them, formats what it
  touches, and runs the full gate set before tagging. Never move or
  reuse a pushed tag (v0.3.0 failed its release; 0.3.1 supersedes it).
- Plugin manifest changes must keep `pnpm test:plugin` green; the
  manifest field set is a contract with the Axonwall daemon reader.

## Pull requests

Keep PRs small and single-purpose, describe verification (test counts,
smoke/build results), and call out anything you could not verify
(e.g. live Headscale/LDAP behavior). Sign off commits (`git commit -s`).
