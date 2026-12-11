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
`systemd-analyze verify`.

## Conventions

- Biome is the lint/format tool (`pnpm lint`, `pnpm format`). The lint
  scope currently covers `scripts/`, `plugins/`, `site/`, and root
  configs; `src/**` joins once its formatting pass lands.
- Fail closed: degraded reads block mutations, upstream failures surface
  to the caller, feature flags default off. See
  `docs/IMPROVEMENTS_PLAN.md` §3 for the principles.
- Secrets never go in code, tests, or fixtures. Use throwaway random
  values in tests (see `scripts/smoke.mjs`).
- Version bumps touch `package.json`, `plugins/decknexus/plugin.json`,
  `catalog.json` (regenerate with `node scripts/validate-catalog.mjs`),
  and `CHANGELOG.md` together — `scripts/check-version.mjs` enforces it.
- Plugin manifest changes must keep `pnpm test:plugin` green; the
  manifest field set is a contract with the Axonwall daemon reader.

## Pull requests

Keep PRs small and single-purpose, describe verification (test counts,
smoke/build results), and call out anything you could not verify
(e.g. live Headscale/LDAP behavior). Sign off commits (`git commit -s`).
