# Integration harness

Real-dependency smoke test: Headscale 0.29.8 + OpenLDAP (`slapd`,
seeded from `seed.ldif`) + the built portal in LDAP mode.

```bash
pnpm install --frozen-lockfile
pnpm build
scripts/integration/run.sh          # --keep leaves services up
```

Requires Docker with the compose plugin. The runner boots
`compose.yml`, mints a Headscale API key, starts the standalone portal
on `127.0.0.1:3100` with throwaway state, and runs `scenario.mjs`:

health/readiness (both dependencies ok) -> LDAP login wrong/right ->
`/api/auth/me` admin via `decknexus-admins` -> seeded groups -> create
group -> policy asserted in Headscale via its API -> pre-auth key ->
node registered directly with Headscale -> quarantine through the
portal (step-up) with `tag:quarantined` asserted -> route-approval
guard (unadvertised prefix rejected).

Seed users (throwaway, harness only): `alice` / `alice-integration-password`
(admin), `bob` / `bob-integration-password`; service bind
`cn=decknexus,ou=services,dc=axonwall,dc=local`.

Known limit: positive route approval needs a real Tailscale client
advertising a prefix, which this harness does not run; it covers the
approval endpoint's guard instead. CI runs this nightly and on manual
dispatch (`.github/workflows/integration.yml`), never as a PR gate.
