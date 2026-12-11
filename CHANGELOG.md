# Changelog

All notable changes to DeckNexus are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are
semver and must match `package.json`, the plugin manifest, and the
catalog (enforced by `scripts/check-version.mjs` in the release workflow).

## [0.2.0] - 2026-12-11

Improvements Plan I (`docs/IMPROVEMENTS_PLAN.md`), implemented in full:
access-control correctness (policy-sync surfacing + reconciler,
fail-closed state loads, compiler validation, audit log), observability
and config hardening, surfacing the existing backend in the UI, portal
completeness (route/exit-node approval, onboarding, DNS, user admin,
notifications), and the WS5/WS6 platform work below. Includes the
previously unreleased F-01..F-09 security remediation (`9e383ec`).

### Added

- CI guardrails: Biome lint/format, CodeQL, gitleaks secret scan,
  `pnpm audit`, actionlint, `systemd-analyze verify`, Dependabot
  (grouped), reusable verify workflow, standalone-bundle smoke test.
- Toolchain pins: `packageManager` (pnpm 10), `engines`, `.nvmrc` (Node 22).
- `Dockerfile` (multi-stage, non-root, healthcheck) and
  `compose.example.yml` (DeckNexus + Headscale).
- `.env.example` documenting every configuration variable.
- Release pipeline: tag↔version check, amd64+arm64 tarballs shipping the
  systemd unit, `.env.example` and install docs, SPDX SBOM, build
  provenance attestation, keyless cosign signatures, `SHA256SUMS`.
- Plugin compiler warnings channel: invalid DesiredState values are
  reported instead of silently replaced; `groupCreationPolicy` /
  `maxDevicesPerUser` validated before env interpolation;
  `additionalProperties: false` in the config schema.
- `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates, `CODEOWNERS`.

### Changed

- systemd unit: `StateDirectory`, config-validation `ExecStartPre`,
  crash-loop limits, `MemoryMax`, `RestrictAddressFamilies`,
  `SyslogIdentifier`, `Wants=` for Headscale/LDAP.
- Plugin manifest declares its Headscale dependency.

## [0.1.0] - 2026-12-07

- Initial DeckNexus standalone Next.js portal and Axonwall custom plugin.
- Headscale device lifecycle, Nexus access matrix, WatchTalk pairing,
  Eluvix Sovereign AI page, LDAP groups + ACL policy sync.
- Fail-closed defaults for signup, password reset, and password change.
