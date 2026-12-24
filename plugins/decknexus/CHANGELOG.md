# Changelog

## 0.3.1 - Unreleased

- Version single-sourced with the portal (0.3.1); the v0.3.0 release
  never published (verify-step failure), see root CHANGELOG.
- Install hook: `deploy/install-decknexus.sh` in the release tarball
  fetches/verifies/unpacks the bundle, creates the service user, and
  enables the unit; the unit fails loudly if the bundle is absent.
- `packages` still installs the distro `nodejs` (no version-pin syntax
  in the catalog schema); Node >= 22 is checked by the install hook.

## 0.2.0 - 2026-12-11

- Declares the Headscale plugin dependency in the manifest.
- Compiler reports invalid DesiredState values through the warnings
  channel instead of silently substituting defaults; validates
  `groupCreationPolicy` and `maxDevicesPerUser` before env interpolation.
- Config schema rejects unknown keys (`additionalProperties: false`).
- Install path documented (release tarball + secret files); see README.

## 0.1.0 - 2026-12-07

- Initial DeckNexus standalone Next.js portal and Axonwall custom plugin release.
- OpenLDAP authentication & `posixGroup` management (`ldapIntegration`).
- Headscale ACL policy compiler and custom domain Caddy vhost generation (`acme` & `origin-cert`).
- Fail-closed defaults for account creation, password reset, and password change.
