# Security Policy

DeckNexus controls Headscale device enrollment and group-based firewall
access, so security reports are taken seriously and handled privately.

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities.
Use GitHub's private vulnerability reporting for this repository
(Security tab → "Report a vulnerability"), or contact the maintainers
through the Axonwall project channels if that is unavailable.

Include: affected version/commit, deployment mode (LDAP or standalone),
reproduction steps, and impact. You should receive an acknowledgement
within a few days; fixes for confirmed issues ship in a patch release
with credit unless you prefer otherwise.

## Supported versions

Only the latest release is supported. DeckNexus is pre-1.0: upgrade
before reporting issues against older versions.

## Code scanning posture

CodeQL runs the `security-extended` suite repo-wide. Six known false
positives are suppressed at the exact sink with in-code
`// codeql[<query-id>]` comments carrying the justification
(step-up password presence, operator-configured state-file paths,
HMAC/kid hashing — see `.github/codeql/codeql-config.yml` for the
inventory). There are deliberately no query-filter exclusions: CodeQL
filters cannot scope to a path, so excluding a query would blind the
whole repo. The workflow dismisses exactly the SARIF-suppressed
results; a new alert at an un-annotated site is treated as real.

## Operator hardening reminders

- Keep the fail-closed defaults (`DECKNEXUS_ALLOW_SIGNUP`,
  `DECKNEXUS_ALLOW_PASSWORD_RESET`, `DECKNEXUS_ALLOW_PASSWORD_CHANGE`)
  off unless you explicitly need them.
- Use `*_FILE` secret variants with 0600 files, a >= 32-character
  session secret, and TLS in front of the portal
  (`DECKNEXUS_PUBLIC_URL` must be the public https URL).
- Back up `/var/lib/decknexus/*.json`; it is the only persistent state.
- Verify release downloads against `SHA256SUMS` and the cosign bundle
  (see `deploy/INSTALL.md`).
