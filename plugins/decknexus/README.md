# DeckNexus Plugin for Axonwall

Self-service Headscale portal (`portal.<your-domain>`) integrated with
Axonwall's OpenLDAP directory and Headscale ACL policy engine.

## Prerequisite

Requires the **Headscale** plugin (`headscale`) to be enabled on the
Axonwall appliance — declared in `plugin.json` `dependencies`. The portal
also needs **Node.js >= 22** on the appliance (`packages` installs the
distro `nodejs`; the catalog schema has no version-pin syntax for
distro packages, so the install hook checks `node --version` and
fails loudly below v22 — the standalone bundle does not run on older
majors).

## Features

- **My Decks:** Pre-Auth Key generator with QR codes, `mkey:` registration, and per-user device lifecycle management.
- **The Nexus:** Live multi-network access matrix showing private subnets reachable behind Axonwall routers.
- **Groups & Firewall ACLs:** Manage OpenLDAP `posixGroup` memberships and push group-to-CIDR Headscale ACL policies atomically.
- **WatchTalk (`/watches`):** Pair Wear OS watches with single-use pairing codes & QR codes, mint phone Headscale keys, and revoke paired wearables. Needs a WatchTalk server; configure `DECKNEXUS_WATCHTALK_API_URL`, `DECKNEXUS_WATCHTALK_ADMIN_TOKEN(_FILE)`, and the tailnet/WAN websocket URLs in the env file (see root `.env.example`). Without them the page reports the server as unavailable; the rest of the portal is unaffected.
- **Sovereign AI (`/ai`):** Per-user Eluvix API key rotation, routing-tier selection, and memory-sync preferences. Needs an Eluvix gateway; configure `DECKNEXUS_ELUVIX_API_URL` and `DECKNEXUS_ELUVIX_ADMIN_KEY(_FILE)`. Optional, like WatchTalk.
- **Fail-closed defaults:** Self-signup, password reset, and self-service password change are all disabled by default unless explicitly opted in.

## Install contract (what the appliance provides)

The plugin compiler emits configuration only — env file
(`/etc/axonwall/decknexus/decknexus.env`, 0600), Caddy vhost, and an
optional WAN 443 nftables rule. Installing the portal itself is done
by the install hook (`deploy/install-decknexus.sh`, shipped in the
release tarball and the repo), which the appliance runs when the
plugin is enabled:

```bash
sudo deploy/install-decknexus.sh --version vX.Y.Z
```

It verifies Node >= 22, downloads the tarball + `SHA256SUMS` (+ cosign
bundle when cosign is present), verifies, unpacks to `/opt/decknexus`
(keeping the previous tree for rollback), creates the service user,
and enables the unit. Manual equivalent, following
`deploy/INSTALL.md`:

1. Unpack the verified release tarball to `/opt/decknexus`
   (`SHA256SUMS` + cosign bundle ship with every release).
2. Create the `decknexus` system user/group and `/var/lib/decknexus`
   (the systemd unit's `StateDirectory=` also creates the state dir).
3. Provide three secret files (0600, owned by `decknexus`) in
   `/etc/axonwall/decknexus/`, referenced by the generated env file:
   - `headscale-api.key` — Headscale API key
   - `ldap-bind.secret` — LDAP service-account bind password
   - `session.secret` — session signing secret, >= 32 random characters
4. Install `deploy/systemd/decknexus.service` and enable it.

If the hook has not run, the service fails fast with a journal
message naming the missing bundle/secret and the hook to run — there
is no silent broken unit.

## Configuration

DesiredState keys are defined in `config.schema.json` (unknown keys are
rejected). The compiler validates every value: invalid input falls back
to a safe default **and** is reported through the warnings channel, so a
typo in DesiredState is visible instead of silently deploying something
else. `groupCreationPolicy` must be `admins|delegated|disabled`;
`maxDevicesPerUser` an integer in 1-500.
