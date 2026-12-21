# Installing DeckNexus from a release tarball

Requires **Node.js 22** (`node --version` must report v22.x) on Linux
amd64 or arm64. The tarball contains the Next.js standalone bundle — no
`pnpm install` or build step on the target host.

## 1. Verify the download

```bash
sha256sum -c SHA256SUMS --ignore-missing
# Keyless cosign signature (optional but recommended):
cosign verify-blob \
  --bundle decknexus-vX.Y.Z-linux-amd64.tar.gz.bundle \
  --certificate-identity-regexp 'https://github.com/DeckNexus/decknexus/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  decknexus-vX.Y.Z-linux-amd64.tar.gz
```

Build provenance is also attested on GitHub
(`gh attestation verify decknexus-vX.Y.Z-linux-amd64.tar.gz --repo DeckNexus/decknexus`),
and an SPDX SBOM (`sbom-linux-<arch>.spdx.json`) ships with each release.

## 2. Install (hook or manual)

Preferred: the install hook fetches/verifies/unpacks the tarball,
creates the service user, and enables the unit:

```bash
sudo ./deploy/install-decknexus.sh --version vX.Y.Z   # from a checkout
# or, from an already-downloaded tarball:
sudo ./deploy/install-decknexus.sh --tarball decknexus-vX.Y.Z-linux-amd64.tar.gz
```

It refuses to install on Node < 22, on checksum/signature mismatch, or
if the tarball shape is wrong, and keeps the previous tree at
`/opt/decknexus.old.<timestamp>` for rollback. The manual equivalent:

```bash
sudo useradd --system --home /var/lib/decknexus --shell /usr/sbin/nologin decknexus
sudo mkdir -p /opt/decknexus /etc/axonwall/decknexus
sudo tar -xzf decknexus-vX.Y.Z-linux-amd64.tar.gz -C /opt/decknexus --strip-components=1
sudo chown -R decknexus:decknexus /opt/decknexus
```

## 3. Configure

```bash
sudo cp /opt/decknexus/.env.example /etc/axonwall/decknexus/decknexus.env
sudo chmod 600 /etc/axonwall/decknexus/decknexus.env
sudoedit /etc/axonwall/decknexus/decknexus.env   # fill in real values
```

Prefer `*_FILE` secret variants (e.g. `DECKNEXUS_SESSION_SECRET_FILE`)
pointing at readable secret files (`0600 decknexus:decknexus`, or `0640 root:axonwall-api`
when running with `SupplementaryGroups=axonwall-api`) over inline secrets. On an Axonwall appliance the
plugin compiler generates this env file and expects three secret files —
`headscale-api.key`, `ldap-bind.secret`, `session.secret` — in
`/etc/axonwall/decknexus/`; see `plugins/decknexus/README.md`.

## 4. Install the systemd unit

```bash
sudo cp /opt/decknexus/deploy/systemd/decknexus.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now decknexus
curl -s http://127.0.0.1:3100/api/health
curl -s http://127.0.0.1:3100/api/health/readiness
```

Put a TLS reverse proxy (Caddy/nginx) in front of port 3100 and set
`DECKNEXUS_PUBLIC_URL` to the public https URL.

## Upgrade / rollback

State lives only in `/var/lib/decknexus/*.json` (group rules, device
quarantine, compiled policy) — back it up before upgrading:

```bash
sudo cp -a /var/lib/decknexus /var/lib/decknexus.bak-$(date +%F)
sudo systemctl stop decknexus
# unpack the new tarball over /opt/decknexus as in step 2, then:
sudo systemctl start decknexus
```

Rollback is the same with the previous tarball (and the state backup if
the new version migrated state). DeckNexus is a single-instance service:
run exactly one process per state directory.
