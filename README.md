# DeckNexus

**DeckNexus** is a cyberpunk self-service portal for [Headscale](https://github.com/juanfont/headscale) with deep [Axonwall](https://axonwall.com) OpenLDAP & firewall group-access integration.

> **Deck** = your terminal / device. **Nexus** = simultaneous, group-scoped access across all your private networks behind Axonwall firewalls.

- **Project Site:** https://decknexus.axonwall.com
- **Live Portal (Axonwall Fleet):** https://portal.axonwall.com
- **Axonwall Custom Plugin:** `plugins/decknexus/` (validated via `catalog.json` + `catalog.schema.json`)

## Capabilities
- **My Decks (`/decks`):** One-click Headscale Pre-Auth Key minting with copyable `tailscale up` CLI & QR code, `mkey:` registration, and per-user device lifecycle management.
- **The Nexus (`/nexus`):** Visual multi-network access matrix showing every subnet advertised behind Axonwall routers (`GRANTED` vs `RESTRICTED`) based on LDAP group membership.
- **WatchTalk (`/watches`):** Pair Wear OS watches with single-use 6-character codes & QR codes, mint phone Headscale keys, and revoke paired wearables.
- **Sovereign AI (`/ai`):** Per-user scoped Eluvix `elx_` API key rotation, Switchyard routing tier selection, and episodic memory sync preferences.
- **Groups & Firewall ACLs (`/groups`):** Create/manage OpenLDAP `posixGroup` entries, add/remove members, and compile + push Headscale HuJSON ACL policies (`group:<cn>` → `CIDR:port`).
- **Fail-Closed Defaults:** Account creation (`DECKNEXUS_ALLOW_SIGNUP`), password resets (`DECKNEXUS_ALLOW_PASSWORD_RESET`), and authenticated password changes (`DECKNEXUS_ALLOW_PASSWORD_CHANGE`) all default to `false` unless explicitly enabled.

## Quickstart (Standalone)
```bash
pnpm install
DECKNEXUS_AUTH_MODE=standalone \
DECKNEXUS_STANDALONE_ADMIN_PASSWORD=changeme-strong-secret \
DECKNEXUS_SESSION_SECRET=$(openssl rand -hex 32) \
DECKNEXUS_HEADSCALE_API_URL=http://127.0.0.1:8080 \
DECKNEXUS_HEADSCALE_API_KEY=<headscale-api-key> \
DECKNEXUS_HEADSCALE_PUBLIC_URL=https://mesh.example.com \
pnpm dev
```

## Axonwall Custom Plugin Validation
```bash
pnpm test
pnpm test:plugin
pnpm build
```
