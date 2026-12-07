# DeckNexus Plugin for Axonwall

Self-service Headscale portal (`portal.<your-domain>`) integrated with Axonwall's OpenLDAP directory and Headscale ACL policy engine.

## Prerequisite
Requires the **Headscale** plugin (`headscale`) to be enabled on the Axonwall appliance.

## Features
- **My Decks:** Pre-Auth Key generator with QR codes, `mkey:` registration, and per-user device lifecycle management.
- **The Nexus:** Live multi-network access matrix showing private subnets reachable behind Axonwall firewalls.
- **Groups & Firewall ACLs:** Manage OpenLDAP `posixGroup` memberships and push group-to-CIDR Headscale ACL policies atomically.
- **Fail-closed defaults:** Self-signup, password reset, and self-service password change are all disabled by default unless explicitly opted in.
