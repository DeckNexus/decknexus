import { describe, expect, it, vi } from 'vitest';
import { MINTABLE_ELUVIX_SCOPES } from '../../app/api/ai/keys/route';
import { loadConfig } from '../config';
import { EluvixAdminClient, eluvixUserIdFor } from '../eluvix';
import { provisionWatchPairingForUser } from '../orchestrator';
import { compileHeadscaleAclPolicy } from '../policy';
import { WatchTalkAdminClient } from '../watchtalk';

describe('WatchTalk & Eluvix integration in DeckNexus', () => {
  it('normalizes localhost:3588 and ignores removed VOXNEXUS_ aliases', () => {
    const cfg = loadConfig({
      DECKNEXUS_ELUVIX_API_URL: 'https://localhost:3588/api/v1/',
      // Non-default port: proves the legacy alias is ignored, not read.
      VOXNEXUS_WATCHTALK_API_URL: 'http://127.0.0.1:9999/',
    });
    expect(cfg.eluvixApiUrl).toBe('https://127.0.0.1:3588');
    expect(cfg.eluvixClientUrl).toBe('http://10.80.0.200:3588');
    expect(cfg.watchtalkApiUrl).toBe('http://127.0.0.1:8765');

    const custom = loadConfig({
      DECKNEXUS_ELUVIX_CLIENT_URL: 'http://10.80.0.250:3588/api/v1/',
    });
    expect(custom.eluvixClientUrl).toBe('http://10.80.0.250:3588');
  });

  it('exposes router-valid mintable Eluvix scopes without legacy memory/tools names', () => {
    expect(MINTABLE_ELUVIX_SCOPES).toContain('chat');
    expect(MINTABLE_ELUVIX_SCOPES).toContain('embeddings');
    expect(MINTABLE_ELUVIX_SCOPES).not.toContain('memory');
    expect(MINTABLE_ELUVIX_SCOPES).not.toContain('tools');
  });

  it('includes watchtalk and eluvix tagOwners in compiled Headscale ACL policy', () => {
    const policy = compileHeadscaleAclPolicy(
      [{ cn: 'decknexus-admins', dn: 'cn=decknexus-admins', members: ['alice'] }],
      [],
    );
    expect(policy.tagOwners['tag:watchtalk-server']).toEqual(['group:decknexus-admins']);
    expect(policy.tagOwners['tag:eluvix-gateway']).toEqual(['group:decknexus-admins']);
    expect(policy.tagOwners['tag:quarantined']).toEqual(['group:decknexus-admins']);
  });

  it('mints scoped ldap:<user> Eluvix key, creates WatchTalk pairing, and returns QR payload', async () => {
    const fetchMock = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/keys') && (!init?.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ object: 'list', data: [] }), { status: 200 });
      }
      if (url.endsWith('/api/v1/keys') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        expect(body.userId).toBe(eluvixUserIdFor('alice'));
        expect(body.scopes).toEqual(['chat', 'audio']);
        return new Response(
          JSON.stringify({
            id: 'key_1',
            label: body.label,
            key: 'elx_alice_secret_key_value',
            userId: body.userId,
            role: 'operator',
            scopes: ['chat', 'audio'],
          }),
          { status: 201 },
        );
      }
      if (url.endsWith('/api/admin/pairings') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        expect(body.user_id).toBe('alice');
        expect(body.eluvix_api_key).toBe('elx_alice_secret_key_value');
        expect(body.tailnet_url).toBe('wss://watch.mesh.axonwall.com/ws');
        expect(body.tunnel_url).toBe('wss://watch.axonwall.com/ws');
        expect(body.access_client_id).toBe('axw-edge-id');
        return new Response(
          JSON.stringify({
            code: 'K7M-9P4',
            user_id: 'alice',
            display_name: 'Alice',
            expires_at: '2026-12-08T05:00:00Z',
            ttl_seconds: 300,
          }),
          { status: 201 },
        );
      }
      return new Response('not found', { status: 404 });
    });

    const prevFetch = globalThis.fetch;
    globalThis.fetch = fetchMock as typeof fetch;
    try {
      const cfg = loadConfig({
        DECKNEXUS_ELUVIX_API_URL: 'https://127.0.0.1:3588',
        DECKNEXUS_ELUVIX_ADMIN_KEY: 'elx_admin_master',
        DECKNEXUS_WATCHTALK_API_URL: 'http://127.0.0.1:8765',
        DECKNEXUS_WATCHTALK_ADMIN_TOKEN: 'w'.repeat(44),
        DECKNEXUS_WATCHTALK_TAILNET_WS_URL: 'wss://watch.mesh.axonwall.com/ws',
        DECKNEXUS_WATCHTALK_WAN_WS_URL: 'wss://watch.axonwall.com/ws',
        DECKNEXUS_EDGE_ACCESS_CLIENT_ID: 'axw-edge-id',
        DECKNEXUS_EDGE_ACCESS_CLIENT_SECRET: 'axw-edge-secret',
      });

      const res = await provisionWatchPairingForUser(
        {
          username: 'alice',
          displayName: 'Alice',
          groups: ['decknexus-users'],
          isAdmin: false,
          authMode: 'ldap',
        },
        {
          tier: 'eluvix/fast-local',
          cfg,
          eluvixClient: new EluvixAdminClient(cfg),
          watchtalkClient: new WatchTalkAdminClient(cfg),
        },
      );

      expect(res.pairing.code).toBe('K7M-9P4');
      expect(res.gatewayHost).toBe('watch.axonwall.com');
      expect(res.eluvixKeyMinted?.id).toBe('key_1');
      expect(res.qrDataUrl.startsWith('data:image/png;base64,')).toBe(true);
    } finally {
      globalThis.fetch = prevFetch;
    }
  });
});
