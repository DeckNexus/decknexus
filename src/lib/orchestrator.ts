import QRCode from 'qrcode';
import { loadConfig, type DeckNexusConfig } from './config';
import { EluvixAdminClient, type EluvixKeyRecord } from './eluvix';
import type { SessionUser } from './session';
import { WatchTalkAdminClient, type WatchTalkPairingCreated } from './watchtalk';

export interface ProvisionedWatchPairing {
  pairing: WatchTalkPairingCreated;
  gatewayHost: string;
  tailnetWsUrl: string;
  wanWsUrl: string;
  eluvixKeyMinted?: { id: string; keyPrefix: string };
  qrDataUrl: string;
}

/**
 * Orchestrates multi-user 1-step onboarding across Eluvix + WatchTalk + Headscale/Axonwall Edge:
 * 1. Ensures the LDAP user has a scoped `elx_` key (`ldap:<username>`) when Eluvix admin credentials exist.
 * 2. Upserts the user's isolated WatchTalk workspace + mints a single-use 6-char pairing code.
 * 3. Renders a scannable QR + manual gateway host & code for Wear OS Settings > Pair Watch.
 */
export async function provisionWatchPairingForUser(
  user: SessionUser,
  opts: {
    deviceLabel?: string;
    tier?: string;
    memoryOn?: boolean;
    ttlSeconds?: number;
    rotateEluvixKey?: boolean;
    cfg?: DeckNexusConfig;
    eluvixClient?: EluvixAdminClient;
    watchtalkClient?: WatchTalkAdminClient;
  } = {}
): Promise<ProvisionedWatchPairing> {
  const cfg = opts.cfg ?? loadConfig();
  const watchtalk = opts.watchtalkClient ?? new WatchTalkAdminClient(cfg);

  let mintedKey: EluvixKeyRecord | undefined;
  if (cfg.eluvixAdminKey) {
    const eluvix = opts.eluvixClient ?? new EluvixAdminClient(cfg);
    const existingKeys = await eluvix.listKeysForUser(user.username);
    if (opts.rotateEluvixKey || existingKeys.length === 0) {
      mintedKey =
        opts.rotateEluvixKey && existingKeys.length > 0
          ? await eluvix.rotateUserKey(user.username)
          : await eluvix.mintUserKey(user.username);
    }
  }

  const pairing = await watchtalk.createPairing({
    user_id: user.username,
    display_name: user.displayName,
    device_label: opts.deviceLabel || 'Wear OS Watch',
    tailnet_url: cfg.watchtalkTailnetWsUrl,
    tunnel_url: cfg.watchtalkWanWsUrl,
    access_client_id: cfg.edgeAccessClientId || undefined,
    access_client_secret: cfg.edgeAccessClientSecret || undefined,
    eluvix_url: cfg.eluvixApiUrl,
    ...(mintedKey?.key ? { eluvix_api_key: mintedKey.key } : {}),
    eluvix_tier: opts.tier || cfg.defaultTier,
    ...(typeof opts.memoryOn === 'boolean' ? { eluvix_memory_on: opts.memoryOn } : {}),
    ttl_seconds: opts.ttlSeconds ?? 300,
  });

  const gatewayHost = cfg.watchtalkWanWsUrl.replace(/^wss?:\/\//, '').replace(/\/.*$/, '');
  const qrPayload = JSON.stringify({
    gateway: gatewayHost,
    code: pairing.code,
    user: pairing.user_id,
  });
  const qrDataUrl = await QRCode.toDataURL(qrPayload, {
    width: 220,
    margin: 1,
    color: { dark: '#22d3ee', light: '#06080f' },
  });

  return {
    pairing,
    gatewayHost,
    tailnetWsUrl: cfg.watchtalkTailnetWsUrl,
    wanWsUrl: cfg.watchtalkWanWsUrl,
    ...(mintedKey
      ? { eluvixKeyMinted: { id: mintedKey.id, keyPrefix: mintedKey.key.slice(0, 10) } }
      : {}),
    qrDataUrl,
  };
}
