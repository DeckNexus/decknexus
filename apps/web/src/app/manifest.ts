import type { MetadataRoute } from 'next';

/** PWA manifest (Plan II §4.10): installable portal, OLED black theme. */
export default function manifest(): MetadataRoute.Manifest {
  return {
    name: 'DeckNexus',
    short_name: 'DeckNexus',
    description: 'Headscale mesh & network access portal',
    start_url: '/dashboard',
    scope: '/',
    display: 'standalone',
    background_color: '#000000',
    theme_color: '#000000',
    icons: [
      { src: '/icons/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
      { src: '/icons/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: '/icons/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    ],
  };
}
