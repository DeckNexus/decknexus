import type { Metadata, Viewport } from 'next';
import './globals.css';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: {
    default: 'DeckNexus — Headscale Mesh & Network Access Portal',
    template: '%s · DeckNexus',
  },
  description:
    'Cyberpunk deck & multi-network nexus portal for Headscale with Axonwall OpenLDAP & group-scoped firewall access.',
  applicationName: 'DeckNexus',
  appleWebApp: { capable: true, title: 'DeckNexus', statusBarStyle: 'black-translucent' },
  icons: {
    icon: [
      { url: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' },
      { url: '/icons/icon-512.png', sizes: '512x512', type: 'image/png' },
    ],
    apple: [{ url: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' }],
  },
};

export const viewport: Viewport = {
  themeColor: '#000000',
  colorScheme: 'dark',
  width: 'device-width',
  initialScale: 1,
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased selection:bg-accent/30 selection:text-accent-ink">{children}</body>
    </html>
  );
}
