import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'DeckNexus — Headscale Mesh & Network Access Portal',
  description:
    'Cyberpunk deck & multi-network nexus portal for Headscale with Axonwall OpenLDAP & group-scoped firewall access.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased selection:bg-cyan-500/30 selection:text-cyan-100">
        {children}
      </body>
    </html>
  );
}
