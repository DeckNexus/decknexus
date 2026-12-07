import { redirect } from 'next/navigation';
import { PortalShell } from '@/components/PortalShell';
import { loadConfig } from '@/lib/config';
import { getSessionUser } from '@/lib/session';

export default async function PortalLayout({ children }: { children: React.ReactNode }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) {
    redirect('/login');
  }
  return (
    <PortalShell user={user} headscaleUrl={cfg.headscalePublicUrl}>
      {children}
    </PortalShell>
  );
}
