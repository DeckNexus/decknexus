import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';

export async function POST() {
  const cfg = loadConfig();
  if (!cfg.allowSignup) {
    return NextResponse.json(
      { error: 'Self-service account creation is disabled by administrator policy.' },
      { status: 403 }
    );
  }
  return NextResponse.json(
    { error: 'Account registration requires an configured invite/provisioning backend.' },
    { status: 501 }
  );
}
