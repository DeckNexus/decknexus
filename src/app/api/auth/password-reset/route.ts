import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';

export async function POST() {
  const cfg = loadConfig();
  if (!cfg.allowPasswordReset) {
    return NextResponse.json(
      { error: 'Unauthenticated password resets are disabled by administrator policy.' },
      { status: 403 }
    );
  }
  return NextResponse.json(
    { error: 'Password reset delivery (SMTP/webhook) is not yet configured.' },
    { status: 501 }
  );
}
