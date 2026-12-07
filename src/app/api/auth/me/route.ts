import { NextResponse } from 'next/server';
import { getPublicConfig } from '@/lib/config';
import { getSessionUser } from '@/lib/session';

export async function GET() {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  return NextResponse.json(
    { user, config: getPublicConfig() },
    { headers: { 'Cache-Control': 'no-store' } }
  );
}
