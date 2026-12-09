import { NextResponse } from 'next/server';
import { verifyCsrfOrigin } from '@/lib/csrf';

export function middleware(req: Request) {
  const check = verifyCsrfOrigin(req);
  if (!check.ok) {
    return NextResponse.json({ error: check.error }, { status: check.status });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/api/:path*'],
};
