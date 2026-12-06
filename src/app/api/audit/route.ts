import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { listAuditLogsForUser } from '@/lib/store';

export async function GET(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const logs = await listAuditLogsForUser(user.id);
  return NextResponse.json({ logs });
}
