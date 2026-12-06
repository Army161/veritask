import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { listRunsForUser } from '@/lib/store';

export async function GET(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { searchParams } = new URL(request.url);
  const projectId = searchParams.get('projectId') || undefined;
  const runs = await listRunsForUser(user.id, projectId);
  return NextResponse.json({ runs });
}
