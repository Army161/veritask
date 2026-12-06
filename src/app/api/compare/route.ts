import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { compareRuns } from '@/lib/scanner';
import { getRunForUser, listRunsForUser } from '@/lib/store';

export async function GET(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { searchParams } = new URL(request.url);
  const beforeId = searchParams.get('before');
  const afterId = searchParams.get('after');
  const projectId = searchParams.get('projectId');

  if (beforeId && afterId) {
    const [before, after] = await Promise.all([
      getRunForUser(user.id, beforeId),
      getRunForUser(user.id, afterId),
    ]);
    if (!before || !after) {
      return NextResponse.json(
        { error: 'One or both verification runs were not found.' },
        { status: 404 }
      );
    }
    return NextResponse.json({ comparison: compareRuns(before, after) });
  }

  if (projectId) {
    const runs = await listRunsForUser(user.id, projectId);
    if (runs.length < 2) {
      return NextResponse.json(
        { error: 'At least two runs for this project are required to compare.' },
        { status: 400 }
      );
    }
    return NextResponse.json({ comparison: compareRuns(runs[1], runs[0]) });
  }

  return NextResponse.json(
    { error: 'Provide either before & after run IDs or a projectId.' },
    { status: 400 }
  );
}
