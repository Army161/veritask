import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import {
  deleteProjectForUser,
  getRunForUser,
  listProjectsForUser,
} from '@/lib/store';

export async function GET(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const rawProjects = await listProjectsForUser(user.id);
  const projects = await Promise.all(
    rawProjects.map(async (project) => {
      const latestRun = project.latestRunId
        ? await getRunForUser(user.id, project.latestRunId)
        : null;
      return {
        ...project,
        latestRun: latestRun
          ? {
              id: latestRun.id,
              readinessScore: latestRun.readinessScore,
              criticalCount: latestRun.criticalCount,
              highCount: latestRun.highCount,
              mediumCount: latestRun.mediumCount,
              lowCount: latestRun.lowCount,
              decision: latestRun.decision,
              createdAt: latestRun.createdAt,
              filesScanned: latestRun.filesScanned,
              isSampleFixture: latestRun.isSampleFixture,
              inputMethod: latestRun.inputMethod,
            }
          : null,
      };
    })
  );
  return NextResponse.json({ projects });
}

export async function DELETE(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { searchParams } = new URL(request.url);
  const projectId = searchParams.get('id');
  if (!projectId) {
    return NextResponse.json({ error: 'Missing project id.' }, { status: 400 });
  }
  const deleted = await deleteProjectForUser(user.id, projectId);
  if (!deleted) {
    return NextResponse.json({ error: 'Project not found.' }, { status: 404 });
  }
  return NextResponse.json({ deleted: true });
}
