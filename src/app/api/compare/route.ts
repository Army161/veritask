import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { areRunsComparable, compareRuns, getIntakeFamily } from '@/lib/scanner';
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

  try {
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
      const allProjectRuns = await listRunsForUser(user.id, after.projectId);
      return NextResponse.json({
        comparison: compareRuns(before, after),
        availableRuns: allProjectRuns.map((r) => ({
          id: r.id,
          createdAt: r.createdAt,
          inputMethod: r.inputMethod,
          intakeFamily: getIntakeFamily(r.inputMethod),
          projectVersion: r.projectVersion,
          readinessScore: r.readinessScore,
          findingsCount: r.findings.length,
        })),
      });
    }

    if (projectId) {
      const runs = await listRunsForUser(user.id, projectId);
      if (runs.length < 2) {
        return NextResponse.json(
          { error: 'At least two runs for this project are required to compare.' },
          { status: 400 }
        );
      }

      // Pair the newest run with the most recent prior run from the SAME intake family
      // (or fall back to the newest compatible pair in the project)
      let after = runs[0];
      let before = runs.slice(1).find((r) => areRunsComparable(r, after));

      if (!before) {
        for (let i = 0; i < runs.length && !before; i++) {
          const candidateAfter = runs[i];
          const candidateBefore = runs
            .slice(i + 1)
            .find((r) => areRunsComparable(r, candidateAfter));
          if (candidateBefore) {
            after = candidateAfter;
            before = candidateBefore;
          }
        }
      }

      if (!before) {
        const modes = Array.from(new Set(runs.map((r) => r.inputMethod))).join(', ');
        return NextResponse.json(
          {
            error: `Cannot compare runs across incompatible intake modes (${modes}). Run a second verification using a compatible intake mode (e.g., two code scans or two URL scans) to compare before/after.`,
          },
          { status: 400 }
        );
      }

      return NextResponse.json({
        comparison: compareRuns(before, after),
        availableRuns: runs.map((r) => ({
          id: r.id,
          createdAt: r.createdAt,
          inputMethod: r.inputMethod,
          intakeFamily: getIntakeFamily(r.inputMethod),
          projectVersion: r.projectVersion,
          readinessScore: r.readinessScore,
          findingsCount: r.findings.length,
        })),
      });
    }

    return NextResponse.json(
      { error: 'Provide either before & after run IDs or a projectId.' },
      { status: 400 }
    );
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Comparison failed.' },
      { status: 400 }
    );
  }
}
