import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { listSecurityAudits, startSecurityAudit } from '@/lib/store';
import { createSchema } from '@/lib/audits/workflow';
import { auditError, readAuditJson } from '@/lib/audits/http';

export async function GET(request: Request) {
  try {
    const user = await getAuthenticatedUser(request);
    if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    const audits = await listSecurityAudits(user.id);
    return NextResponse.json({ audits: audits.map(a => ({ id: a.id, title: a.title, revision: a.revision, createdAt: a.createdAt, projectId: a.projectId })) }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (error) { return auditError(error); }
}
export async function POST(request: Request) {
  try {
    const user = await getAuthenticatedUser(request);
    if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    const input = createSchema.parse(await readAuditJson(request));
    return NextResponse.json({ audit: await startSecurityAudit(user.id, input) }, { status: 201 });
  } catch (error) { return auditError(error); }
}
