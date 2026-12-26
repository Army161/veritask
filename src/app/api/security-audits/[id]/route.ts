import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import { deleteSecurityAudit, getSecurityAudit, progressSecurityAudit } from '@/lib/store';
import { advanceSchema } from '@/lib/audits/workflow';
import { auditError, readAuditJson } from '@/lib/audits/http';

type Context = { params: Promise<{ id: string }> };
const missing = () => NextResponse.json({ error: 'Engagement not found' }, { status: 404 });
const unauthorized = () => NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

export async function GET(request: Request, context: Context) {
  try {
    const user = await getAuthenticatedUser(request);
    if (!user) return unauthorized();
    const audit = await getSecurityAudit(user.id, (await context.params).id);
    return audit ? NextResponse.json({ audit }, { headers: { 'Cache-Control': 'no-store' } }) : missing();
  } catch (error) { return auditError(error); }
}
export async function PATCH(request: Request, context: Context) {
  try {
    const user = await getAuthenticatedUser(request);
    if (!user) return unauthorized();
    const input = advanceSchema.parse(await readAuditJson(request));
    const audit = await progressSecurityAudit(user.id, (await context.params).id, input);
    return audit ? NextResponse.json({ audit }) : missing();
  } catch (error) { return auditError(error); }
}
export async function DELETE(request: Request, context: Context) {
  try {
    const user = await getAuthenticatedUser(request);
    if (!user) return unauthorized();
    const origin = request.headers.get('origin');
    if (origin && origin !== new URL(request.url).origin) return NextResponse.json({ error: 'Cross-origin mutation rejected' }, { status: 403 });
    return await deleteSecurityAudit(user.id, (await context.params).id) ? NextResponse.json({ deleted: true }) : missing();
  } catch (error) { return auditError(error); }
}
