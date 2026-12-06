import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import {
  deleteRunForUser,
  getRunForUser,
  updateFindingState,
} from '@/lib/store';
import type { FindingConfidence } from '@/lib/types';

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { id } = await context.params;
  const run = await getRunForUser(user.id, id);
  if (!run) {
    return NextResponse.json({ error: 'Verification run not found.' }, { status: 404 });
  }
  return NextResponse.json({ run });
}

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { id } = await context.params;
  try {
    const body = (await request.json()) as {
      findingId?: string;
      confidence?: FindingConfidence;
      sentToAgent?: boolean;
    };
    if (!body.findingId) {
      return NextResponse.json({ error: 'Missing findingId.' }, { status: 400 });
    }
    const updated = await updateFindingState(user.id, id, body.findingId, {
      confidence: body.confidence,
      sentToAgent: body.sentToAgent,
    });
    if (!updated) {
      return NextResponse.json({ error: 'Run or finding not found.' }, { status: 404 });
    }
    return NextResponse.json({ run: updated });
  } catch {
    return NextResponse.json({ error: 'Invalid request body.' }, { status: 400 });
  }
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { id } = await context.params;
  const deleted = await deleteRunForUser(user.id, id);
  if (!deleted) {
    return NextResponse.json({ error: 'Verification run not found.' }, { status: 404 });
  }
  return NextResponse.json({ deleted: true });
}
