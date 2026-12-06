import { NextResponse } from 'next/server';
import { getAuthenticatedUser, SESSION_COOKIE } from '@/lib/auth';
import {
  appendAudit,
  deleteUserAndData,
  toPublicUser,
  updateUser,
} from '@/lib/store';

export async function GET(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ user: null }, { status: 401 });
  }
  return NextResponse.json({ user: toPublicUser(user) });
}

export async function PATCH(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  try {
    const body = (await request.json()) as {
      fullName?: string;
      onboardingComplete?: boolean;
      verificationGoals?: string[];
      plan?: 'Free' | 'Builder' | 'Pro' | 'Business';
    };

    const planLimits: Record<'Free' | 'Builder' | 'Pro' | 'Business', number> = {
      Free: 10,
      Builder: 100,
      Pro: 500,
      Business: 5000,
    };

    const updated = await updateUser(user.id, {
      fullName: body.fullName ? body.fullName.trim() : user.fullName,
      onboardingComplete:
        body.onboardingComplete !== undefined
          ? body.onboardingComplete
          : user.onboardingComplete,
      verificationGoals: Array.isArray(body.verificationGoals)
        ? body.verificationGoals
        : user.verificationGoals,
      plan: body.plan ?? user.plan,
      monthlyLimit: body.plan ? planLimits[body.plan] : user.monthlyLimit,
    });

    if (!updated) {
      return NextResponse.json({ error: 'User not found' }, { status: 404 });
    }
    await appendAudit(user.id, 'account.updated', 'user', user.id, 'Updated account preferences');
    return NextResponse.json({ user: toPublicUser(updated) });
  } catch {
    return NextResponse.json({ error: 'Failed to update profile.' }, { status: 400 });
  }
}

export async function DELETE(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  await deleteUserAndData(user.id);
  const response = NextResponse.json({ deleted: true });
  response.cookies.set(SESSION_COOKIE, '', {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 0,
  });
  return response;
}
