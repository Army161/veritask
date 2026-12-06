import { NextResponse } from 'next/server';
import { SESSION_COOKIE, signSessionToken, verifyPassword } from '@/lib/auth';
import { appendAudit, getUserByEmail, toPublicUser } from '@/lib/store';

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as { email?: string; password?: string };
    const email = (body.email || '').trim().toLowerCase();
    const password = body.password || '';

    const user = await getUserByEmail(email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return NextResponse.json(
        { error: 'Invalid email or password.' },
        { status: 401 }
      );
    }

    await appendAudit(user.id, 'auth.login', 'user', user.id, `Signed in as ${user.email}`);
    const token = signSessionToken(user.id);
    const response = NextResponse.json({ user: toPublicUser(user) });
    response.cookies.set(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 7 * 24 * 60 * 60,
    });
    return response;
  } catch {
    return NextResponse.json({ error: 'Login failed.' }, { status: 400 });
  }
}
