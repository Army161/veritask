import { NextResponse } from 'next/server';
import { hashPassword, validatePasswordStrength } from '@/lib/auth';
import { consumeResetToken, createResetToken } from '@/lib/store';

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as {
      action?: 'request' | 'reset';
      email?: string;
      token?: string;
      newPassword?: string;
    };

    if (body.action === 'reset') {
      const token = (body.token || '').trim();
      const newPassword = body.newPassword || '';
      const pwErr = validatePasswordStrength(newPassword);
      if (pwErr) {
        return NextResponse.json({ error: pwErr }, { status: 400 });
      }
      const ok = consumeResetToken(token, hashPassword(newPassword));
      if (!ok) {
        return NextResponse.json(
          { error: 'Invalid or expired recovery token.' },
          { status: 400 }
        );
      }
      return NextResponse.json({ reset: true });
    }

    const email = (body.email || '').trim().toLowerCase();
    const token = createResetToken(email);
    // In local V1 mode without SMTP, return the local recovery token directly so the user can test recovery
    return NextResponse.json({
      requested: true,
      localDevToken: token,
      note: token
        ? 'Local dev mode (no SMTP configured): use the recovery token below to reset your password.'
        : 'If an account matches that email, a recovery token was generated.',
    });
  } catch {
    return NextResponse.json({ error: 'Recovery request failed.' }, { status: 400 });
  }
}
