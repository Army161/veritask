import { NextResponse } from 'next/server';
import { hashPassword, validatePasswordStrength } from '@/lib/auth';
import { consumeResetToken, createResetToken } from '@/lib/store';

// VeriTask has no email delivery yet, so a recovery token can only be handed
// over directly. That is allowed on a local dev server (`next dev`) and nowhere
// else: returning the token from a deployed site would let anyone who knows a
// user's email take over that account.
function recoveryTokenMayBeReturned(): boolean {
  return process.env.NODE_ENV === 'development';
}

// The same reply for every email, so the response never reveals whether an
// account exists.
const UNAVAILABLE_NOTE =
  'Self-service password recovery by email is not available yet. Contact support to reset your password.';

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
      const ok = await consumeResetToken(token, hashPassword(newPassword));
      if (!ok) {
        return NextResponse.json(
          { error: 'Invalid or expired recovery token.' },
          { status: 400 }
        );
      }
      return NextResponse.json({ reset: true });
    }

    if (!recoveryTokenMayBeReturned()) {
      return NextResponse.json({ requested: true, available: false, note: UNAVAILABLE_NOTE });
    }

    const email = (body.email || '').trim().toLowerCase();
    const token = await createResetToken(email);
    return NextResponse.json({
      requested: true,
      available: true,
      localDevToken: token,
      note: 'Local dev server: if an account matches that email, its recovery token is shown below.',
    });
  } catch {
    return NextResponse.json({ error: 'Recovery request failed.' }, { status: 400 });
  }
}
