import { NextResponse } from 'next/server';
import {
  hashPassword,
  SESSION_COOKIE,
  signSessionToken,
  validatePasswordStrength,
} from '@/lib/auth';
import { createUser, getUserByEmail, toPublicUser } from '@/lib/store';

// Lightweight sliding-window rate limit for signup (10 requests / 15 min per IP)
const SIGNUP_WINDOW_MS = 15 * 60 * 1000;
const SIGNUP_MAX_PER_WINDOW = 10;
const signupAttempts = new Map<string, number[]>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();
  const list = (signupAttempts.get(ip) || []).filter((ts) => now - ts < SIGNUP_WINDOW_MS);
  if (list.length >= SIGNUP_MAX_PER_WINDOW) {
    signupAttempts.set(ip, list);
    return true;
  }
  list.push(now);
  signupAttempts.set(ip, list);
  return false;
}

export async function POST(request: Request) {
  const ip =
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    request.headers.get('x-real-ip') ||
    'local';

  if (isRateLimited(ip)) {
    return NextResponse.json(
      { error: 'Too many sign-up attempts. Please try again later.' },
      { status: 429 }
    );
  }

  try {
    const body = (await request.json()) as {
      fullName?: string;
      email?: string;
      password?: string;
      agreedToTerms?: boolean;
    };

    const fullName = (body.fullName || '').trim();
    const email = (body.email || '').trim().toLowerCase();
    const password = body.password || '';

    if (fullName.length < 2) {
      return NextResponse.json(
        { error: 'Please enter your full name.' },
        { status: 400 }
      );
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return NextResponse.json(
        { error: 'Please enter a valid email address.' },
        { status: 400 }
      );
    }
    const pwErr = validatePasswordStrength(password);
    if (pwErr) {
      return NextResponse.json({ error: pwErr }, { status: 400 });
    }
    if (body.agreedToTerms === false) {
      return NextResponse.json(
        { error: 'You must agree to the Terms of Service and Privacy Policy.' },
        { status: 400 }
      );
    }

    // Prevent account enumeration: do not disclose whether an email is already registered.
    const existing = getUserByEmail(email);
    if (existing) {
      return NextResponse.json(
        {
          user: null,
          pending: true,
          message:
            "If this email can be used, you'll be signed in or receive next steps. Already have an account? Try signing in.",
        },
        { status: 200 }
      );
    }

    const user = createUser({
      fullName,
      email,
      passwordHash: hashPassword(password),
    });

    const token = signSessionToken(user.id);
    const response = NextResponse.json(
      {
        user: toPublicUser(user),
        pending: false,
        message: "If this email can be used, you'll be signed in or receive next steps.",
      },
      { status: 201 }
    );
    response.cookies.set(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 7 * 24 * 60 * 60,
    });
    return response;
  } catch {
    return NextResponse.json(
      { error: 'Could not process sign-up request.' },
      { status: 400 }
    );
  }
}
