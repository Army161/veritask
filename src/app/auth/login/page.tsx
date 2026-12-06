'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Eye, EyeOff, Lock, Mail } from 'lucide-react';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';
import { useAuth } from '@/components/AuthProvider';

export default function LoginPage() {
  const router = useRouter();
  const { refreshUser } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      const data = (await res.json()) as { error?: string; user?: { onboardingComplete: boolean } };
      if (!res.ok) {
        setError(data.error || 'Invalid credentials.');
        return;
      }
      await refreshUser();
      router.push(data.user?.onboardingComplete ? '/dashboard' : '/onboarding');
    } catch {
      setError('Network error while signing in.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen vt-hero-glow flex items-center justify-center p-4">
      <div className="vt-card w-full max-w-md p-8 sm:p-10 shadow-2xl">
        <div className="flex justify-center mb-6">
          <Link href="/">
            <VeriTaskLogo subtitle="AI Work Verification" />
          </Link>
        </div>

        <h1 className="text-2xl font-bold text-white text-center">Welcome back</h1>
        <p className="mt-1.5 text-sm text-[#A2AFC0] text-center">
          Sign in to access your projects and verification reports.
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label htmlFor="email" className="block text-xs font-semibold text-[#CBD5E1] mb-1.5">
              Email address
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                id="email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alex@example.com"
                className="vt-input w-full pl-10 pr-3.5 py-2.5 text-sm"
              />
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label htmlFor="password" className="text-xs font-semibold text-[#CBD5E1]">
                Password
              </label>
              <Link
                href="/auth/recovery"
                className="text-xs text-[#25E3A2] hover:underline"
              >
                Forgot password?
              </Link>
            </div>
            <div className="relative">
              <Lock className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                id="password"
                type={showPassword ? 'text' : 'password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="vt-input w-full pl-10 pr-10 py-2.5 text-sm"
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[#A2AFC0] hover:text-white"
                aria-label="Toggle password visibility"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-[#FF6977]/40 bg-[#FF6977]/10 px-3.5 py-2.5 text-xs text-[#FF6977]">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="vt-btn-primary w-full py-3 text-sm"
          >
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-[#A2AFC0]">
          Don&apos;t have an account?{' '}
          <Link href="/auth/signup" className="text-[#25E3A2] font-semibold hover:underline">
            Create account
          </Link>
        </p>
      </div>
    </div>
  );
}
