'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { CheckCircle2, Eye, EyeOff, Lock, Mail, ShieldCheck, User } from 'lucide-react';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';
import { useAuth } from '@/components/AuthProvider';

export default function SignUpPage() {
  const router = useRouter();
  const { refreshUser } = useAuth();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [agreed, setAgreed] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const hasLen = password.length >= 8;
  const hasNum = /\d/.test(password);
  const hasSpec = /[^A-Za-z0-9]/.test(password);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fullName, email, password, agreedToTerms: agreed }),
      });
      const data = (await res.json()) as {
        error?: string;
        pending?: boolean;
        message?: string;
      };
      if (!res.ok) {
        setError(data.error || 'Could not create account.');
        return;
      }
      if (data.pending) {
        setNotice(
          data.message ||
            "If this email can be used, you'll be signed in or receive next steps."
        );
        return;
      }
      await refreshUser();
      router.push('/onboarding');
    } catch {
      setError('Network error while creating account.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen vt-hero-glow flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-4xl grid md:grid-cols-12 rounded-2xl border border-[#2D3B4D] bg-[#0E1725]/95 shadow-2xl overflow-hidden">
        {/* Left brand panel matching Reference 03 bottom-left */}
        <div className="md:col-span-5 p-8 bg-gradient-to-b from-[#0C1926] to-[#09121D] border-b md:border-b-0 md:border-r border-[#2D3B4D]/70 flex flex-col justify-between">
          <div>
            <Link href="/">
              <VeriTaskLogo size="md" />
            </Link>
            <div className="my-10 flex justify-center">
              <div
                className="flex h-32 w-32 items-center justify-center rounded-3xl border border-[#25E3A2]/40 bg-[#10382F]/50"
                style={{ boxShadow: '0 0 50px rgba(37, 227, 162, 0.22)' }}
              >
                <ShieldCheck className="h-16 w-16 text-[#25E3A2]" />
              </div>
            </div>
          </div>

          <ul className="space-y-3 text-sm text-[#EEF3FA]">
            {[
              'Verify your code, security, database, and more',
              'Get clear, actionable AI correction prompts',
              'Re-verify and compare before vs. after runs',
              'Works with any AI coding tool',
              'No GitHub required',
            ].map((item) => (
              <li key={item} className="flex items-center gap-2.5">
                <CheckCircle2 className="h-4 w-4 text-[#25E3A2] shrink-0" />
                <span className="text-[#CBD5E1]">{item}</span>
              </li>
            ))}
          </ul>
        </div>

        {/* Right form */}
        <div className="md:col-span-7 p-8 sm:p-10">
          <h1 className="text-2xl font-bold text-white">Create your VeriTask account</h1>
          <p className="mt-1.5 text-sm text-[#A2AFC0]">
            Start verifying your AI-generated work in minutes.
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label htmlFor="fullName" className="block text-xs font-semibold text-[#CBD5E1] mb-1.5">
                Full name
              </label>
              <div className="relative">
                <User className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="fullName"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Carter"
                  className="vt-input w-full pl-10 pr-3.5 py-2.5 text-sm"
                />
              </div>
            </div>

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
              <label htmlFor="password" className="block text-xs font-semibold text-[#CBD5E1] mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Create a strong password"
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
              <div className="mt-2 flex flex-wrap gap-3 text-[11px]">
                <span className={hasLen ? 'text-[#25E3A2]' : 'text-[#A2AFC0]'}>
                  ✓ At least 8 characters
                </span>
                <span className={hasNum ? 'text-[#25E3A2]' : 'text-[#A2AFC0]'}>
                  ✓ One number
                </span>
                <span className={hasSpec ? 'text-[#25E3A2]' : 'text-[#A2AFC0]'}>
                  ✓ One special character
                </span>
              </div>
            </div>

            <label className="flex items-start gap-2.5 text-xs text-[#A2AFC0] cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={agreed}
                onChange={(e) => setAgreed(e.target.checked)}
                className="mt-0.5 accent-[#25E3A2]"
              />
              <span>
                I agree to the{' '}
                <Link href="/terms" className="text-[#25E3A2] hover:underline">
                  Terms of Service
                </Link>{' '}
                and{' '}
                <Link href="/privacy" className="text-[#25E3A2] hover:underline">
                  Privacy Policy
                </Link>{' '}
                and understand uploaded code is analyzed read-only in memory and never executed.
              </span>
            </label>

            {error && (
              <div className="rounded-lg border border-[#FF6977]/40 bg-[#FF6977]/10 px-3.5 py-2.5 text-xs text-[#FF6977]">
                {error}
              </div>
            )}

            {notice && (
              <div className="rounded-lg border border-[#25E3A2]/40 bg-[#10382F]/50 px-3.5 py-2.5 text-xs text-[#D1FAE5]">
                {notice}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="vt-btn-primary w-full py-3 text-sm"
            >
              {submitting ? 'Creating account…' : 'Create account'}
            </button>
          </form>

          <p className="mt-6 text-center text-xs text-[#A2AFC0]">
            Already have an account?{' '}
            <Link href="/auth/login" className="text-[#25E3A2] font-semibold hover:underline">
              Sign in
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
