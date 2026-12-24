'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { CheckCircle2, KeyRound, Mail } from 'lucide-react';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';

export default function RecoveryPage() {
  const [step, setStep] = useState<'request' | 'reset' | 'done'>('request');
  const [email, setEmail] = useState('');
  const [token, setToken] = useState('');
  const [devTokenHint, setDevTokenHint] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);

  async function requestReset(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/recovery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'request', email }),
      });
      const data = (await res.json()) as {
        localDevToken?: string | null;
        available?: boolean;
        note?: string;
        error?: string;
      };
      if (!res.ok) {
        setError(data.error || 'Could not start recovery.');
        return;
      }
      if (data.available === false) {
        setNotice(data.note || 'Password recovery is not available yet.');
        return;
      }
      if (data.localDevToken) {
        setDevTokenHint(data.localDevToken);
        setToken(data.localDevToken);
      }
      setStep('reset');
    } finally {
      setBusy(false);
    }
  }

  async function completeReset(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/recovery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'reset', token, newPassword }),
      });
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setError(data.error || 'Password reset failed.');
        return;
      }
      setStep('done');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen vt-hero-glow flex items-center justify-center p-4">
      <div className="vt-card w-full max-w-md p-8">
        <div className="flex justify-center mb-6">
          <Link href="/">
            <VeriTaskLogo size="sm" />
          </Link>
        </div>

        <h1 className="text-xl font-bold text-white text-center">Account recovery</h1>
        <p className="mt-1.5 text-xs text-[#A2AFC0] text-center">
          Reset your local VeriTask workspace password.
        </p>

        {step === 'request' && (
          <form onSubmit={requestReset} className="mt-6 space-y-4">
            <div>
              <label htmlFor="email" className="block text-xs font-semibold text-[#CBD5E1] mb-1.5">
                Account email
              </label>
              <div className="relative">
                <Mail className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="vt-input w-full pl-10 pr-3.5 py-2.5 text-sm"
                  placeholder="alex@example.com"
                />
              </div>
            </div>
            {error && <p className="text-xs text-[#FF6977]">{error}</p>}
            {notice && (
              <p role="status" className="text-xs text-[#CBD5E1]">
                {notice}
              </p>
            )}
            <button type="submit" disabled={busy} className="vt-btn-primary w-full py-2.5 text-sm">
              Request password reset
            </button>
          </form>
        )}

        {step === 'reset' && (
          <form onSubmit={completeReset} className="mt-6 space-y-4">
            {devTokenHint && (
              <div className="rounded-lg border border-[#25E3A2]/35 bg-[#10382F]/50 p-3 text-xs text-[#CBD5E1]">
                Local dev mode (no SMTP): token generated{' '}
                <code className="font-mono text-[#25E3A2] break-all">{devTokenHint}</code>
              </div>
            )}
            <div>
              <label className="block text-xs font-semibold text-[#CBD5E1] mb-1.5">
                Recovery token
              </label>
              <div className="relative">
                <KeyRound className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  required
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  className="vt-input w-full pl-10 pr-3.5 py-2.5 text-xs font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-semibold text-[#CBD5E1] mb-1.5">
                New password (8+ chars, 1 number, 1 special)
              </label>
              <input
                type="password"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="vt-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>
            {error && <p className="text-xs text-[#FF6977]">{error}</p>}
            <button type="submit" disabled={busy} className="vt-btn-primary w-full py-2.5 text-sm">
              Reset password
            </button>
          </form>
        )}

        {step === 'done' && (
          <div className="mt-6 text-center space-y-4">
            <CheckCircle2 className="h-10 w-10 text-[#25E3A2] mx-auto" />
            <p className="text-sm text-white">Your password has been updated.</p>
            <Link href="/auth/login" className="vt-btn-primary inline-block px-6 py-2.5 text-sm">
              Return to Sign in
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}
