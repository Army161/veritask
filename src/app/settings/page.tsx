'use client';

import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  CheckCircle2,
  Crown,
  ScrollText,
  ShieldAlert,
  Trash2,
  User as UserIcon,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { useAuth } from '@/components/AuthProvider';
import type { AuditLogEntry } from '@/lib/types';

export default function SettingsPage() {
  const router = useRouter();
  const { user, refreshUser } = useAuth();
  const [fullName, setFullName] = useState(user?.fullName || '');
  const [plan, setPlan] = useState<'Free' | 'Builder' | 'Pro' | 'Business'>(
    user?.plan || 'Pro'
  );
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [confirmAccountDelete, setConfirmAccountDelete] = useState(false);
  const [savedMsg, setSavedMsg] = useState('');

  useEffect(() => {
    if (user) {
      setFullName(user.fullName);
      setPlan(user.plan);
    }
  }, [user]);

  useEffect(() => {
    async function loadLogs() {
      const res = await fetch('/api/audit', { cache: 'no-store' });
      if (res.ok) {
        const data = (await res.json()) as { logs: AuditLogEntry[] };
        setLogs(data.logs);
      }
    }
    if (user) void loadLogs();
  }, [user]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch('/api/auth/me', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fullName, plan }),
    });
    if (res.ok) {
      await refreshUser();
      setSavedMsg('Workspace settings saved.');
      setTimeout(() => setSavedMsg(''), 2500);
    }
  }

  async function handleDeleteAccount() {
    const res = await fetch('/api/auth/me', { method: 'DELETE' });
    if (res.ok) {
      await refreshUser();
      router.push('/');
    }
  }

  return (
    <AppShell>
      <div className="space-y-6 max-w-4xl">
        <div>
          <h1 className="text-2xl font-bold text-white">Settings, Billing &amp; Audit Log</h1>
          <p className="text-xs text-[#A2AFC0]">
            Manage your profile, test-mode plan quota, audit trail, and explicit data deletion.
          </p>
        </div>

        {/* Profile & Plan */}
        <form onSubmit={handleSave} className="vt-card p-6 space-y-5">
          <div className="flex items-center gap-2 font-bold text-sm text-white">
            <UserIcon className="h-4 w-4 text-[#25E3A2]" />
            <span>Account &amp; Plan (Test Mode)</span>
          </div>

          <div className="grid sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-[#A2AFC0] mb-1">Full name</label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="vt-input w-full px-3.5 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs text-[#A2AFC0] mb-1">Email</label>
              <input
                type="email"
                disabled
                value={user?.email || ''}
                className="vt-input w-full px-3.5 py-2 text-sm opacity-60"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-[#A2AFC0] mb-2">
              Subscription Tier (Local Test Mode — No Real Charges)
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {(['Free', 'Builder', 'Pro', 'Business'] as const).map((tier) => (
                <button
                  key={tier}
                  type="button"
                  onClick={() => setPlan(tier)}
                  className={`rounded-xl border p-3 text-left text-xs transition-colors ${
                    plan === tier
                      ? 'border-[#25E3A2] bg-[#10382F]/60 text-white'
                      : 'border-[#2D3B4D] bg-[#0D1522] text-[#A2AFC0]'
                  }`}
                >
                  <div className="font-bold flex items-center gap-1.5">
                    <Crown className="h-3.5 w-3.5 text-[#F4D06B]" />
                    {tier}
                  </div>
                  <div className="text-[11px] mt-1">
                    {tier === 'Free'
                      ? '10 / mo'
                      : tier === 'Builder'
                        ? '100 / mo'
                        : tier === 'Pro'
                          ? '500 / mo'
                          : '5,000 / mo'}
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button type="submit" className="vt-btn-primary px-5 py-2 text-xs">
              Save Changes
            </button>
            {savedMsg && (
              <span className="text-xs text-[#25E3A2] inline-flex items-center gap-1">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {savedMsg}
              </span>
            )}
          </div>
        </form>

        {/* Audit Log */}
        <div className="vt-card p-6 space-y-3">
          <div className="flex items-center gap-2 font-bold text-sm text-white">
            <ScrollText className="h-4 w-4 text-[#25E3A2]" />
            <span>Tenant Audit Log ({logs.length})</span>
          </div>
          <div className="max-h-64 overflow-y-auto divide-y divide-[#2D3B4D]/50 text-xs">
            {logs.length === 0 ? (
              <p className="text-[#A2AFC0] py-4">No audit events recorded yet.</p>
            ) : (
              logs.map((l) => (
                <div key={l.id} className="py-2.5 flex flex-wrap justify-between gap-2">
                  <div>
                    <span className="font-mono text-[#25E3A2] mr-2">{l.action}</span>
                    <span className="text-[#CBD5E1]">{l.detail}</span>
                  </div>
                  <span className="text-[11px] font-mono text-[#A2AFC0]">
                    {new Date(l.createdAt).toLocaleString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Danger Zone: Explicit Account & Tenant Data Deletion */}
        <div className="rounded-2xl border border-[#FF6977]/40 bg-[#FF6977]/8 p-6 space-y-3">
          <div className="flex items-center gap-2 font-bold text-sm text-[#FF6977]">
            <ShieldAlert className="h-4 w-4" />
            <span>Data Retention &amp; Account Deletion</span>
          </div>
          <p className="text-xs text-[#CBD5E1]">
            Permanently remove your account and every associated project, verification run, signed receipt, API key, and audit log from local storage.
          </p>
          {confirmAccountDelete ? (
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={handleDeleteAccount}
                className="rounded-lg bg-[#FF6977] px-4 py-2 text-xs font-bold text-[#0B111D] inline-flex items-center gap-1.5"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Confirm Permanent Account Deletion</span>
              </button>
              <button
                type="button"
                onClick={() => setConfirmAccountDelete(false)}
                className="vt-btn-secondary px-4 py-2 text-xs font-semibold"
              >
                Cancel
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmAccountDelete(true)}
              className="rounded-lg border border-[#FF6977] bg-[#FF6977]/15 px-4 py-2 text-xs font-bold text-[#FF6977] hover:bg-[#FF6977]/25 inline-flex items-center gap-1.5"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Delete Account &amp; All Data</span>
            </button>
          )}
        </div>
      </div>
    </AppShell>
  );
}
