'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  CloudUpload,
  Code2,
  Database,
  Gauge,
  Layout,
  Network,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';
import { useAuth } from '@/components/AuthProvider';

const GOALS = [
  { id: 'Code', title: 'Code', desc: 'Review code quality, logic, and best practices', icon: Code2 },
  { id: 'Security', title: 'Security', desc: 'Find vulnerabilities, exposed data, and risks', icon: Shield },
  { id: 'Design', title: 'Design', desc: 'Check UI/UX, consistency, and accessibility', icon: Layout },
  { id: 'Functionality', title: 'Functionality', desc: 'Track feature coverage and test readiness', icon: CheckCircle2 },
  { id: 'Database', title: 'Database', desc: 'Validate schema, RLS permissions, and integrity', icon: Database },
  { id: 'API', title: 'API', desc: 'Check endpoints, webhook auth, and CORS', icon: Network },
  { id: 'Performance', title: 'Performance', desc: 'Prepare for runtime speed & Web Vitals checks', icon: Gauge },
  { id: 'Deployment', title: 'Deployment', desc: 'Check lockfiles, debug flags, and build config', icon: CloudUpload },
];

export default function OnboardingPage() {
  const router = useRouter();
  const { user, refreshUser } = useAuth();
  const [selected, setSelected] = useState<string[]>(['Code', 'Security', 'Database']);
  const [step, setStep] = useState<1 | 2>(1);
  const [saving, setSaving] = useState(false);

  function toggleGoal(id: string) {
    setSelected((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  }

  async function finish(goTo: string) {
    setSaving(true);
    try {
      await fetch('/api/auth/me', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          onboardingComplete: true,
          verificationGoals: selected,
        }),
      });
      await refreshUser();
      router.push(goTo);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="min-h-screen vt-hero-glow flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-4xl rounded-2xl border border-[#2D3B4D] bg-[#0E1725]/95 p-6 sm:p-10 shadow-2xl">
        {/* Top bar + Stepper matching Reference 03 bottom-right */}
        <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-[#2D3B4D]/70">
          <VeriTaskLogo size="sm" />
          <div className="flex items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 text-[#25E3A2] font-semibold">
              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#25E3A2] text-[#06221B] font-bold">
                1
              </span>
              Verification Goal
            </span>
            <span className="h-px w-8 bg-[#2D3B4D]" />
            <span
              className={`inline-flex items-center gap-1.5 font-semibold ${
                step === 2 ? 'text-[#25E3A2]' : 'text-[#A2AFC0]'
              }`}
            >
              <span
                className={`flex h-6 w-6 items-center justify-center rounded-full font-bold ${
                  step === 2
                    ? 'bg-[#25E3A2] text-[#06221B]'
                    : 'bg-[#1D2B3E] text-[#A2AFC0]'
                }`}
              >
                2
              </span>
              Safety & Consent
            </span>
            <span className="h-px w-8 bg-[#2D3B4D]" />
            <span className="inline-flex items-center gap-1.5 text-[#A2AFC0]">
              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#1D2B3E] text-[#A2AFC0] font-bold">
                3
              </span>
              Verify Project
            </span>
          </div>
        </div>

        {step === 1 ? (
          <div className="mt-7">
            <h1 className="text-2xl sm:text-3xl font-bold text-white">
              Welcome to VeriTask{user ? `, ${user.fullName.split(' ')[0]}` : ''}!
            </h1>
            <p className="mt-1.5 text-sm text-[#A2AFC0]">
              Let&apos;s get you set up. What do you want to verify? Choose one or more areas — you can change this per scan.
            </p>

            <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
              {GOALS.map((g) => {
                const Icon = g.icon;
                const active = selected.includes(g.id);
                return (
                  <button
                    key={g.id}
                    type="button"
                    onClick={() => toggleGoal(g.id)}
                    className={`text-left rounded-xl p-4 border transition-all ${
                      active
                        ? 'bg-[#10382F]/60 border-[#25E3A2] shadow-[0_0_16px_rgba(37,227,162,0.12)]'
                        : 'bg-[#131E2D] border-[#2D3B4D] hover:border-[#415773]'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-3">
                      <Icon className={`h-5 w-5 ${active ? 'text-[#25E3A2]' : 'text-[#A2AFC0]'}`} />
                      <span
                        className={`flex h-5 w-5 items-center justify-center rounded border ${
                          active
                            ? 'bg-[#25E3A2] border-[#25E3A2] text-[#06221B]'
                            : 'border-[#415773]'
                        }`}
                      >
                        {active && <Check className="h-3.5 w-3.5 stroke-[3]" />}
                      </span>
                    </div>
                    <h2 className="text-sm font-bold text-white">{g.title}</h2>
                    <p className="mt-1 text-xs text-[#A2AFC0] leading-relaxed">{g.desc}</p>
                  </button>
                );
              })}
            </div>

            <div className="mt-8 flex items-center justify-between">
              <button
                type="button"
                onClick={() => finish('/dashboard')}
                className="text-sm text-[#A2AFC0] hover:text-white"
              >
                Skip for now
              </button>
              <button
                type="button"
                onClick={() => setStep(2)}
                className="vt-btn-primary px-6 py-2.5 text-sm inline-flex items-center gap-2"
              >
                <span>Continue</span>
                <ArrowRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        ) : (
          <div className="mt-7 space-y-6">
            <div>
              <h1 className="text-2xl font-bold text-white">Safety & Verification Boundaries</h1>
              <p className="mt-1.5 text-sm text-[#A2AFC0]">
                Before your first scan, review how VeriTask handles your project files.
              </p>
            </div>

            <div className="vt-card-emerald p-5 space-y-3 text-sm text-[#CBD5E1]">
              <div className="flex items-center gap-2 font-bold text-[#25E3A2]">
                <ShieldCheck className="h-5 w-5" />
                <span>Read-Only, Zero-Execution Static Analysis</span>
              </div>
              <ul className="space-y-2 text-xs sm:text-sm list-disc pl-5 text-[#CBD5E1]">
                <li>Uploaded ZIP archives and files are inspected in memory only — never extracted to disk and never executed.</li>
                <li>Findings redact raw matched source text so secrets are not echoed back into reports.</li>
                <li>Modules requiring a disposable dynamic worker (Playwright browser tests & Lighthouse) are explicitly marked <code className="font-mono text-[#25E3A2]">not_run</code> rather than simulated.</li>
                <li>VeriTask never modifies your project files directly; you review and apply correction prompts in your preferred coding agent.</li>
              </ul>
            </div>

            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="vt-btn-secondary px-4 py-2.5 text-sm"
              >
                Back
              </button>
              <div className="flex gap-3">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => finish('/dashboard')}
                  className="vt-btn-secondary px-5 py-2.5 text-sm font-semibold"
                >
                  Go to Dashboard
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => finish('/verify')}
                  className="vt-btn-primary px-6 py-2.5 text-sm inline-flex items-center gap-2"
                >
                  <span>Start First Verification</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
