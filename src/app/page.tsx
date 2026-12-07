'use client';

import React from 'react';
import Link from 'next/link';
import {
  ArrowRight,
  CheckCircle2,
  Code2,
  Database,
  FileCheck2,
  Play,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';
import { ReadinessRing } from '@/components/ReadinessRing';
import { useAuth } from '@/components/AuthProvider';

const WORKFLOW_STEPS = [
  { num: '01', title: 'Build', desc: 'Generate code with Claude, Cursor, ChatGPT, or any AI tool.' },
  { num: '02', title: 'Verify', desc: 'Upload a ZIP, folder, or code snippet for bounded static analysis.' },
  { num: '03', title: 'Diagnose', desc: 'Inspect severity-ranked findings with redacted evidence & file lines.' },
  { num: '04', title: 'Correct', desc: 'Copy targeted AI correction prompts back into your coding agent.' },
  { num: '05', title: 'Re-verify', desc: 'Scan your revised project and compare before-and-after deltas.' },
  { num: '06', title: 'Record', desc: 'Export JSON evidence and a cryptographically signed scoped receipt.' },
];

const PLANS = [
  {
    name: 'Free',
    price: '$0',
    desc: 'For trying independent verification on local projects.',
    features: ['10 verifications / month', 'Bounded static security & code checks', 'Copyable AI correction prompts', 'JSON evidence export'],
    highlight: false,
  },
  {
    name: 'Builder',
    price: '$19',
    desc: 'For indie builders shipping AI-assisted apps.',
    features: ['100 verifications / month', 'Full static agent suite + Spec check', 'Project history & before/after diff', 'Scoped cryptographic receipts'],
    highlight: false,
  },
  {
    name: 'Pro',
    price: '$39',
    desc: 'For active developers and multi-project teams.',
    features: ['500 verifications / month', 'API keys, CLI & MCP integration', 'Audit logs & tenant isolation', 'Priority verification queue'],
    highlight: true,
  },
  {
    name: 'Business',
    price: '$249',
    desc: 'For organizations requiring custom policies.',
    features: ['5,000 verifications / month', 'Custom policy gates & retention', 'Isolated worker runtime (roadmap)', 'Dedicated security support'],
    highlight: false,
  },
];

export default function LandingPage() {
  const { user } = useAuth();

  return (
    <div className="min-h-screen vt-hero-glow text-[#EEF3FA]">
      {/* Top Navbar matching Reference 03 */}
      <header className="sticky top-0 z-30 border-b border-[#2D3B4D]/60 bg-[#0B111D]/80 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4">
          <Link href="/">
            <VeriTaskLogo size="sm" />
          </Link>

          <nav className="hidden md:flex items-center gap-8 text-sm font-medium text-[#A2AFC0]">
            <a href="#features" className="hover:text-white transition-colors">
              Features
            </a>
            <a href="#how-it-works" className="hover:text-white transition-colors">
              How it works
            </a>
            <a href="#pricing" className="hover:text-white transition-colors">
              Pricing
            </a>
          </nav>

          <div className="flex items-center gap-3">
            {user ? (
              <Link href="/dashboard" className="vt-btn-primary px-4 py-2 text-sm inline-flex items-center gap-1.5">
                <span>Open Workspace</span>
                <ArrowRight className="h-4 w-4" />
              </Link>
            ) : (
              <>
                <Link
                  href="/auth/login"
                  className="vt-btn-secondary px-4 py-2 text-sm font-semibold"
                >
                  Sign in
                </Link>
                <Link
                  href="/auth/signup"
                  className="vt-btn-primary px-4 py-2 text-sm"
                >
                  Get started free
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="mx-auto max-w-7xl px-5 pt-14 pb-20 lg:pt-20 lg:pb-24">
        <div className="grid lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-6 space-y-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#25E3A2]/35 bg-[#10382F]/60 px-3.5 py-1 text-xs font-semibold text-[#25E3A2]">
              <Sparkles className="h-3.5 w-3.5" />
              <span>Independent AI Work Verification · V1</span>
            </div>

            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.08] text-white">
              Build with AI.
              <br />
              Verify with <span className="text-[#25E3A2]">VeriTask.</span>
            </h1>

            <p className="text-lg sm:text-xl text-[#A2AFC0] leading-relaxed max-w-xl">
              Know what works. Know what&apos;s broken.
              <br />
              Know exactly how to fix it — with deterministic static evidence and paste-ready AI correction prompts.
            </p>

            <div className="flex flex-wrap items-center gap-3.5 pt-2">
              <Link
                href={user ? '/verify' : '/auth/signup'}
                className="vt-btn-primary px-6 py-3.5 text-sm sm:text-base inline-flex items-center gap-2"
              >
                <ShieldCheck className="h-5 w-5" />
                <span>Verify My Project</span>
                <ArrowRight className="h-4 w-4" />
              </Link>
              <a
                href="#how-it-works"
                className="vt-btn-secondary px-5 py-3.5 text-sm sm:text-base font-semibold inline-flex items-center gap-2"
              >
                <Play className="h-4 w-4 text-[#25E3A2]" />
                <span>See How It Works</span>
              </a>
            </div>

            <div className="flex flex-wrap gap-x-5 gap-y-2 pt-3 text-xs sm:text-sm text-[#A2AFC0]">
              {['Code Review', 'Security Scan', 'Design Check', 'Full Project Verification'].map(
                (item) => (
                  <span key={item} className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-4 w-4 text-[#25E3A2]" />
                    <span>{item}</span>
                  </span>
                )
              )}
            </div>
          </div>

          {/* Illustrative Laptop Preview Card (explicitly labeled as conceptual preview per DESIGN.md) */}
          <div className="lg:col-span-6">
            <div className="rounded-2xl border border-[#2D3B4D] bg-[#0E1725] shadow-2xl shadow-black/60 overflow-hidden">
              <div className="flex items-center justify-between border-b border-[#2D3B4D]/80 bg-[#0B111D] px-4 py-2.5">
                <div className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-[#FF6977]/70" />
                  <span className="h-2.5 w-2.5 rounded-full bg-[#F4D06B]/70" />
                  <span className="h-2.5 w-2.5 rounded-full bg-[#25E3A2]/70" />
                </div>
                <span className="text-[11px] font-mono text-[#A2AFC0]">
                  Illustrative Preview · Sample Report UI
                </span>
                <span className="rounded bg-[#10382F] px-2 py-0.5 text-[10px] font-semibold text-[#25E3A2]">
                  Preview
                </span>
              </div>

              <div className="grid grid-cols-12">
                <div className="hidden sm:block col-span-4 border-r border-[#2D3B4D]/60 p-4 space-y-2 bg-[#0C1422]">
                  <VeriTaskLogo size="sm" />
                  <div className="pt-3 space-y-1.5 text-xs">
                    {['Overview', 'Verify Project', 'Reports', 'Projects', 'Integrations', 'Settings'].map(
                      (tab, idx) => (
                        <div
                          key={tab}
                          className={`rounded-lg px-2.5 py-1.5 ${
                            idx === 0
                              ? 'bg-[#10382F] text-[#25E3A2] font-semibold'
                              : 'text-[#A2AFC0]'
                          }`}
                        >
                          {tab}
                        </div>
                      )
                    )}
                  </div>
                </div>

                <div className="col-span-12 sm:col-span-8 p-5 space-y-4">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <p className="text-xs text-[#A2AFC0]">Verification Result</p>
                      <h2 className="text-base font-bold text-white">Sample SaaS Application</h2>
                      <p className="text-[11px] text-[#A2AFC0]">Illustrative UI preview · v1.0.3</p>
                    </div>
                    <ReadinessRing score={92} size={74} label="SAMPLE" />
                  </div>

                  <div className="grid grid-cols-4 gap-2 text-center">
                    <div className="rounded-lg border border-[#FF6977]/35 bg-[#FF6977]/10 p-2">
                      <div className="text-sm font-bold text-[#FF6977]">0</div>
                      <div className="text-[10px] text-[#A2AFC0]">Critical</div>
                    </div>
                    <div className="rounded-lg border border-[#FFAD65]/35 bg-[#FFAD65]/10 p-2">
                      <div className="text-sm font-bold text-[#FFAD65]">2</div>
                      <div className="text-[10px] text-[#A2AFC0]">High</div>
                    </div>
                    <div className="rounded-lg border border-[#F4D06B]/35 bg-[#F4D06B]/10 p-2">
                      <div className="text-sm font-bold text-[#F4D06B]">3</div>
                      <div className="text-[10px] text-[#A2AFC0]">Medium</div>
                    </div>
                    <div className="rounded-lg border border-[#25E3A2]/35 bg-[#25E3A2]/10 p-2">
                      <div className="text-sm font-bold text-[#25E3A2]">41</div>
                      <div className="text-[10px] text-[#A2AFC0]">Passed</div>
                    </div>
                  </div>

                  <div className="space-y-2.5 pt-1">
                    {[
                      { label: 'Code Quality', pct: 96 },
                      { label: 'Security', pct: 90 },
                      { label: 'Database & API', pct: 94 },
                    ].map((bar) => (
                      <div key={bar.label} className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-[#EEF3FA]">{bar.label}</span>
                          <span className="font-mono text-[#25E3A2]">{bar.pct}%</span>
                        </div>
                        <div className="h-1.5 rounded-full bg-[#1C2A3E] overflow-hidden">
                          <div
                            className="h-full rounded-full bg-[#25E3A2]"
                            style={{ width: `${bar.pct}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section id="features" className="border-t border-[#2D3B4D]/60 bg-[#0D1522]/70 py-16">
        <div className="mx-auto max-w-7xl px-5">
          <div className="max-w-2xl mb-10">
            <p className="text-xs font-bold uppercase tracking-widest text-[#25E3A2]">
              Built for AI-Native Builders
            </p>
            <h2 className="mt-2 text-3xl font-bold text-white">
              Honest, deterministic verification — zero black-box guarantees
            </h2>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {[
              {
                icon: ShieldCheck,
                title: 'Zero Code Execution',
                desc: 'Bounded in-memory archive reading. Rejects path traversal, symlinks, encrypted entries, and archive bombs.',
              },
              {
                icon: Database,
                title: 'Security, RLS & API',
                desc: 'Detects exposed credentials, missing SQL Row-Level Security, unverified webhooks, SQLi, XSS, and eval/shell sinks.',
              },
              {
                icon: Wrench,
                title: 'Paste-Ready AI Prompts',
                desc: 'Every finding produces a structured, evidence-linked correction prompt ready for Claude Code, Cursor, or ChatGPT.',
              },
              {
                icon: FileCheck2,
                title: 'Scoped Signed Receipts',
                desc: 'Cryptographic SHA-256 evidence commitment over measured scope, manifest digest, and exact checks run.',
              },
            ].map((feat) => {
              const Icon = feat.icon;
              return (
                <div key={feat.title} className="vt-card p-5 space-y-3">
                  <div className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-[#10382F] text-[#25E3A2]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <h3 className="text-base font-bold text-white">{feat.title}</h3>
                  <p className="text-sm text-[#A2AFC0] leading-relaxed">{feat.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="border-t border-[#2D3B4D]/60 py-16">
        <div className="mx-auto max-w-7xl px-5">
          <div className="max-w-2xl mb-10">
            <p className="text-xs font-bold uppercase tracking-widest text-[#25E3A2]">
              The 6-Step Verification Loop
            </p>
            <h2 className="mt-2 text-3xl font-bold text-white">
              From AI-generated draft to verified release
            </h2>
          </div>
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
            {WORKFLOW_STEPS.map((s) => (
              <div key={s.num} className="vt-card p-5 flex gap-4">
                <span className="font-mono text-sm font-bold text-[#25E3A2] bg-[#10382F] h-9 w-9 rounded-lg flex items-center justify-center shrink-0">
                  {s.num}
                </span>
                <div>
                  <h3 className="text-base font-bold text-white">{s.title}</h3>
                  <p className="mt-1 text-sm text-[#A2AFC0] leading-relaxed">{s.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Pricing */}
      <section id="pricing" className="border-t border-[#2D3B4D]/60 bg-[#0D1522]/70 py-16">
        <div className="mx-auto max-w-7xl px-5">
          <div className="flex flex-wrap items-end justify-between gap-4 mb-10">
            <div>
              <p className="text-xs font-bold uppercase tracking-widest text-[#25E3A2]">
                Transparent Pricing (Test Mode)
              </p>
              <h2 className="mt-2 text-3xl font-bold text-white">
                Start free. Scale when you ship.
              </h2>
            </div>
            <p className="text-xs text-[#A2AFC0] max-w-sm">
              Local V1 runs in test/sandbox billing mode — no real charges are processed.
            </p>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {PLANS.map((plan) => (
              <div
                key={plan.name}
                className={`p-6 flex flex-col justify-between ${
                  plan.highlight ? 'vt-card-emerald' : 'vt-card'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between">
                    <h3 className="text-lg font-bold text-white">{plan.name}</h3>
                    {plan.highlight && (
                      <span className="rounded-full bg-[#25E3A2] px-2.5 py-0.5 text-[10px] font-bold text-[#06221B]">
                        Popular
                      </span>
                    )}
                  </div>
                  <div className="mt-3 flex items-baseline gap-1">
                    <span className="text-3xl font-extrabold text-white">{plan.price}</span>
                    <span className="text-xs text-[#A2AFC0]">/month</span>
                  </div>
                  <p className="mt-2 text-xs text-[#A2AFC0]">{plan.desc}</p>
                  <ul className="mt-5 space-y-2.5 text-sm text-[#EEF3FA]">
                    {plan.features.map((f) => (
                      <li key={f} className="flex items-start gap-2">
                        <CheckCircle2 className="h-4 w-4 text-[#25E3A2] shrink-0 mt-0.5" />
                        <span>{f}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <Link
                  href={user ? '/settings' : '/auth/signup'}
                  className={`mt-6 w-full py-2.5 text-center text-sm font-semibold block ${
                    plan.highlight ? 'vt-btn-primary' : 'vt-btn-secondary'
                  }`}
                >
                  Choose {plan.name}
                </Link>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-[#2D3B4D]/60 py-8">
        <div className="mx-auto max-w-7xl px-5 flex flex-wrap items-center justify-between gap-4 text-xs text-[#A2AFC0]">
          <div className="flex items-center gap-3">
            <Code2 className="h-4 w-4 text-[#25E3A2]" />
            <span>VeriTask AI · Independent Project Verification · Local V1</span>
          </div>
          <div className="flex items-center gap-4">
            <Link href="/terms" className="hover:text-white">
              Terms
            </Link>
            <Link href="/privacy" className="hover:text-white">
              Privacy
            </Link>
            <span>
              Static verification provides deterministic evidence for measured checks — never a universal bug-free guarantee.
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
