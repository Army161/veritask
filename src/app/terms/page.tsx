import React from 'react';
import Link from 'next/link';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';

export default function TermsPage() {
  return (
    <div className="min-h-screen vt-hero-glow text-[#EEF3FA]">
      <header className="border-b border-[#2D3B4D]/60 bg-[#0B111D]/80 backdrop-blur-md">
        <div className="mx-auto flex max-w-4xl items-center justify-between px-5 py-4">
          <Link href="/">
            <VeriTaskLogo size="sm" />
          </Link>
          <Link href="/dashboard" className="vt-btn-secondary px-4 py-2 text-xs font-semibold">
            Open Workspace
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-5 py-12 space-y-6">
        <h1 className="text-3xl font-bold text-white">Terms of Service</h1>
        <p className="text-xs text-[#A2AFC0]">Effective Date: December 2026 · VeriTask AI</p>

        <div className="vt-card p-6 space-y-5 text-sm text-[#CBD5E1] leading-relaxed">
          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">1. Scope of Verification</h2>
            <p>
              VeriTask AI provides independent, deterministic static analysis and SSRF-protected live HTTP/DOM checks for software projects you are authorized to verify. Verification reports, readiness scores, and cryptographically signed scoped receipts reflect only the specific checks executed at scan time and do not constitute a warranty or guarantee that an application is bug-free or universally secure.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">2. Authorized Targets Only</h2>
            <p>
              You represent that you own or hold explicit written authorization to scan any uploaded archive, GitHub repository, preview environment, or live website URL submitted to VeriTask AI.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">3. Safe Read-Only Analysis</h2>
            <p>
              Uploaded ZIP archives and source files are inspected in memory only, never extracted to disk, and never executed. VeriTask never directly modifies your source code; remediation prompts are provided for you to review and apply in your own development environment.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">4. Billing &amp; Test Mode</h2>
            <p>
              Subscription tiers shown during V1 operate in test/sandbox mode with no live financial charges processed until production billing is enabled.
            </p>
          </section>
        </div>

        <div className="flex gap-4 text-xs">
          <Link href="/privacy" className="text-[#25E3A2] hover:underline">
            Privacy Policy
          </Link>
          <Link href="/" className="text-[#A2AFC0] hover:text-white">
            Back to Home
          </Link>
        </div>
      </main>
    </div>
  );
}
