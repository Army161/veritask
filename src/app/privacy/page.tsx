import React from 'react';
import Link from 'next/link';
import { VeriTaskLogo } from '@/components/VeriTaskLogo';

export default function PrivacyPage() {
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
        <h1 className="text-3xl font-bold text-white">Privacy Policy</h1>
        <p className="text-xs text-[#A2AFC0]">Effective Date: December 2026 · VeriTask AI</p>

        <div className="vt-card p-6 space-y-5 text-sm text-[#CBD5E1] leading-relaxed">
          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">1. Data Handling &amp; Secret Redaction</h2>
            <p>
              Uploaded project source archives and pasted code are processed strictly in memory for the duration of a verification run. Raw source file contents are not persisted, and matched credential/secret patterns are redacted before findings are stored or rendered.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">2. Ephemeral Tokens &amp; Hashed Credentials</h2>
            <p>
              Passwords are stored using salted <code className="font-mono text-[#25E3A2]">scrypt</code> hashes, and API keys are persisted exclusively as SHA-256 hashes (shown once upon creation). Optional GitHub tokens and preview bypass headers are used solely in memory for the requested scan and are never logged or saved.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">3. Tenant Isolation &amp; Explicit Deletion</h2>
            <p>
              Projects, verification reports, API keys, and audit logs are strictly scoped to your account ID. You can permanently delete individual runs, entire projects, or your entire account and all associated data at any time from Settings.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-bold text-white">4. No Model Training</h2>
            <p>
              Your uploaded source code, project specifications, and verification reports are never used to train AI models.
            </p>
          </section>
        </div>

        <div className="flex gap-4 text-xs">
          <Link href="/terms" className="text-[#25E3A2] hover:underline">
            Terms of Service
          </Link>
          <Link href="/" className="text-[#A2AFC0] hover:text-white">
            Back to Home
          </Link>
        </div>
      </main>
    </div>
  );
}
