'use client';

import React, { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import {
  AlertTriangle,
  ArrowRight,
  Award,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { ReadinessRing } from '@/components/ReadinessRing';
import { SeverityBadge } from '@/components/SeverityBadge';
import type { ComparisonResult } from '@/lib/types';

function ProjectCompareContent() {
  const params = useParams<{ id: string }>();
  const [comparison, setComparison] = useState<ComparisonResult | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 2400);
  };

  useEffect(() => {
    async function load() {
      try {
        const res = await fetch(`/api/compare?projectId=${params.id}`, {
          cache: 'no-store',
        });
        const data = (await res.json()) as {
          comparison?: ComparisonResult;
          error?: string;
        };
        if (!res.ok || !data.comparison) {
          setError(data.error || 'Could not load comparison.');
          return;
        }
        setComparison(data.comparison);
      } finally {
        setLoading(false);
      }
    }
    void load();
  }, [params.id]);

  function downloadJson(filename: string, payload: unknown) {
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${filename}`);
  }

  if (loading) {
    return (
      <AppShell>
        <div className="p-12 text-center text-sm text-[#A2AFC0]">
          Computing before/after verification comparison…
        </div>
      </AppShell>
    );
  }

  if (!comparison) {
    return (
      <AppShell>
        <div className="vt-card p-10 text-center space-y-3">
          <h1 className="text-xl font-bold text-white">Comparison unavailable</h1>
          <p className="text-xs text-[#A2AFC0]">{error}</p>
          <Link href="/verify" className="vt-btn-primary inline-block px-5 py-2.5 text-sm">
            Run a Re-Verification
          </Link>
        </div>
      </AppShell>
    );
  }

  const { before, after } = comparison;

  return (
    <AppShell
      breadcrumb={
        <div className="flex items-center gap-1.5">
          <Link href="/projects" className="hover:text-white">
            Projects
          </Link>
          <span>&rsaquo;</span>
          <span className="text-white font-semibold">{comparison.projectName}</span>
          <span>&rsaquo;</span>
          <span>Re-Verification Comparison</span>
        </div>
      }
    >
      {toast && (
        <div className="fixed top-5 right-5 z-50 rounded-xl border border-[#25E3A2] bg-[#0F2A24] px-4 py-3 text-xs font-semibold text-white shadow-xl flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-[#25E3A2]" />
          <span>{toast}</span>
        </div>
      )}

      <div className="space-y-6">
        {/* Header matching Reference 08 */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-bold text-white">{comparison.projectName}</h1>
              <span className="rounded-full border border-[#25E3A2]/40 bg-[#10382F] px-3 py-0.5 text-xs font-semibold text-[#25E3A2]">
                Re-Verification Complete
              </span>
            </div>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              Comparing {before.projectVersion} ({before.inputMethod}) → {after.projectVersion} ({after.inputMethod})
            </p>
          </div>
          <Link
            href={`/runs/${after.id}`}
            className="vt-btn-secondary px-4 py-2 text-xs font-semibold"
          >
            View Latest Full Report →
          </Link>
        </div>

        {/* Before vs After + Recommendation Card (Reference 08 top strip) */}
        <div className="grid lg:grid-cols-12 gap-5">
          <div className="lg:col-span-8 vt-card p-5 grid sm:grid-cols-11 gap-4 items-center">
            {/* Before */}
            <div className="sm:col-span-5 space-y-3">
              <div>
                <div className="text-xs font-bold text-white">
                  Initial Verification (Before)
                </div>
                <div className="text-[11px] text-[#A2AFC0]">
                  {new Date(before.createdAt).toLocaleString()}
                </div>
              </div>
              <div className="flex items-center gap-4">
                <ReadinessRing
                  score={before.readinessScore}
                  hasCritical={before.criticalCount > 0}
                  size={88}
                />
                <div className="space-y-1 text-xs">
                  <div className="text-[#FF6977] font-mono">{before.criticalCount} Critical</div>
                  <div className="text-[#FFAD65] font-mono">{before.highCount} High</div>
                  <div className="text-[#F4D06B] font-mono">{before.mediumCount} Medium</div>
                  <div className="text-[#B2BFCD] font-mono">{before.lowCount} Low</div>
                  <div className="text-[#25E3A2] font-mono">{before.checksPassed} Passed</div>
                </div>
              </div>
            </div>

            <div className="sm:col-span-1 flex justify-center">
              <ArrowRight className="h-6 w-6 text-[#25E3A2]" />
            </div>

            {/* After */}
            <div className="sm:col-span-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-white">
                    Re-Verification (After)
                  </div>
                  <div className="text-[11px] text-[#A2AFC0]">
                    {new Date(after.createdAt).toLocaleString()}
                  </div>
                </div>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                    comparison.scoreDelta >= 0
                      ? 'bg-[#25E3A2]/20 text-[#25E3A2]'
                      : 'bg-[#FF6977]/20 text-[#FF6977]'
                  }`}
                >
                  {comparison.scoreDelta >= 0 ? `+${comparison.scoreDelta}` : comparison.scoreDelta} pts
                </span>
              </div>
              <div className="flex items-center gap-4">
                <ReadinessRing
                  score={after.readinessScore}
                  hasCritical={after.criticalCount > 0}
                  size={88}
                />
                <div className="space-y-1 text-xs">
                  <div className="text-[#FF6977] font-mono">{after.criticalCount} Critical</div>
                  <div className="text-[#FFAD65] font-mono">{after.highCount} High</div>
                  <div className="text-[#F4D06B] font-mono">{after.mediumCount} Medium</div>
                  <div className="text-[#B2BFCD] font-mono">{after.lowCount} Low</div>
                  <div className="text-[#25E3A2] font-mono">{after.checksPassed} Passed</div>
                </div>
              </div>
            </div>
          </div>

          {/* Right Status Banner */}
          <div
            className={`lg:col-span-4 rounded-2xl p-5 border flex flex-col justify-center space-y-2 ${
              after.criticalCount > 0
                ? 'border-[#FF6977]/50 bg-[#FF6977]/10'
                : 'vt-card-emerald'
            }`}
          >
            <div className="flex items-center gap-2.5">
              {after.criticalCount > 0 ? (
                <ShieldAlert className="h-6 w-6 text-[#FF6977]" />
              ) : (
                <ShieldCheck className="h-6 w-6 text-[#25E3A2]" />
              )}
              <h2 className="text-base font-bold text-white">
                {after.criticalCount > 0
                  ? 'Critical issues remain'
                  : after.findings.length > 0
                    ? 'Improved — review remaining items'
                    : 'Static checks clear after fixes'}
              </h2>
            </div>
            <p className="text-xs text-[#CBD5E1] leading-relaxed">
              {comparison.resolvedFindings.length} previous pattern match(es) no longer observed,{' '}
              {comparison.persistentFindings.length} persistent, and{' '}
              {comparison.newFindings.length} newly detected. Confirm code changes manually before deployment.
            </p>
          </div>
        </div>

        {/* 6-Step Verification Timeline (Reference 08) */}
        <div className="vt-card p-5">
          <div className="text-xs font-bold text-white mb-4">Verification Timeline</div>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
            {[
              { n: '1. BUILD', sub: 'Project prepared' },
              { n: '2. VERIFY', sub: new Date(before.createdAt).toLocaleTimeString() },
              { n: '3. DIAGNOSE', sub: `${before.findings.length} initial findings` },
              { n: '4. CORRECT', sub: `${comparison.resolvedFindings.length} resolved` },
              { n: '5. REVERIFY', sub: new Date(after.createdAt).toLocaleTimeString() },
              { n: '6. RECORD', sub: `Receipt ${after.receipt.receiptId}` },
            ].map((step) => (
              <div
                key={step.n}
                className="rounded-xl border border-[#25E3A2]/30 bg-[#0D1522] p-3 text-center space-y-1"
              >
                <CheckCircle2 className="h-4 w-4 text-[#25E3A2] mx-auto" />
                <div className="font-bold text-white text-[11px]">{step.n}</div>
                <div className="text-[10px] text-[#A2AFC0] truncate">{step.sub}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Evidence Grid + Verification Receipt (Reference 08 bottom) */}
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 space-y-4">
            <div className="vt-card p-5 space-y-3">
              <h3 className="text-sm font-bold text-[#25E3A2]">
                Resolved Findings ({comparison.resolvedFindings.length})
              </h3>
              {comparison.resolvedFindings.length === 0 ? (
                <p className="text-xs text-[#A2AFC0]">No previous findings resolved in this comparison.</p>
              ) : (
                <div className="space-y-2">
                  {comparison.resolvedFindings.map((f) => (
                    <div
                      key={f.id}
                      className="rounded-lg border border-[#25E3A2]/25 bg-[#0D1522] p-3 flex items-center justify-between gap-2 text-xs"
                    >
                      <div>
                        <div className="font-semibold text-white">{f.title}</div>
                        <div className="font-mono text-[11px] text-[#A2AFC0]">{f.path}</div>
                      </div>
                      <SeverityBadge severity="passed" compact />
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="vt-card p-5 space-y-3">
              <h3 className="text-sm font-bold text-[#F4D06B] flex items-center gap-2">
                <AlertTriangle className="h-4 w-4" />
                <span>
                  Unresolved &amp; New Risks (
                  {comparison.persistentFindings.length + comparison.newFindings.length})
                </span>
              </h3>
              {comparison.persistentFindings.length + comparison.newFindings.length === 0 ? (
                <p className="text-xs text-[#25E3A2]">
                  Zero unresolved static pattern matches remain in the latest scan.
                </p>
              ) : (
                <div className="space-y-2">
                  {[...comparison.newFindings, ...comparison.persistentFindings].map((f) => (
                    <div
                      key={f.id}
                      className="rounded-lg border border-[#2D3B4D] bg-[#0D1522] p-3 flex items-center justify-between gap-2 text-xs"
                    >
                      <div>
                        <div className="font-semibold text-white">{f.title}</div>
                        <div className="font-mono text-[11px] text-[#A2AFC0]">{f.path}</div>
                      </div>
                      <SeverityBadge severity={f.severity} compact />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right: Signed Verification Receipt Card */}
          <div className="lg:col-span-5 vt-card-emerald p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Award className="h-5 w-5 text-[#25E3A2]" />
                <div>
                  <h3 className="text-sm font-bold text-white">
                    VeriTask Verification Receipt
                  </h3>
                  <p className="text-[11px] text-[#A2AFC0]">
                    Independent Project Verification Record
                  </p>
                </div>
              </div>
              <span className="rounded-full bg-[#25E3A2]/20 px-2.5 py-0.5 text-[10px] font-bold text-[#25E3A2]">
                Signed
              </span>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex justify-between">
                <span className="text-[#A2AFC0]">Project</span>
                <span className="font-semibold text-white">{after.receipt.projectName}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#A2AFC0]">Version</span>
                <span className="font-mono text-white">{after.receipt.projectVersion}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#A2AFC0]">Checks Performed</span>
                <span className="font-mono text-white">{after.receipt.checksPerformed}</span>
              </div>
              <div className="pt-1">
                <div className="text-[#A2AFC0] mb-1">Evidence Commitment</div>
                <div className="flex items-center gap-2 rounded-lg bg-[#0B111D] border border-[#2D3B4D] p-2 font-mono text-[10px] text-[#25E3A2] break-all">
                  <span className="flex-1">{after.receipt.evidenceCommitment}</span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(after.receipt.evidenceCommitment);
                      showToast('Evidence commitment copied');
                    }}
                    className="p-1 text-[#A2AFC0] hover:text-white"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>

            <p className="text-[11px] text-[#A2AFC0] leading-relaxed border-t border-[#25E3A2]/20 pt-3">
              {after.receipt.disclaimer}
            </p>
          </div>
        </div>

        {/* Bottom Action Bar (Reference 08) */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#2D3B4D]/70">
          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() =>
                downloadJson(`veritask-comparison-${comparison.projectName}.json`, comparison)
              }
              className="vt-btn-secondary px-4 py-2.5 text-xs font-semibold inline-flex items-center gap-2"
            >
              <FileJson className="h-4 w-4 text-[#25E3A2]" />
              <span>Export JSON Comparison</span>
            </button>
            <Link
              href={`/verify?project=${encodeURIComponent(comparison.projectName)}`}
              className="vt-btn-secondary px-4 py-2.5 text-xs font-semibold inline-flex items-center gap-2"
            >
              <RefreshCw className="h-4 w-4" />
              <span>Run verification again</span>
            </Link>
          </div>

          <button
            type="button"
            onClick={() =>
              downloadJson(
                `veritask-receipt-${after.receipt.receiptId}.json`,
                after.receipt
              )
            }
            className="vt-btn-primary px-5 py-2.5 text-xs inline-flex items-center gap-2"
          >
            <Download className="h-4 w-4" />
            <span>Download Signed Verification Receipt</span>
          </button>
        </div>
      </div>
    </AppShell>
  );
}

export default function ProjectComparePage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#0B111D]" />}>
      <ProjectCompareContent />
    </Suspense>
  );
}
