'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import {
  AlertTriangle,
  Award,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileCode2,
  FileJson,
  GitCompareArrows,
  Info,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { ReadinessRing } from '@/components/ReadinessRing';
import { SeverityBadge } from '@/components/SeverityBadge';
import type { Finding, FindingConfidence, Severity, VerificationRun } from '@/lib/types';

type TabKey = 'findings' | 'correction' | 'pipeline' | 'receipt';

function RunReportContent() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const [run, setRun] = useState<VerificationRun | null>(null);
  const [projectRunCount, setProjectRunCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<TabKey>('findings');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 2600);
  };

  const loadRun = useCallback(async () => {
    try {
      const res = await fetch(`/api/runs/${params.id}`, { cache: 'no-store' });
      if (!res.ok) {
        setRun(null);
        return;
      }
      const data = (await res.json()) as { run: VerificationRun };
      setRun(data.run);
      if (data.run.findings.length > 0) {
        setExpandedId((prev) => prev ?? data.run.findings[0].id);
        setSelectedFindingId((prev) => prev ?? data.run.findings[0].id);
      }
      const listRes = await fetch(`/api/runs?projectId=${data.run.projectId}`, {
        cache: 'no-store',
      });
      if (listRes.ok) {
        const listData = (await listRes.json()) as { runs: VerificationRun[] };
        setProjectRunCount(listData.runs.length);
      }
    } finally {
      setLoading(false);
    }
  }, [params.id]);

  useEffect(() => {
    void loadRun();
  }, [loadRun]);

  async function copyText(text: string, label = 'Copied to clipboard') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch {
      showToast('Clipboard unavailable — select and copy text manually.');
    }
  }

  async function updateFinding(
    findingId: string,
    patch: { confidence?: FindingConfidence; sentToAgent?: boolean }
  ) {
    if (!run) return;
    const res = await fetch(`/api/runs/${run.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ findingId, ...patch }),
    });
    if (res.ok) {
      const data = (await res.json()) as { run: VerificationRun };
      setRun(data.run);
      showToast(
        patch.sentToAgent
          ? 'Marked as sent to coding agent'
          : `Finding marked as ${patch.confidence}`
      );
    }
  }

  function exportJson(filename: string, payload: unknown) {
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

  function exportMarkdownReport() {
    if (!run) return;
    const lines = [
      `# VeriTask AI Verification Report — ${run.projectName}`,
      '',
      `- **Version:** ${run.projectVersion}`,
      `- **Verified At:** ${run.createdAt}`,
      `- **Readiness Score:** ${run.readinessScore}% (Decision: ${run.decision})`,
      `- **Files Scanned:** ${run.filesScanned} (${run.filesSkipped} skipped)`,
      `- **Archive SHA-256:** \`${run.archiveSha256}\``,
      `- **Manifest SHA-256:** \`${run.scannedManifestSha256}\``,
      `- **Receipt Commitment:** \`${run.receipt.evidenceCommitment}\``,
      '',
      `## Findings (${run.findings.length})`,
      '',
      ...run.findings.flatMap((f, i) => [
        `### ${i + 1}. [${f.severity.toUpperCase()}] ${f.title}`,
        `- **File:** \`${f.path}${f.line ? `:${f.line}` : ''}\``,
        `- **Agent / Rule:** ${f.agent} (\`${f.rule}\`)`,
        `- **Confidence:** ${f.confidence}`,
        `- **Problem:** ${f.problem}`,
        `- **Recommended Fix:** ${f.recommendedFix}`,
        '',
        '```text',
        f.prompt,
        '```',
        '',
      ]),
      '## Limitations & Disclaimer',
      ...run.limitations.map((l) => `- ${l}`),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `veritask-report-${run.projectName.toLowerCase().replace(/\s+/g, '-')}.md`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Downloaded Markdown verification report');
  }

  async function handleDeleteRun() {
    if (!run) return;
    const res = await fetch(`/api/runs/${run.id}`, { method: 'DELETE' });
    if (res.ok) {
      router.push('/history');
    } else {
      showToast('Failed to delete verification run');
    }
  }

  if (loading) {
    return (
      <AppShell>
        <div className="p-12 text-center text-sm text-[#A2AFC0]">
          Loading verification report…
        </div>
      </AppShell>
    );
  }

  if (!run) {
    return (
      <AppShell>
        <div className="vt-card p-10 text-center space-y-3">
          <h1 className="text-xl font-bold text-white">Verification run not found</h1>
          <Link href="/dashboard" className="vt-btn-primary inline-block px-5 py-2.5 text-sm">
            Back to Dashboard
          </Link>
        </div>
      </AppShell>
    );
  }

  const filteredFindings =
    severityFilter === 'all'
      ? run.findings
      : run.findings.filter((f) => f.severity === severityFilter);

  const selectedFinding: Finding | null =
    run.findings.find((f) => f.id === selectedFindingId) ?? run.findings[0] ?? null;

  return (
    <AppShell
      breadcrumb={
        <div className="flex items-center gap-1.5 truncate">
          <Link href="/projects" className="hover:text-white">
            Projects
          </Link>
          <span>&rsaquo;</span>
          <span className="text-white font-semibold truncate">{run.projectName}</span>
          <span>&rsaquo;</span>
          <span>Verification Report</span>
        </div>
      }
    >
      {/* Emerald toast matching Reference 07 top-right */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed top-5 right-5 z-50 rounded-xl border border-[#25E3A2] bg-[#0F2A24] px-4 py-3 text-xs font-semibold text-white shadow-xl flex items-center gap-2.5"
        >
          <CheckCircle2 className="h-4 w-4 text-[#25E3A2]" />
          <span>{toast}</span>
        </div>
      )}

      <div className="space-y-6">
        {/* Top Header */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-bold text-white">{run.projectName}</h1>
              <span className="rounded-full border border-[#25E3A2]/35 bg-[#10382F]/60 px-2.5 py-0.5 text-[11px] font-semibold text-[#25E3A2]">
                Verification Complete
              </span>
              {run.isSampleFixture && (
                <span className="rounded-full border border-[#F4D06B]/40 bg-[#F4D06B]/10 px-2.5 py-0.5 text-[11px] font-semibold text-[#F4D06B]">
                  Synthetic Test Fixture
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              {run.projectType} · {run.projectVersion} · {run.filesScanned} files scanned ·{' '}
              {new Date(run.createdAt).toLocaleString()}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Link
              href={`/verify?project=${encodeURIComponent(run.projectName)}${
                run.isSampleFixture ? '&fixture=v2' : ''
              }`}
              className="vt-btn-primary px-4 py-2 text-xs inline-flex items-center gap-1.5"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Re-verify</span>
            </Link>

            {projectRunCount >= 2 && (
              <Link
                href={`/projects/${run.projectId}/compare`}
                className="vt-btn-secondary px-3.5 py-2 text-xs font-semibold inline-flex items-center gap-1.5 border-[#25E3A2]/50 text-[#25E3A2]"
              >
                <GitCompareArrows className="h-3.5 w-3.5" />
                <span>Compare Before/After</span>
              </Link>
            )}

            <button
              type="button"
              onClick={exportMarkdownReport}
              className="vt-btn-secondary px-3.5 py-2 text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Download Report</span>
            </button>

            <button
              type="button"
              onClick={() =>
                exportJson(`veritask-evidence-${run.id.slice(0, 8)}.json`, run)
              }
              className="vt-btn-secondary px-3.5 py-2 text-xs font-semibold inline-flex items-center gap-1.5"
            >
              <FileJson className="h-3.5 w-3.5" />
              <span>Export JSON</span>
            </button>

            {confirmDelete ? (
              <div className="inline-flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={handleDeleteRun}
                  className="rounded-lg bg-[#FF6977] px-3 py-2 text-xs font-bold text-[#0B111D]"
                >
                  Confirm Delete
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmDelete(false)}
                  className="vt-btn-secondary px-2.5 py-2 text-xs"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="vt-btn-secondary p-2 text-[#A2AFC0] hover:text-[#FF6977]"
                title="Delete verification run"
                aria-label="Delete verification run"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex flex-wrap gap-2 border-b border-[#2D3B4D]/70 pb-3">
          {(
            [
              { key: 'findings', label: `Findings & Report (${run.findings.length})` },
              { key: 'correction', label: 'Correction Workspace' },
              { key: 'pipeline', label: 'Pipeline & Evidence Stream' },
              { key: 'receipt', label: 'Signed Verification Receipt' },
            ] as { key: TabKey; label: string }[]
          ).map((tab) => (
            <button
              key={tab.key}
              type="button"
              onClick={() => setActiveTab(tab.key)}
              className={`rounded-lg px-4 py-2 text-xs font-semibold transition-colors ${
                activeTab === tab.key
                  ? 'bg-[#10382F] text-[#25E3A2] border border-[#25E3A2]/40'
                  : 'text-[#A2AFC0] hover:text-white hover:bg-[#131E2D]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* TAB 1: OVERVIEW & FINDINGS (Reference 06) */}
        {activeTab === 'findings' && (
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 space-y-5">
              {/* Top Summary Card */}
              <div className="vt-card p-5 grid md:grid-cols-12 gap-6 items-center">
                <div className="md:col-span-5 flex items-center gap-4">
                  <ReadinessRing
                    score={run.readinessScore}
                    hasCritical={run.criticalCount > 0}
                    size={108}
                  />
                  <div className="space-y-1.5">
                    <div className="text-sm font-bold text-white">Project Readiness</div>
                    <span
                      className={`inline-block rounded-md px-2.5 py-0.5 text-[11px] font-semibold ${
                        run.criticalCount > 0
                          ? 'bg-[#FF6977]/15 text-[#FF6977]'
                          : run.highCount > 0
                            ? 'bg-[#F4D06B]/15 text-[#F4D06B]'
                            : 'bg-[#25E3A2]/15 text-[#25E3A2]'
                      }`}
                    >
                      {run.criticalCount > 0
                        ? 'Action Required'
                        : run.highCount > 0
                          ? 'Needs Attention'
                          : 'Static Checks Clear'}
                    </span>
                    <p className="text-[11px] text-[#A2AFC0] leading-snug">
                      Derived from {run.checksTotal} deterministic static checks.
                    </p>
                  </div>
                </div>

                {/* Severity Counters (all 5: Critical, High, Medium, Low, Passed) */}
                <div className="md:col-span-3 grid grid-cols-2 sm:grid-cols-3 md:grid-cols-2 gap-2 text-xs">
                  <div className="rounded-lg border border-[#FF6977]/30 bg-[#FF6977]/10 p-2 text-center">
                    <div className="text-lg font-bold text-[#FF6977]">{run.criticalCount}</div>
                    <div className="text-[10px] text-[#A2AFC0]">Critical</div>
                  </div>
                  <div className="rounded-lg border border-[#FFAD65]/30 bg-[#FFAD65]/10 p-2 text-center">
                    <div className="text-lg font-bold text-[#FFAD65]">{run.highCount}</div>
                    <div className="text-[10px] text-[#A2AFC0]">High</div>
                  </div>
                  <div className="rounded-lg border border-[#F4D06B]/30 bg-[#F4D06B]/10 p-2 text-center">
                    <div className="text-lg font-bold text-[#F4D06B]">{run.mediumCount}</div>
                    <div className="text-[10px] text-[#A2AFC0]">Medium</div>
                  </div>
                  <div className="rounded-lg border border-[#B2BFCD]/30 bg-[#B2BFCD]/10 p-2 text-center">
                    <div className="text-lg font-bold text-[#B2BFCD]">{run.lowCount}</div>
                    <div className="text-[10px] text-[#A2AFC0]">Low</div>
                  </div>
                  <div className="col-span-2 rounded-lg border border-[#25E3A2]/30 bg-[#25E3A2]/10 p-2 text-center">
                    <div className="text-lg font-bold text-[#25E3A2]">{run.checksPassed}</div>
                    <div className="text-[10px] text-[#A2AFC0]">Checks Passed</div>
                  </div>
                </div>

                {/* Verification Categories bars */}
                <div className="md:col-span-4 space-y-2">
                  <div className="text-xs font-bold text-white">Verification Categories</div>
                  {run.categories.map((cat) => (
                    <div key={cat.key} className="space-y-0.5">
                      <div className="flex justify-between text-[11px]">
                        <span className="text-[#CBD5E1]">{cat.label}</span>
                        <span className="font-mono text-[#A2AFC0]">
                          {cat.score !== null ? `${cat.score}%` : 'Not Run'}
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-[#0D1522] overflow-hidden">
                        {cat.score !== null ? (
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${cat.score}%`,
                              backgroundColor:
                                cat.score >= 85
                                  ? '#25E3A2'
                                  : cat.score >= 60
                                    ? '#F4D06B'
                                    : '#FF6977',
                            }}
                          />
                        ) : (
                          <div className="h-full w-full bg-[#1D2B3E]/50" />
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Deployment Gate Banner matching Reference 06 */}
              {run.criticalCount > 0 ? (
                <div className="rounded-xl border border-[#FF6977]/50 bg-[#FF6977]/12 px-5 py-4 flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-start gap-3">
                    <ShieldAlert className="h-6 w-6 text-[#FF6977] shrink-0 mt-0.5" />
                    <div>
                      <h2 className="text-base font-bold text-white">
                        Deployment not recommended
                      </h2>
                      <p className="text-xs text-[#FECACA]">
                        Resolve {run.criticalCount} critical finding(s) first. Critical issues always override aggregate readiness scores.
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSeverityFilter('critical')}
                    className="rounded-lg border border-[#FF6977]/60 bg-[#FF6977]/20 px-4 py-2 text-xs font-bold text-white hover:bg-[#FF6977]/30"
                  >
                    View Critical Issues ({run.criticalCount}) →
                  </button>
                </div>
              ) : run.findings.length > 0 ? (
                <div className="rounded-xl border border-[#F4D06B]/45 bg-[#F4D06B]/10 px-5 py-4 flex items-start gap-3">
                  <AlertTriangle className="h-5 w-5 text-[#F4D06B] shrink-0 mt-0.5" />
                  <div>
                    <h2 className="text-sm font-bold text-white">Review required before release</h2>
                    <p className="text-xs text-[#CBD5E1]">
                      No critical blockers detected, but {run.findings.length} high/medium/low suspected findings should be inspected.
                    </p>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-[#25E3A2]/45 bg-[#10382F]/55 px-5 py-4 flex items-start gap-3">
                  <ShieldCheck className="h-5 w-5 text-[#25E3A2] shrink-0 mt-0.5" />
                  <div>
                    <h2 className="text-sm font-bold text-white">
                      Limited static checks completed — no patterns matched
                    </h2>
                    <p className="text-xs text-[#CBD5E1]">
                      Clean static checks mean only that implemented rules did not match. Perform manual review and runtime testing before production deployment.
                    </p>
                  </div>
                </div>
              )}

              {/* Filter Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      { key: 'all', label: `All (${run.findings.length})` },
                      { key: 'critical', label: `Critical (${run.criticalCount})` },
                      { key: 'high', label: `High (${run.highCount})` },
                      { key: 'medium', label: `Medium (${run.mediumCount})` },
                      { key: 'low', label: `Low (${run.lowCount})` },
                    ] as { key: 'all' | Severity; label: string }[]
                  ).map((f) => (
                    <button
                      key={f.key}
                      type="button"
                      onClick={() => setSeverityFilter(f.key)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-semibold border transition-colors ${
                        severityFilter === f.key
                          ? 'bg-[#10382F] border-[#25E3A2] text-[#25E3A2]'
                          : 'bg-[#131E2D] border-[#2D3B4D] text-[#A2AFC0] hover:text-white'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>

                {run.findings.length > 0 && (
                  <button
                    type="button"
                    onClick={() =>
                      copyText(
                        run.findings.map((f) => f.prompt).join('\n\n---\n\n'),
                        'Copied all correction prompts!'
                      )
                    }
                    className="vt-btn-secondary px-3.5 py-1.5 text-xs font-semibold inline-flex items-center gap-1.5"
                  >
                    <Copy className="h-3.5 w-3.5 text-[#25E3A2]" />
                    <span>Copy all correction prompts</span>
                  </button>
                )}
              </div>

              {/* Finding Cards */}
              <div className="space-y-3.5">
                {filteredFindings.length === 0 ? (
                  <div className="vt-card p-8 text-center text-sm text-[#A2AFC0]">
                    No findings match this filter.
                  </div>
                ) : (
                  filteredFindings.map((finding) => {
                    const isOpen = expandedId === finding.id;
                    const borderAccent =
                      finding.severity === 'critical'
                        ? 'border-l-[#FF6977]'
                        : finding.severity === 'high'
                          ? 'border-l-[#FFAD65]'
                          : finding.severity === 'medium'
                            ? 'border-l-[#F4D06B]'
                            : 'border-l-[#B2BFCD]';

                    return (
                      <div
                        key={finding.id}
                        className={`vt-card border-l-4 ${borderAccent} overflow-hidden`}
                      >
                        <button
                          type="button"
                          onClick={() => setExpandedId(isOpen ? null : finding.id)}
                          className="w-full px-5 py-4 flex items-center justify-between gap-4 text-left hover:bg-[#182639]/40 transition-colors"
                        >
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <SeverityBadge severity={finding.severity} compact />
                              <span className="font-bold text-white text-sm sm:text-base">
                                {finding.title}
                              </span>
                              <span className="rounded-full border border-[#2D3B4D] bg-[#0D1522] px-2 py-0.5 text-[10px] font-semibold text-[#A2AFC0] capitalize">
                                {finding.confidence}
                              </span>
                            </div>
                            <div className="flex items-center gap-2 text-xs font-mono text-[#A2AFC0]">
                              <FileCode2 className="h-3.5 w-3.5 text-[#25E3A2]" />
                              <span>
                                {finding.path}
                                {finding.line ? `:${finding.line}` : ''}
                              </span>
                              <span className="text-[#475569]">·</span>
                              <span>{finding.agent}</span>
                            </div>
                          </div>
                          {isOpen ? (
                            <ChevronUp className="h-4 w-4 text-[#A2AFC0] shrink-0" />
                          ) : (
                            <ChevronDown className="h-4 w-4 text-[#A2AFC0] shrink-0" />
                          )}
                        </button>

                        {isOpen && (
                          <div className="border-t border-[#2D3B4D]/60 px-5 py-4 space-y-4 bg-[#0F1927]">
                            <div className="grid md:grid-cols-2 gap-4 text-xs">
                              <div className="space-y-3">
                                <div>
                                  <div className="font-bold text-white mb-1">Problem</div>
                                  <p className="text-[#CBD5E1] leading-relaxed">{finding.problem}</p>
                                </div>
                                <div>
                                  <div className="font-bold text-white mb-1">Impact</div>
                                  <p className="text-[#A2AFC0] leading-relaxed">{finding.impact}</p>
                                </div>
                              </div>

                              <div className="space-y-3">
                                <div>
                                  <div className="font-bold text-white mb-1">Recommended fix</div>
                                  <p className="text-[#CBD5E1] leading-relaxed">
                                    {finding.recommendedFix}
                                  </p>
                                </div>
                                <div>
                                  <div className="font-bold text-white mb-1">Evidence summary</div>
                                  <ul className="list-disc pl-4 space-y-1 text-[#A2AFC0]">
                                    {finding.evidenceSummary.map((ev, i) => (
                                      <li key={i}>{ev}</li>
                                    ))}
                                  </ul>
                                </div>
                              </div>
                            </div>

                            {/* Embedded AI Correction Prompt box */}
                            <div className="rounded-xl border border-[#25E3A2]/40 bg-[#0A1E1C] p-4 space-y-2.5">
                              <div className="flex items-center justify-between gap-2">
                                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#25E3A2]">
                                  <Sparkles className="h-3.5 w-3.5" />
                                  AI correction prompt
                                </span>
                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      copyText(finding.prompt, 'Correction prompt copied')
                                    }
                                    className="vt-btn-primary px-3 py-1 text-[11px] inline-flex items-center gap-1"
                                  >
                                    <Copy className="h-3 w-3" />
                                    Copy
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setSelectedFindingId(finding.id);
                                      setActiveTab('correction');
                                    }}
                                    className="vt-btn-secondary px-3 py-1 text-[11px] font-semibold"
                                  >
                                    Open Correction Loop →
                                  </button>
                                </div>
                              </div>
                              <pre className="whitespace-pre-wrap font-mono text-xs text-[#D1FAE5] leading-relaxed">
                                {finding.prompt}
                              </pre>
                            </div>

                            {/* User confirmation controls */}
                            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs">
                              <span className="text-[#A2AFC0]">
                                Rule ID: <code className="font-mono text-[#CBD5E1]">{finding.rule}</code>
                              </span>
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  onClick={() =>
                                    updateFinding(finding.id, { confidence: 'confirmed' })
                                  }
                                  className={`rounded-lg border px-3 py-1 font-semibold ${
                                    finding.confidence === 'confirmed'
                                      ? 'border-[#25E3A2] bg-[#10382F] text-[#25E3A2]'
                                      : 'border-[#2D3B4D] bg-[#131E2D] text-[#A2AFC0] hover:text-white'
                                  }`}
                                >
                                  Confirm issue
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    updateFinding(finding.id, { confidence: 'dismissed' })
                                  }
                                  className={`rounded-lg border px-3 py-1 font-semibold ${
                                    finding.confidence === 'dismissed'
                                      ? 'border-[#A2AFC0] bg-[#1D2B3E] text-white'
                                      : 'border-[#2D3B4D] bg-[#131E2D] text-[#A2AFC0] hover:text-white'
                                  }`}
                                >
                                  Dismiss
                                </button>
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Right Sidebar (Reference 06) */}
            <div className="lg:col-span-4 space-y-5">
              <div className="vt-card p-5 space-y-3 text-xs">
                <div className="flex items-center gap-2 font-bold text-sm text-white">
                  <Info className="h-4 w-4 text-[#25E3A2]" />
                  <span>About this score</span>
                </div>
                <p className="text-[#A2AFC0] leading-relaxed">
                  Scores are derived from deterministic static checks across evaluated categories. Critical findings override aggregate scores and block deployment recommendation.
                </p>
                <ul className="space-y-1.5 text-[#CBD5E1]">
                  {[
                    'Based on reproducible, documented static rules',
                    'Source text redacted to protect secrets',
                    'Dynamic modules honestly marked Not Run',
                    'Critical findings block deployment gate',
                  ].map((item) => (
                    <li key={item} className="flex items-center gap-2">
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#25E3A2] shrink-0" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="vt-card p-5 space-y-2.5 text-xs">
                <h3 className="font-bold text-sm text-white">Verification details</h3>
                <div className="flex justify-between py-1 border-b border-[#2D3B4D]/50">
                  <span className="text-[#A2AFC0]">Duration</span>
                  <span className="font-mono text-white">{run.durationMs} ms</span>
                </div>
                <div className="flex justify-between py-1 border-b border-[#2D3B4D]/50">
                  <span className="text-[#A2AFC0]">Checks run</span>
                  <span className="font-mono text-white">{run.checksTotal}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-[#2D3B4D]/50">
                  <span className="text-[#A2AFC0]">Files scanned / skipped</span>
                  <span className="font-mono text-white">
                    {run.filesScanned} / {run.filesSkipped}
                  </span>
                </div>
                <div className="pt-1">
                  <div className="text-[#A2AFC0] mb-1">Archive / Target SHA-256</div>
                  <div className="font-mono text-[10px] text-[#25E3A2] break-all bg-[#0D1522] p-2 rounded border border-[#2D3B4D]/60">
                    {run.archiveSha256}
                  </div>
                </div>
              </div>

              {/* Live Target Telemetry Card (URL, GitHub, Screenshots, Preview, Spec) */}
              {run.targetMetadata && (
                <div className="vt-card p-5 space-y-3 text-xs">
                  <h3 className="font-bold text-sm text-white">Live Target Evidence</h3>
                  {run.targetMetadata.finalUrl && (
                    <div className="space-y-1.5">
                      <div className="flex justify-between">
                        <span className="text-[#A2AFC0]">Verified URL</span>
                        <span className="font-mono text-[#25E3A2] truncate max-w-[180px]">
                          {run.targetMetadata.finalUrl}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-[#A2AFC0]">HTTP Status / TTFB</span>
                        <span className="font-mono text-white">
                          HTTP {run.targetMetadata.httpStatus} · {run.targetMetadata.ttfbMs} ms
                        </span>
                      </div>
                      {run.targetMetadata.crawledRoutes && run.targetMetadata.crawledRoutes.length > 0 && (
                        <div className="pt-1 border-t border-[#2D3B4D]/50 space-y-1">
                          <div className="text-[#A2AFC0]">Crawled Routes</div>
                          {run.targetMetadata.crawledRoutes.map((r) => (
                            <div key={r.path} className="flex justify-between font-mono text-[11px]">
                              <span className="text-[#CBD5E1] truncate">{r.path}</span>
                              <span className={r.status >= 200 && r.status < 400 ? 'text-[#25E3A2]' : 'text-[#FF6977]'}>
                                {r.status} ({r.latencyMs}ms)
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {run.targetMetadata.githubRepo && (
                    <div className="space-y-1.5">
                      <div className="flex justify-between">
                        <span className="text-[#A2AFC0]">GitHub Repo</span>
                        <span className="font-mono text-[#25E3A2]">{run.targetMetadata.githubRepo}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-[#A2AFC0]">Branch / Commit</span>
                        <span className="font-mono text-white">
                          {run.targetMetadata.githubBranch}@{run.targetMetadata.githubCommitSha?.slice(0, 7)}
                        </span>
                      </div>
                    </div>
                  )}

                  {run.targetMetadata.screenshots && run.targetMetadata.screenshots.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[#A2AFC0]">Parsed Screenshots</div>
                      {run.targetMetadata.screenshots.map((s) => (
                        <div key={s.sha256} className="flex justify-between font-mono text-[11px]">
                          <span className="text-[#CBD5E1] truncate max-w-[140px]">{s.name}</span>
                          <span className="text-[#25E3A2]">
                            {s.format} {s.width}×{s.height}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  {run.targetMetadata.specRequirementsTotal !== undefined && (
                    <div className="flex justify-between">
                      <span className="text-[#A2AFC0]">Spec Coverage</span>
                      <span className="font-mono text-[#25E3A2]">
                        {run.targetMetadata.specRequirementsMatched} / {run.targetMetadata.specRequirementsTotal} matched
                      </span>
                    </div>
                  )}
                </div>
              )}

              <div className="vt-card p-5 space-y-3 text-xs">
                <h3 className="font-bold text-sm text-white">Next steps</h3>
                <ol className="space-y-2 text-[#CBD5E1]">
                  <li>1. Resolve {run.criticalCount} critical issue(s)</li>
                  <li>2. Address {run.highCount} high-severity issue(s)</li>
                  <li>3. Apply correction prompts in your coding agent</li>
                  <li>4. Re-verify project and compare before/after</li>
                </ol>
                <Link
                  href={`/verify?project=${encodeURIComponent(run.projectName)}${
                    run.isSampleFixture ? '&fixture=v2' : ''
                  }`}
                  className="vt-btn-primary w-full py-2.5 text-center text-xs block"
                >
                  Re-verify Project
                </Link>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: CORRECTION WORKSPACE (Reference 07) */}
        {activeTab === 'correction' && (
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 space-y-4">
              {run.findings.length === 0 ? (
                <div className="vt-card p-10 text-center space-y-2">
                  <CheckCircle2 className="h-10 w-10 text-[#25E3A2] mx-auto" />
                  <h2 className="text-lg font-bold text-white">No findings need remediation</h2>
                  <p className="text-xs text-[#A2AFC0]">
                    No static rules triggered on this snapshot.
                  </p>
                </div>
              ) : (
                <>
                  {/* Finding selector strip */}
                  <div className="flex flex-wrap gap-2">
                    {run.findings.map((f, idx) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setSelectedFindingId(f.id)}
                        className={`rounded-lg px-3 py-1.5 text-xs font-semibold border transition-colors ${
                          selectedFinding?.id === f.id
                            ? 'bg-[#10382F] border-[#25E3A2] text-white'
                            : 'bg-[#131E2D] border-[#2D3B4D] text-[#A2AFC0] hover:text-white'
                        }`}
                      >
                        #{idx + 1} {f.title.slice(0, 32)}
                      </button>
                    ))}
                  </div>

                  {selectedFinding && (
                    <div className="vt-card border-[#FF6977]/40 p-6 space-y-5">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex flex-wrap items-center gap-2.5">
                            <SeverityBadge severity={selectedFinding.severity} />
                            <span className="rounded-full border border-[#2D3B4D] bg-[#0D1522] px-2.5 py-0.5 text-xs text-[#CBD5E1] capitalize">
                              {selectedFinding.confidence}
                            </span>
                          </div>
                          <h2 className="mt-2 text-xl font-bold text-white">
                            {selectedFinding.title}
                          </h2>
                          <p className="mt-1 text-xs font-mono text-[#A2AFC0]">
                            {selectedFinding.path}
                            {selectedFinding.line ? `:${selectedFinding.line}` : ''} ·{' '}
                            {selectedFinding.agent}
                          </p>
                        </div>
                      </div>

                      <div className="grid sm:grid-cols-2 gap-4 text-xs">
                        <div className="rounded-xl bg-[#0D1522] border border-[#2D3B4D]/70 p-4 space-y-1.5">
                          <div className="font-bold text-white">Problem</div>
                          <p className="text-[#CBD5E1] leading-relaxed">
                            {selectedFinding.problem}
                          </p>
                        </div>
                        <div className="rounded-xl bg-[#0D1522] border border-[#2D3B4D]/70 p-4 space-y-1.5">
                          <div className="font-bold text-white">Evidence summary</div>
                          <ul className="list-disc pl-4 space-y-1 text-[#A2AFC0]">
                            {selectedFinding.evidenceSummary.map((e, i) => (
                              <li key={i}>{e}</li>
                            ))}
                          </ul>
                        </div>
                      </div>

                      {/* Large emerald AI correction prompt card matching Reference 07 */}
                      <div className="rounded-xl border border-[#25E3A2]/50 bg-[#0A221E] p-5 space-y-4">
                        <div className="flex items-center gap-2 text-sm font-bold text-[#25E3A2]">
                          <Sparkles className="h-4 w-4" />
                          <span>AI correction prompt</span>
                        </div>
                        <p className="text-sm text-[#ECFDF5] leading-relaxed font-mono">
                          {selectedFinding.prompt}
                        </p>
                      </div>

                      <div className="flex flex-wrap gap-2.5">
                        <button
                          type="button"
                          onClick={() =>
                            copyText(selectedFinding.prompt, 'Correction prompt copied')
                          }
                          className="vt-btn-primary px-5 py-2.5 text-xs inline-flex items-center gap-2"
                        >
                          <Copy className="h-4 w-4" />
                          <span>Copy correction prompt</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            copyText(
                              run.findings.map((f) => f.prompt).join('\n\n---\n\n'),
                              'All correction prompts copied'
                            )
                          }
                          className="vt-btn-secondary px-4 py-2.5 text-xs font-semibold inline-flex items-center gap-2"
                        >
                          <Copy className="h-4 w-4" />
                          <span>Copy all correction prompts</span>
                        </button>
                      </div>

                      <div className="flex flex-wrap items-center gap-2.5 pt-1 border-t border-[#2D3B4D]/60">
                        {[
                          { label: 'Copy for Claude Code', prefix: '[Claude Code Task]\n' },
                          { label: 'Copy for Cursor', prefix: '[Cursor Agent Task]\n' },
                          { label: 'Copy for ChatGPT', prefix: '[ChatGPT Fix Task]\n' },
                        ].map((agentBtn) => (
                          <button
                            key={agentBtn.label}
                            type="button"
                            onClick={() =>
                              copyText(
                                agentBtn.prefix + selectedFinding.prompt,
                                `${agentBtn.label} — copied to clipboard`
                              )
                            }
                            className="vt-btn-secondary px-3.5 py-2 text-xs font-semibold"
                          >
                            {agentBtn.label}
                          </button>
                        ))}
                        <button
                          type="button"
                          onClick={() =>
                            updateFinding(selectedFinding.id, {
                              sentToAgent: !selectedFinding.sentToAgent,
                            })
                          }
                          className={`ml-auto rounded-lg border px-4 py-2 text-xs font-semibold inline-flex items-center gap-1.5 ${
                            selectedFinding.sentToAgent
                              ? 'border-[#25E3A2] bg-[#10382F] text-[#25E3A2]'
                              : 'border-[#2D3B4D] bg-[#131E2D] text-[#CBD5E1] hover:border-[#25E3A2]'
                          }`}
                        >
                          <Check className="h-3.5 w-3.5" />
                          <span>{selectedFinding.sentToAgent ? 'Marked as sent' : 'Mark as sent'}</span>
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Right Sidebar: Correction Loop + Safe Operation Card (Reference 07) */}
            <div className="lg:col-span-4 space-y-5">
              <div className="vt-card p-5 space-y-4">
                <div>
                  <h3 className="text-base font-bold text-white">Correction loop</h3>
                  <p className="text-xs text-[#A2AFC0]">
                    Use VeriTask&apos;s guided workflow to fix and verify this issue.
                  </p>
                </div>
                <ol className="space-y-3 text-xs">
                  {[
                    { step: '1. Diagnose', desc: 'VeriTask identifies and documents the issue.', active: false, done: true },
                    { step: '2. Copy prompt', desc: 'Copy the evidence-linked correction prompt.', active: true, done: false },
                    { step: '3. Apply fix in external AI agent', desc: 'Paste into Claude Code, Cursor, or ChatGPT.', active: false, done: false },
                    { step: '4. Reverify', desc: 'Upload the revised project to VeriTask.', active: false, done: false },
                    { step: '5. Compare results', desc: 'Confirm the issue is resolved with no regressions.', active: false, done: false },
                  ].map((item) => (
                    <li
                      key={item.step}
                      className={`rounded-xl p-3 border ${
                        item.active
                          ? 'border-[#25E3A2] bg-[#10382F]/50'
                          : 'border-[#2D3B4D]/60 bg-[#0D1522]'
                      }`}
                    >
                      <div className="font-bold text-white">{item.step}</div>
                      <div className="text-[#A2AFC0] mt-0.5">{item.desc}</div>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="rounded-xl border border-[#F4D06B]/45 bg-[#2A2012]/60 p-5 space-y-2 text-xs">
                <div className="font-bold text-[#F4D06B] flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Important: Safe operation</span>
                </div>
                <p className="text-[#E2E8F0] leading-relaxed">
                  VeriTask does not directly modify project code unless explicitly connected via an approved integration. You always review and apply changes in your own workspace.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: PIPELINE & EVIDENCE STREAM */}
        {activeTab === 'pipeline' && (
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 vt-card overflow-hidden">
              <div className="px-5 py-4 border-b border-[#2D3B4D]/70 font-bold text-sm text-white">
                Agent Module Execution Results
              </div>
              <div className="divide-y divide-[#2D3B4D]/50">
                {run.agents.map((a) => (
                  <div key={a.name} className="px-5 py-3.5 flex items-center justify-between gap-4 text-xs">
                    <div>
                      <div className="font-bold text-white text-sm">{a.name}</div>
                      <div className="text-[#A2AFC0]">{a.note}</div>
                    </div>
                    <span
                      className={`rounded-full px-2.5 py-1 font-semibold whitespace-nowrap ${
                        a.status === 'completed'
                          ? 'bg-[#25E3A2]/15 text-[#25E3A2]'
                          : a.status === 'warning'
                            ? 'bg-[#F4D06B]/15 text-[#F4D06B]'
                            : 'bg-[#1D2B3E] text-[#A2AFC0]'
                      }`}
                    >
                      {a.status.replace('_', ' ')}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-5 space-y-5">
              <div className="vt-card p-5 space-y-3">
                <h3 className="text-sm font-bold text-white">Evidence Stream</h3>
                <div className="space-y-3 max-h-[380px] overflow-y-auto pr-1 text-xs">
                  {run.evidenceStream.map((ev, i) => (
                    <div key={i} className="border-l-2 border-[#25E3A2]/50 pl-3 py-0.5">
                      <div className="font-semibold text-white">{ev.title}</div>
                      <div className="text-[#A2AFC0]">{ev.detail}</div>
                    </div>
                  ))}
                </div>
              </div>

              {run.skippedPaths.length > 0 && (
                <div className="vt-card p-5 space-y-2 text-xs">
                  <h3 className="font-bold text-white">
                    Skipped Paths ({run.filesSkipped})
                  </h3>
                  <div className="max-h-40 overflow-y-auto font-mono text-[11px] text-[#A2AFC0] space-y-1">
                    {run.skippedPaths.map((p) => (
                      <div key={p}>{p}</div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 4: SIGNED VERIFICATION RECEIPT (Reference 08) */}
        {activeTab === 'receipt' && (
          <div className="max-w-3xl mx-auto vt-card-emerald p-6 sm:p-8 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#25E3A2]/25 pb-4">
              <div className="flex items-center gap-3">
                <Award className="h-8 w-8 text-[#25E3A2]" />
                <div>
                  <h2 className="text-lg font-bold text-white">
                    VeriTask Verification Receipt
                  </h2>
                  <p className="text-xs text-[#A2AFC0]">
                    Independent Scoped Verification Record · {run.receipt.receiptId}
                  </p>
                </div>
              </div>
              <span className="rounded-full bg-[#25E3A2]/20 border border-[#25E3A2]/50 px-3 py-1 text-xs font-bold text-[#25E3A2]">
                Signed SHA-256
              </span>
            </div>

            <div className="grid sm:grid-cols-2 gap-4 text-xs">
              <div>
                <span className="text-[#A2AFC0]">Project</span>
                <div className="font-bold text-white mt-0.5">{run.receipt.projectName}</div>
              </div>
              <div>
                <span className="text-[#A2AFC0]">Project Version</span>
                <div className="font-mono text-white mt-0.5">{run.receipt.projectVersion}</div>
              </div>
              <div>
                <span className="text-[#A2AFC0]">Checks Performed</span>
                <div className="font-mono text-white mt-0.5">
                  {run.receipt.checksPerformed} static checks
                </div>
              </div>
              <div>
                <span className="text-[#A2AFC0]">Verification Timestamp</span>
                <div className="font-mono text-white mt-0.5">{run.receipt.verifiedAt}</div>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <div className="text-[#A2AFC0] mb-1">Evidence Commitment (SHA-256)</div>
                <div className="flex items-center gap-2 rounded-lg bg-[#0B111D] border border-[#2D3B4D] p-2.5 font-mono text-[11px] text-[#25E3A2] break-all">
                  <span className="flex-1">{run.receipt.evidenceCommitment}</span>
                  <button
                    type="button"
                    onClick={() =>
                      copyText(run.receipt.evidenceCommitment, 'Commitment hash copied')
                    }
                    className="p-1 text-[#A2AFC0] hover:text-white shrink-0"
                    aria-label="Copy commitment hash"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              <div>
                <div className="text-[#A2AFC0] mb-1">HMAC-SHA256 Receipt Signature</div>
                <div className="rounded-lg bg-[#0B111D] border border-[#2D3B4D] p-2.5 font-mono text-[11px] text-[#CBD5E1] break-all">
                  {run.receipt.signature}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-[#2D3B4D] bg-[#0B111D]/80 p-4 text-xs text-[#A2AFC0] leading-relaxed">
              <strong className="text-white">Scope &amp; Disclaimer: </strong>
              {run.receipt.disclaimer} Modules not executed in this receipt:{' '}
              <span className="font-mono text-[#CBD5E1]">
                {run.receipt.notRunModules.join(', ') || 'None'}
              </span>
              .
            </div>

            <div className="flex flex-wrap gap-3 pt-2">
              <button
                type="button"
                onClick={() =>
                  exportJson(`veritask-receipt-${run.receipt.receiptId}.json`, run.receipt)
                }
                className="vt-btn-primary px-5 py-2.5 text-xs inline-flex items-center gap-2"
              >
                <Award className="h-4 w-4" />
                <span>Download Signed Receipt (JSON)</span>
              </button>
              {([['md','Markdown'],['pdf','PDF'],['docx','Word'],['zip','Export package']] as const).map(([format,label]) => (
                <a key={format} href={'/api/runs/'+run.id+'/export?format='+format} className="vt-btn-secondary px-4 py-2 text-xs font-semibold">{label}</a>
              ))}
              <button
                type="button"
                onClick={() =>
                  copyText(JSON.stringify(run.receipt, null, 2), 'Signed receipt JSON copied')
                }
                className="vt-btn-secondary px-4 py-2.5 text-xs font-semibold inline-flex items-center gap-2"
              >
                <Copy className="h-4 w-4" />
                <span>Copy Receipt JSON</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}

export default function RunReportPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#0B111D]" />}>
      <RunReportContent />
    </Suspense>
  );
}
