'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { History, Trash2 } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { SeverityBadge } from '@/components/SeverityBadge';
import type { VerificationRun } from '@/lib/types';

export default function HistoryPage() {
  const [runs, setRuns] = useState<VerificationRun[]>([]);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const res = await fetch('/api/runs', { cache: 'no-store' });
        if (res.ok) {
          const data = (await res.json()) as { runs: VerificationRun[] };
          setRuns(data.runs);
        }
      } finally {
        setLoading(false);
      }
    }
    void load();
  }, []);

  async function handleDelete(runId: string) {
    const res = await fetch(`/api/runs/${runId}`, { method: 'DELETE' });
    if (res.ok) {
      setConfirmDeleteId(null);
      setRuns((prev) => prev.filter((r) => r.id !== runId));
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white">Verification History</h1>
          <p className="text-xs text-[#A2AFC0]">
            Complete chronological audit of every verification snapshot, SHA-256 archive digest, and signed receipt.
          </p>
        </div>

        <div className="vt-card overflow-hidden">
          {loading ? (
            <div className="p-10 text-center text-sm text-[#A2AFC0]">Loading history…</div>
          ) : runs.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <History className="h-10 w-10 text-[#25E3A2] mx-auto opacity-80" />
              <p className="text-sm text-white font-semibold">No verification runs recorded yet</p>
              <Link href="/verify" className="vt-btn-primary inline-block px-5 py-2 text-xs">
                Run First Verification
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2D3B4D]/70 bg-[#0D1522] uppercase tracking-wider text-[#A2AFC0]">
                  <tr>
                    <th className="px-5 py-3">Project &amp; Version</th>
                    <th className="px-5 py-3">Date</th>
                    <th className="px-5 py-3">Files</th>
                    <th className="px-5 py-3">Score</th>
                    <th className="px-5 py-3">Findings</th>
                    <th className="px-5 py-3">Archive Digest</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2D3B4D]/50">
                  {runs.map((r) => (
                    <tr key={r.id} className="hover:bg-[#182639]/40">
                      <td className="px-5 py-3.5">
                        <div className="font-bold text-white">{r.projectName}</div>
                        <div className="text-[11px] font-mono text-[#A2AFC0]">
                          {r.projectVersion} · {r.inputMethod}
                        </div>
                      </td>
                      <td className="px-5 py-3.5 text-[#CBD5E1] whitespace-nowrap">
                        {new Date(r.createdAt).toLocaleString()}
                      </td>
                      <td className="px-5 py-3.5 font-mono text-[#CBD5E1]">
                        {r.filesScanned}
                      </td>
                      <td className="px-5 py-3.5 font-mono font-bold text-[#25E3A2]">
                        {r.readinessScore}%
                      </td>
                      <td className="px-5 py-3.5">
                        {r.criticalCount > 0 ? (
                          <SeverityBadge severity="critical" compact />
                        ) : r.highCount > 0 ? (
                          <SeverityBadge severity="high" compact />
                        ) : r.mediumCount > 0 ? (
                          <SeverityBadge severity="medium" compact />
                        ) : (
                          <SeverityBadge severity="passed" compact />
                        )}
                      </td>
                      <td className="px-5 py-3.5 font-mono text-[11px] text-[#A2AFC0]">
                        {r.archiveSha256.slice(0, 14)}…
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap space-x-2">
                        <Link
                          href={`/runs/${r.id}`}
                          className="vt-btn-secondary px-3 py-1.5 font-semibold"
                        >
                          Open Report
                        </Link>
                        {confirmDeleteId === r.id ? (
                          <span className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => handleDelete(r.id)}
                              className="rounded bg-[#FF6977] px-2 py-1 text-[11px] font-bold text-[#0B111D]"
                            >
                              Delete
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(null)}
                              className="rounded border border-[#2D3B4D] px-2 py-1 text-[11px] text-[#A2AFC0]"
                            >
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(r.id)}
                            className="p-1.5 text-[#A2AFC0] hover:text-[#FF6977]"
                            aria-label="Delete run"
                          >
                            <Trash2 className="h-3.5 w-3.5 inline" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
