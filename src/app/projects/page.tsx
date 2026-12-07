'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import {
  FolderKanban,
  GitCompareArrows,
  PlayCircle,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { SeverityBadge } from '@/components/SeverityBadge';

interface ProjectItem {
  id: string;
  name: string;
  type: string;
  runCount: number;
  updatedAt: string;
  latestRun: {
    id: string;
    readinessScore: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    decision: string;
    isSampleFixture: boolean;
  } | null;
}

function ProjectsContent() {
  const searchParams = useSearchParams();
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [query, setQuery] = useState(searchParams.get('q') || '');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const res = await fetch('/api/projects', { cache: 'no-store' });
      if (res.ok) {
        const data = (await res.json()) as { projects: ProjectItem[] };
        setProjects(data.projects);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleDelete(project: ProjectItem) {
    const res = await fetch(`/api/projects?id=${project.id}`, { method: 'DELETE' });
    if (res.ok) {
      setConfirmDeleteId(null);
      setProjects((prev) => prev.filter((p) => p.id !== project.id));
    }
  }

  const filtered = projects.filter((p) =>
    p.name.toLowerCase().includes(query.trim().toLowerCase())
  );

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-white">Projects</h1>
            <p className="text-xs text-[#A2AFC0]">
              Manage your verified projects, compare runs, or delete project data permanently.
            </p>
          </div>
          <Link
            href="/verify"
            className="vt-btn-primary px-4 py-2.5 text-xs inline-flex items-center gap-2"
          >
            <PlayCircle className="h-4 w-4" />
            <span>New Verification</span>
          </Link>
        </div>

        <div className="relative max-w-md">
          <Search className="h-4 w-4 text-[#A2AFC0] absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter projects by name…"
            className="vt-input w-full pl-10 pr-3.5 py-2 text-sm"
          />
        </div>

        {loading ? (
          <div className="p-10 text-center text-sm text-[#A2AFC0]">Loading projects…</div>
        ) : filtered.length === 0 ? (
          <div className="vt-card p-10 text-center space-y-3">
            <FolderKanban className="h-10 w-10 text-[#25E3A2] mx-auto opacity-80" />
            <h2 className="text-base font-bold text-white">No projects found</h2>
            <Link href="/verify" className="vt-btn-primary inline-block px-5 py-2 text-xs">
              Verify a Project
            </Link>
          </div>
        ) : (
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
            {filtered.map((p) => (
              <div key={p.id} className="vt-card p-5 flex flex-col justify-between gap-4">
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h2 className="text-base font-bold text-white">{p.name}</h2>
                      <p className="text-xs text-[#A2AFC0]">
                        {p.type} · {p.runCount} run(s)
                      </p>
                    </div>
                    {confirmDeleteId === p.id ? (
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleDelete(p)}
                          className="rounded-md bg-[#FF6977] px-2 py-1 text-[11px] font-bold text-[#0B111D]"
                        >
                          Confirm
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="rounded-md border border-[#2D3B4D] px-2 py-1 text-[11px] text-[#A2AFC0]"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(p.id)}
                        className="p-1.5 rounded-lg text-[#A2AFC0] hover:text-[#FF6977] hover:bg-[#FF6977]/10"
                        title="Delete project"
                        aria-label={`Delete ${p.name}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    )}
                  </div>

                  {p.latestRun && (
                    <div className="flex items-center justify-between pt-2 border-t border-[#2D3B4D]/60">
                      <span className="text-xs text-[#A2AFC0]">Latest readiness</span>
                      <span className="font-mono font-bold text-base text-[#25E3A2]">
                        {p.latestRun.readinessScore}%
                      </span>
                    </div>
                  )}

                  {p.latestRun && (
                    <div className="flex flex-wrap gap-1.5">
                      {p.latestRun.criticalCount > 0 && <SeverityBadge severity="critical" compact />}
                      {p.latestRun.highCount > 0 && <SeverityBadge severity="high" compact />}
                      {p.latestRun.criticalCount === 0 &&
                        p.latestRun.highCount === 0 &&
                        p.latestRun.mediumCount === 0 && (
                          <SeverityBadge severity="passed" compact />
                        )}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap gap-2 pt-2">
                  {p.latestRun && (
                    <Link
                      href={`/runs/${p.latestRun.id}`}
                      className="vt-btn-secondary flex-1 text-center py-2 text-xs font-semibold"
                    >
                      Report
                    </Link>
                  )}
                  <Link
                    href={`/verify?project=${encodeURIComponent(p.name)}`}
                    className="vt-btn-secondary px-3 py-2 text-xs font-semibold inline-flex items-center gap-1"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    Re-verify
                  </Link>
                  {p.runCount >= 2 && (
                    <Link
                      href={`/projects/${p.id}/compare`}
                      className="vt-btn-primary px-3 py-2 text-xs inline-flex items-center gap-1"
                    >
                      <GitCompareArrows className="h-3.5 w-3.5" />
                      Diff
                    </Link>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </AppShell>
  );
}

export default function ProjectsPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#0B111D]" />}>
      <ProjectsContent />
    </Suspense>
  );
}
