'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  FlaskConical,
  FolderKanban,
  PlayCircle,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { useAuth } from '@/components/AuthProvider';
import { SeverityBadge } from '@/components/SeverityBadge';
import type { VerificationRun } from '@/lib/types';

interface ProjectSummary {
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
    createdAt: string;
    filesScanned: number;
    isSampleFixture: boolean;
  } | null;
}

export default function DashboardPage() {
  const { user, refreshUser } = useAuth();
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [runs, setRuns] = useState<VerificationRun[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  useEffect(() => {
    async function load() {
      try {
        const [pRes, rRes] = await Promise.all([
          fetch('/api/projects', { cache: 'no-store' }),
          fetch('/api/runs', { cache: 'no-store' }),
        ]);
        if (pRes.ok) {
          const pData = (await pRes.json()) as { projects: ProjectSummary[] };
          setProjects(pData.projects);
        }
        if (rRes.ok) {
          const rData = (await rRes.json()) as { runs: VerificationRun[] };
          setRuns(rData.runs);
        }
      } finally {
        setLoading(false);
      }
    }
    if (user) void load();
  }, [user]);

  const totalProjects = projects.length;
  const totalRuns = runs.length;
  const openCritical = projects.reduce(
    (sum, p) => sum + (p.latestRun?.criticalCount ?? 0),
    0
  );
  const runsWithCriticals = runs.filter((r) => r.criticalCount > 0).length;
  const avgScore =
    projects.filter((p) => p.latestRun).length > 0
      ? Math.round(
          projects
            .filter((p) => p.latestRun)
            .reduce((s, p) => s + (p.latestRun?.readinessScore ?? 0), 0) /
            projects.filter((p) => p.latestRun).length
        )
      : null;

  return (
    <AppShell>
      <div className="space-y-6">
        {/* Welcome header */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl sm:text-3xl font-bold text-white">
              Welcome back, {user?.fullName.split(' ')[0]}
            </h1>
            <p className="mt-1 text-sm text-[#A2AFC0]">
              Here&apos;s your independent verification overview across all projects.
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <Link
              href="/verify?fixture=v1"
              className="vt-btn-secondary px-4 py-2.5 text-xs sm:text-sm font-semibold inline-flex items-center gap-2"
            >
              <FlaskConical className="h-4 w-4 text-[#25E3A2]" />
              <span>Try Sample Fixture</span>
            </Link>
            <Link
              href="/verify"
              className="vt-btn-primary px-5 py-2.5 text-xs sm:text-sm inline-flex items-center gap-2"
            >
              <PlayCircle className="h-4 w-4" />
              <span>Verify a Project</span>
            </Link>
          </div>
        </div>

        {/* KPI Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="vt-card p-5">
            <div className="flex items-center justify-between text-xs text-[#A2AFC0]">
              <span>Projects</span>
              <FolderKanban className="h-4 w-4 text-[#25E3A2]" />
            </div>
            <div className="mt-2 text-3xl font-bold text-white">{totalProjects}</div>
            <p className="mt-1 text-xs text-[#A2AFC0]">Tenant-isolated workspace</p>
          </div>

          <div className="vt-card p-5">
            <div className="flex items-center justify-between text-xs text-[#A2AFC0]">
              <span>Verification Runs</span>
              <ShieldCheck className="h-4 w-4 text-[#25E3A2]" />
            </div>
            <div className="mt-2 text-3xl font-bold text-white">{totalRuns}</div>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              {user ? `${user.monthlyLimit - user.verificationsUsed} left in quota` : ''}
            </p>
          </div>

          <div className="vt-card p-5">
            <div className="flex items-center justify-between text-xs text-[#A2AFC0]">
              <span>Avg Static Score</span>
              <CheckCircle2 className="h-4 w-4 text-[#25E3A2]" />
            </div>
            <div className="mt-2 text-3xl font-bold text-[#25E3A2]">
              {avgScore !== null ? `${avgScore}%` : '—'}
            </div>
            <p className="mt-1 text-xs text-[#A2AFC0]">Across latest project runs</p>
          </div>

          <div className="vt-card p-5">
            <div className="flex items-center justify-between text-xs text-[#A2AFC0]">
              <span>Open Critical Issues</span>
              <ShieldAlert className="h-4 w-4 text-[#FF6977]" />
            </div>
            <div
              className={`mt-2 text-3xl font-bold ${
                openCritical > 0 ? 'text-[#FF6977]' : 'text-[#25E3A2]'
              }`}
            >
              {openCritical}
            </div>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              {openCritical > 0
                ? 'Blocking deployment gate'
                : runsWithCriticals > 0
                  ? `${runsWithCriticals} prior run(s) had criticals`
                  : 'No critical blockers'}
            </p>
          </div>
        </div>

        {/* Action Shortcuts */}
        <div className="grid md:grid-cols-3 gap-4">
          <Link
            href="/verify"
            className="vt-card-emerald p-5 group transition-all hover:border-[#25E3A2]"
          >
            <div className="flex items-center justify-between">
              <PlayCircle className="h-6 w-6 text-[#25E3A2]" />
              <ArrowRight className="h-4 w-4 text-[#25E3A2] group-hover:translate-x-1 transition-transform" />
            </div>
            <h2 className="mt-3 text-base font-bold text-white">Verify a Project</h2>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              Upload a ZIP archive, pick a local folder, or paste code for static analysis and AI correction prompts.
            </p>
          </Link>

          <Link
            href="/agents"
            className="vt-card p-5 group transition-all hover:border-[#25E3A2]/60"
          >
            <div className="flex items-center justify-between">
              <Bot className="h-6 w-6 text-[#25E3A2]" />
              <ArrowRight className="h-4 w-4 text-[#A2AFC0] group-hover:text-[#25E3A2] group-hover:translate-x-1 transition-transform" />
            </div>
            <h2 className="mt-3 text-base font-bold text-white">12 Verification Agents</h2>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              Inspect active static rules across VeriSecurity, VeriDatabase, VeriAPI, VeriCode, VeriDeploy, and more.
            </p>
          </Link>

          <Link
            href="/integrations"
            className="vt-card p-5 group transition-all hover:border-[#25E3A2]/60"
          >
            <div className="flex items-center justify-between">
              <AlertTriangle className="h-6 w-6 text-[#F4D06B]" />
              <ArrowRight className="h-4 w-4 text-[#A2AFC0] group-hover:text-[#25E3A2] group-hover:translate-x-1 transition-transform" />
            </div>
            <h2 className="mt-3 text-base font-bold text-white">Connect CLI & AI Agents</h2>
            <p className="mt-1 text-xs text-[#A2AFC0]">
              Generate API keys for automated ZIP scans and configure MCP/CLI workflows.
            </p>
          </Link>
        </div>

        {/* Recent Projects */}
        <div className="vt-card overflow-hidden">
          <div className="flex items-center justify-between px-5 py-4 border-b border-[#2D3B4D]/70">
            <div>
              <h2 className="text-base font-bold text-white">Recent Projects</h2>
              <p className="text-xs text-[#A2AFC0]">
                Latest verification status per project. Re-verify after applying fixes to compare deltas.
              </p>
            </div>
            <Link href="/projects" className="text-xs font-semibold text-[#25E3A2] hover:underline">
              View all projects →
            </Link>
          </div>

          {loading ? (
            <div className="p-8 text-center text-sm text-[#A2AFC0]">Loading projects…</div>
          ) : projects.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <ShieldCheck className="h-10 w-10 text-[#25E3A2] mx-auto opacity-80" />
              <h3 className="text-base font-bold text-white">No projects verified yet</h3>
              <p className="text-xs text-[#A2AFC0] max-w-md mx-auto">
                Upload a ZIP archive or run the built-in Synthetic Sample Fixture to see VeriTask diagnose issues, generate AI fix prompts, and compare re-verification runs.
              </p>
              <div className="pt-2 flex justify-center gap-3">
                <Link href="/verify" className="vt-btn-primary px-5 py-2.5 text-xs">
                  Start First Verification
                </Link>
                <Link href="/verify?fixture=v1" className="vt-btn-secondary px-5 py-2.5 text-xs font-semibold">
                  Run Sample Fixture
                </Link>
              </div>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-[#2D3B4D]/60 bg-[#0D1522] text-[11px] uppercase tracking-wider text-[#A2AFC0]">
                  <tr>
                    <th className="px-5 py-3">Project</th>
                    <th className="px-5 py-3">Runs</th>
                    <th className="px-5 py-3">Readiness</th>
                    <th className="px-5 py-3">Findings</th>
                    <th className="px-5 py-3">Status</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2D3B4D]/50">
                  {projects.map((p) => {
                    const lr = p.latestRun;
                    return (
                      <tr key={p.id} className="hover:bg-[#182639]/50 transition-colors">
                        <td className="px-5 py-3.5">
                          <div className="font-semibold text-white flex items-center gap-2">
                            <span>{p.name}</span>
                            {lr?.isSampleFixture && (
                              <span className="rounded bg-[#1D2B3E] px-1.5 py-0.5 text-[10px] font-medium text-[#A2AFC0]">
                                Test Fixture
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-[#A2AFC0]">{p.type}</div>
                        </td>
                        <td className="px-5 py-3.5 font-mono text-xs text-[#CBD5E1]">
                          {p.runCount}
                        </td>
                        <td className="px-5 py-3.5">
                          {lr ? (
                            <span
                              className={`font-mono font-bold ${
                                lr.criticalCount > 0
                                  ? 'text-[#F4D06B]'
                                  : lr.readinessScore >= 85
                                    ? 'text-[#25E3A2]'
                                    : 'text-[#FFAD65]'
                              }`}
                            >
                              {lr.readinessScore}%
                            </span>
                          ) : (
                            '—'
                          )}
                        </td>
                        <td className="px-5 py-3.5">
                          {lr ? (
                            <div className="flex flex-wrap gap-1.5">
                              {lr.criticalCount > 0 && (
                                <span className="text-xs font-mono text-[#FF6977]">
                                  {lr.criticalCount}C
                                </span>
                              )}
                              {lr.highCount > 0 && (
                                <span className="text-xs font-mono text-[#FFAD65]">
                                  {lr.highCount}H
                                </span>
                              )}
                              {lr.mediumCount > 0 && (
                                <span className="text-xs font-mono text-[#F4D06B]">
                                  {lr.mediumCount}M
                                </span>
                              )}
                              {lr.lowCount > 0 && (
                                <span className="text-xs font-mono text-[#B2BFCD]">
                                  {lr.lowCount}L
                                </span>
                              )}
                              {lr.criticalCount === 0 &&
                                lr.highCount === 0 &&
                                lr.mediumCount === 0 &&
                                lr.lowCount === 0 && (
                                  <SeverityBadge severity="passed" compact />
                                )}
                            </div>
                          ) : (
                            '—'
                          )}
                        </td>
                        <td className="px-5 py-3.5 text-xs">
                          {lr?.decision === 'deployment_not_recommended' ? (
                            <SeverityBadge severity="critical" compact />
                          ) : lr?.decision === 'conditionally_recommended' ? (
                            <SeverityBadge severity="high" compact />
                          ) : lr?.decision === 'review_required' ? (
                            <SeverityBadge severity="medium" compact />
                          ) : (
                            <SeverityBadge severity="passed" compact />
                          )}
                        </td>
                        <td className="px-5 py-3.5 text-right space-x-2 whitespace-nowrap">
                          {lr && (
                            <Link
                              href={`/runs/${lr.id}`}
                              className="vt-btn-secondary px-3 py-1.5 text-xs font-semibold"
                            >
                              View Report
                            </Link>
                          )}
                          {p.runCount >= 2 && (
                            <Link
                              href={`/projects/${p.id}/compare`}
                              className="vt-btn-primary px-3 py-1.5 text-xs"
                            >
                              Compare
                            </Link>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Recent Verification Runs (all runs visible across all modes/projects) */}
        {runs.length > 0 && (
          <div className="vt-card overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#2D3B4D]/70">
              <div>
                <h2 className="text-base font-bold text-white">Recent Verification Runs</h2>
                <p className="text-xs text-[#A2AFC0]">
                  Individual scan history across all intake modes so vulnerable runs remain visible even after newer scans.
                </p>
              </div>
              <Link href="/history" className="text-xs font-semibold text-[#25E3A2] hover:underline">
                Full history →
              </Link>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2D3B4D]/60 bg-[#0D1522] uppercase tracking-wider text-[#A2AFC0]">
                  <tr>
                    <th className="px-5 py-2.5">Project</th>
                    <th className="px-5 py-2.5">Mode</th>
                    <th className="px-5 py-2.5">Readiness</th>
                    <th className="px-5 py-2.5">Findings (C/H/M/L)</th>
                    <th className="px-5 py-2.5">Duration</th>
                    <th className="px-5 py-2.5 text-right">Report</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2D3B4D]/50">
                  {runs.slice(0, 8).map((r) => (
                    <tr key={r.id} className="hover:bg-[#182639]/40">
                      <td className="px-5 py-3 font-semibold text-white">
                        {r.projectName}
                        <span className="ml-2 font-mono text-[10px] text-[#A2AFC0]">
                          {r.projectType}
                        </span>
                      </td>
                      <td className="px-5 py-3 font-mono text-[#CBD5E1]">{r.inputMethod}</td>
                      <td className="px-5 py-3 font-mono font-bold text-[#25E3A2]">
                        {r.readinessScore}%
                      </td>
                      <td className="px-5 py-3 font-mono">
                        <span className="text-[#FF6977]">{r.criticalCount}C</span>{' '}
                        <span className="text-[#FFAD65]">{r.highCount}H</span>{' '}
                        <span className="text-[#F4D06B]">{r.mediumCount}M</span>{' '}
                        <span className="text-[#B2BFCD]">{r.lowCount}L</span>
                      </td>
                      <td className="px-5 py-3 font-mono text-[#A2AFC0]">{r.durationMs} ms</td>
                      <td className="px-5 py-3 text-right">
                        <Link
                          href={`/runs/${r.id}`}
                          className="vt-btn-secondary px-3 py-1 text-[11px] font-semibold"
                        >
                          Open
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
