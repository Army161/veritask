'use client';

import React, { Suspense, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import {
  ArrowRight,
  Award,
  Check,
  CheckCircle2,
  Cloud,
  Code2,
  Database,
  FileCode2,
  FileText,
  FlaskConical,
  FolderOpen,
  Gauge,
  GitBranch,
  Globe,
  Image as ImageIcon,
  Layers,
  Link2,
  Lock,
  Network,
  Play,
  Plus,
  Rocket,
  Shield,
  ShieldCheck,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { ReadinessRing } from '@/components/ReadinessRing';
import { ALL_AGENTS, type AgentName, type VerificationRun } from '@/lib/types';

type InputMode = 'zip' | 'folder' | 'paste' | 'fixture_v1' | 'fixture_v2';

const AGENT_CARDS: {
  name: AgentName;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
  staticSupported: boolean;
}[] = [
  { name: 'VeriCode', desc: 'Code quality, errors, and best practices', icon: Code2, staticSupported: true },
  { name: 'VeriSecurity', desc: 'Vulnerabilities, secrets, and security risks', icon: Shield, staticSupported: true },
  { name: 'VeriDesign', desc: 'UI/UX markup, a11y alt tags, and layout', icon: ImageIcon, staticSupported: true },
  { name: 'VeriFunction', desc: 'Features, workflows, and user journeys (Worker)', icon: Play, staticSupported: false },
  { name: 'VeriDatabase', desc: 'Schema, RLS policies, and data integrity', icon: Database, staticSupported: true },
  { name: 'VeriAPI', desc: 'Endpoints, webhooks, CORS, and auth', icon: Network, staticSupported: true },
  { name: 'VeriPerformance', desc: 'Speed, Web Vitals, and bottlenecks (Worker)', icon: Gauge, staticSupported: false },
  { name: 'VeriArchitecture', desc: 'Structure, modularity, and repo hygiene', icon: Layers, staticSupported: true },
  { name: 'VeriSpec', desc: 'Requirements vs. implementation coverage', icon: FileText, staticSupported: true },
  { name: 'VeriDeploy', desc: 'Deployment, lockfiles, and debug config', icon: Rocket, staticSupported: true },
  { name: 'VeriFix', desc: 'Generate targeted AI correction prompts', icon: Wrench, staticSupported: true },
  { name: 'VeriProof', desc: 'Scoped verification receipt and evidence', icon: Award, staticSupported: true },
];

const WHAT_WE_VERIFY = [
  'Code correctness & error handling',
  'Security & secret pattern scanning',
  'Database RLS & migration safety',
  'API webhook & CORS validation',
  'UI/UX static accessibility checks',
  'Architecture & repo hygiene',
  'Requirements & spec coverage',
  'Deployment & lockfile readiness',
  'Actionable AI correction prompts',
  'Cryptographic scoped receipt',
];

function VerifyProjectContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const [projectName, setProjectName] = useState(
    searchParams.get('project') || ''
  );
  const [projectType, setProjectType] = useState(
    searchParams.get('type') || 'Web App (Next.js / TypeScript)'
  );
  const [projectVersion, setProjectVersion] = useState('v1.0.0');
  const [inputMode, setInputMode] = useState<InputMode>(
    searchParams.get('fixture') === 'v2'
      ? 'fixture_v2'
      : searchParams.get('fixture') === 'v1'
        ? 'fixture_v1'
        : 'zip'
  );
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [folderFiles, setFolderFiles] = useState<{ path: string; content: string }[]>([]);
  const [pastedFiles, setPastedFiles] = useState<{ path: string; content: string }[]>([
    {
      path: 'supabase/migrations/001.sql',
      content:
        'CREATE TABLE users (id uuid primary key, email text);\nCREATE TABLE projects (id uuid primary key, owner_id uuid, name text);',
    },
  ]);
  const [showSpecBox, setShowSpecBox] = useState(false);
  const [specText, setSpecText] = useState('');
  const [selectedScope, setSelectedScope] = useState<AgentName[]>(ALL_AGENTS);
  const [error, setError] = useState('');
  const [phase, setPhase] = useState<'setup' | 'running' | 'complete'>('setup');
  const [completedRun, setCompletedRun] = useState<VerificationRun | null>(null);

  const fixtureParam = searchParams.get('fixture');
  const projectParam = searchParams.get('project');

  useEffect(() => {
    setPhase('setup');
    setCompletedRun(null);
    if (projectParam) setProjectName(projectParam);
    if (fixtureParam === 'v2') {
      setInputMode('fixture_v2');
      setProjectVersion('v1.1.0-post-fix');
    } else if (fixtureParam === 'v1') {
      setInputMode('fixture_v1');
      setProjectVersion('v1.0.0-initial');
    }
  }, [fixtureParam, projectParam]);

  useEffect(() => {
    if (inputMode === 'fixture_v1' && !projectName) {
      setProjectName('Sample SaaS Fixture');
      setProjectVersion('v1.0.0-initial');
    } else if (inputMode === 'fixture_v2') {
      if (!projectName) setProjectName('Sample SaaS Fixture');
      setProjectVersion('v1.1.0-post-fix');
    }
  }, [inputMode, projectName]);

  function toggleAgent(name: AgentName) {
    setSelectedScope((prev) =>
      prev.includes(name) ? prev.filter((a) => a !== name) : [...prev, name]
    );
  }

  function toggleAllAgents() {
    setSelectedScope((prev) => (prev.length === ALL_AGENTS.length ? [] : ALL_AGENTS));
  }

  async function handleFolderSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const fileList = e.target.files;
    if (!fileList) return;
    const collected: { path: string; content: string }[] = [];
    const skip = ['node_modules/', '.git/', '.next/', 'dist/', 'build/', '__pycache__/'];
    for (const file of Array.from(fileList)) {
      const rel = (file.webkitRelativePath || file.name).replace(/\\/g, '/');
      if (skip.some((s) => rel.includes(s))) continue;
      if (file.size > 256 * 1024) continue;
      try {
        const text = await file.text();
        if (text.includes('\0')) continue;
        collected.push({ path: rel, content: text });
      } catch {
        // skip unreadable files
      }
      if (collected.length >= 250) break;
    }
    setFolderFiles(collected);
    if (!projectName && collected.length > 0) {
      const firstSeg = collected[0].path.split('/')[0];
      if (firstSeg) setProjectName(firstSeg);
    }
  }

  async function handleStartVerification(e: React.FormEvent) {
    e.preventDefault();
    setError('');

    const effectiveName =
      projectName.trim() ||
      (inputMode === 'fixture_v1' || inputMode === 'fixture_v2'
        ? 'Sample SaaS Fixture'
        : '');

    if (!effectiveName) {
      setError('Please enter a project name.');
      return;
    }
    if (selectedScope.length === 0) {
      setError('Select at least one verification module.');
      return;
    }
    if (inputMode === 'zip' && !zipFile) {
      setError('Please select a ZIP archive (or switch to Paste Code / Sample Fixture).');
      return;
    }
    if (inputMode === 'folder' && folderFiles.length === 0) {
      setError('Please select a local folder with readable source files.');
      return;
    }

    setPhase('running');
    try {
      let res: Response;
      if (inputMode === 'zip' && zipFile) {
        const fd = new FormData();
        fd.append('archive', zipFile);
        fd.append('projectName', effectiveName);
        fd.append('projectType', projectType);
        fd.append('projectVersion', projectVersion);
        fd.append('scope', JSON.stringify(selectedScope));
        if (specText.trim()) fd.append('specText', specText.trim());
        res = await fetch('/api/scan', { method: 'POST', body: fd });
      } else {
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: inputMode,
            projectName: effectiveName,
            projectType,
            projectVersion,
            scope: selectedScope,
            specText: specText.trim() || undefined,
            files:
              inputMode === 'folder'
                ? folderFiles
                : inputMode === 'paste'
                  ? pastedFiles.filter((f) => f.path.trim() && f.content.trim())
                  : undefined,
          }),
        });
      }

      const data = (await res.json()) as { run?: VerificationRun; error?: string };
      if (!res.ok || !data.run) {
        setError(data.error || 'Verification failed.');
        setPhase('setup');
        return;
      }

      setCompletedRun(data.run);
      setPhase('complete');
    } catch {
      setError('Network error during verification.');
      setPhase('setup');
    }
  }

  return (
    <AppShell
      breadcrumb={
        <span>
          Workspace &rsaquo; <strong className="text-white">Verify Project</strong>
        </span>
      }
    >
      {/* Live / Completed Pipeline View matching Reference 05 */}
      {phase !== 'setup' ? (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-2xl font-bold text-white">
                {completedRun?.projectName || projectName || 'Verifying Project'}
              </h1>
              <p className="text-xs text-[#A2AFC0]">
                {projectType} · {projectVersion} ·{' '}
                {completedRun
                  ? `Completed in ${completedRun.durationMs} ms · ${completedRun.filesScanned} files scanned`
                  : 'Running deterministic static verification modules…'}
              </p>
            </div>
            <div className="flex gap-2.5">
              {completedRun && (
                <button
                  type="button"
                  onClick={() => router.push(`/runs/${completedRun.id}`)}
                  className="vt-btn-primary px-5 py-2.5 text-sm inline-flex items-center gap-2"
                >
                  <span>Open Full Verification Report</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setPhase('setup');
                  setCompletedRun(null);
                }}
                className="vt-btn-secondary px-4 py-2.5 text-sm font-semibold"
              >
                New Scan
              </button>
            </div>
          </div>

          <div className="grid lg:grid-cols-12 gap-6">
            {/* Left 8 cols: Status banner + 12-agent Verification Pipeline */}
            <div className="lg:col-span-8 space-y-5">
              <div className="vt-card p-5 flex flex-wrap items-center gap-6">
                <ReadinessRing
                  score={completedRun ? completedRun.readinessScore : 0}
                  hasCritical={(completedRun?.criticalCount ?? 0) > 0}
                  size={104}
                  label={completedRun ? 'READINESS' : 'SCANNING'}
                />
                <div className="flex-1 min-w-[220px] space-y-2">
                  <h2 className="text-lg font-bold text-[#25E3A2]">
                    {completedRun
                      ? 'Verification complete'
                      : 'Running bounded static verification…'}
                  </h2>
                  <p className="text-xs text-[#A2AFC0]">
                    {completedRun
                      ? `Evaluated ${completedRun.checksTotal} static checks across ${completedRun.filesScanned} files (${completedRun.findings.length} suspected findings).`
                      : 'Reading archive in memory with zero code execution and strict path safety checks.'}
                  </p>
                  {completedRun && (
                    <div className="flex flex-wrap gap-2 pt-1 text-xs">
                      <span className="rounded-md bg-[#FF6977]/15 px-2.5 py-1 text-[#FF6977] font-semibold">
                        {completedRun.criticalCount} Critical
                      </span>
                      <span className="rounded-md bg-[#FFAD65]/15 px-2.5 py-1 text-[#FFAD65] font-semibold">
                        {completedRun.highCount} High
                      </span>
                      <span className="rounded-md bg-[#F4D06B]/15 px-2.5 py-1 text-[#F4D06B] font-semibold">
                        {completedRun.mediumCount} Medium
                      </span>
                      <span className="rounded-md bg-[#25E3A2]/15 px-2.5 py-1 text-[#25E3A2] font-semibold">
                        {completedRun.checksPassed} Passed
                      </span>
                    </div>
                  )}
                </div>
              </div>

              <div className="vt-card overflow-hidden">
                <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#2D3B4D]/70">
                  <h3 className="text-sm font-bold text-white">Verification Pipeline</h3>
                  <span className="text-xs text-[#A2AFC0]">
                    {completedRun
                      ? `${completedRun.agents.filter((a) => a.status === 'completed' || a.status === 'warning').length} executed · ${completedRun.agents.filter((a) => a.status === 'not_run').length} require dynamic worker`
                      : 'Executing static checks'}
                  </span>
                </div>
                <div className="divide-y divide-[#2D3B4D]/50">
                  {(completedRun?.agents ?? []).map((agent) => (
                    <div
                      key={agent.name}
                      className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-sm"
                    >
                      <div className="min-w-[200px]">
                        <div className="font-semibold text-white">{agent.name}</div>
                        <div className="text-xs text-[#A2AFC0]">{agent.description}</div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {agent.tools.map((t) => (
                          <span
                            key={t}
                            className="rounded-md border border-[#2D3B4D] bg-[#0D1522] px-2 py-0.5 text-[11px] text-[#CBD5E1]"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                      <div className="text-right">
                        {agent.status === 'completed' && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#25E3A2]/15 px-2.5 py-0.5 text-xs font-semibold text-[#25E3A2]">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            Completed ({agent.checksRun})
                          </span>
                        )}
                        {agent.status === 'warning' && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#F4D06B]/15 px-2.5 py-0.5 text-xs font-semibold text-[#F4D06B]">
                            Warning ({agent.findings} issues)
                          </span>
                        )}
                        {agent.status === 'not_run' && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#1D2B3E] px-2.5 py-0.5 text-xs font-medium text-[#A2AFC0]">
                            Not Run (Worker Req.)
                          </span>
                        )}
                        {agent.status === 'not_applicable' && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#1D2B3E] px-2.5 py-0.5 text-xs text-[#A2AFC0]">
                            Excluded
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Right 4 cols: Evidence Stream + Verification Environment */}
            <div className="lg:col-span-4 space-y-5">
              <div className="vt-card p-5 space-y-3">
                <h3 className="text-sm font-bold text-white flex items-center justify-between">
                  <span>Evidence Stream</span>
                  <span className="text-[11px] font-mono text-[#25E3A2]">Deterministic</span>
                </h3>
                <div className="space-y-3 max-h-[340px] overflow-y-auto pr-1">
                  {(completedRun?.evidenceStream ?? []).map((ev, i) => (
                    <div key={i} className="flex gap-2.5 text-xs">
                      <span
                        className={`mt-1.5 h-2 w-2 rounded-full shrink-0 ${
                          ev.level === 'success'
                            ? 'bg-[#25E3A2]'
                            : ev.level === 'warning'
                              ? 'bg-[#F4D06B]'
                              : 'bg-[#60A5FA]'
                        }`}
                      />
                      <div>
                        <div className="font-semibold text-white">{ev.title}</div>
                        <div className="text-[#A2AFC0]">{ev.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="vt-card-emerald p-5 space-y-2.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-white">Verification Environment</span>
                  <span className="rounded-full bg-[#10382F] border border-[#25E3A2]/40 px-2 py-0.5 text-[10px] font-semibold text-[#25E3A2]">
                    Read-Only Memory
                  </span>
                </div>
                {[
                  'In-memory archive reader (zero disk extraction)',
                  'Zero code execution on server or host',
                  'No access to production credentials',
                  'Source text redacted in findings to prevent leaks',
                ].map((item) => (
                  <div key={item} className="flex items-center gap-2 text-[#CBD5E1]">
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#25E3A2] shrink-0" />
                    <span>{item}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* Setup View matching Reference 04 */
        <form onSubmit={handleStartVerification} className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 space-y-6">
            <div>
              <p className="text-xs font-semibold text-[#25E3A2]">VeriTask Static Engine</p>
              <h1 className="mt-1 text-2xl sm:text-3xl font-bold text-white">
                Create a verification run
              </h1>
              <p className="mt-1 text-sm text-[#A2AFC0]">
                Add your project, choose what to verify, and get independent static analysis with paste-ready AI correction prompts.
              </p>

              {/* 3-step stepper */}
              <div className="mt-5 flex flex-wrap items-center gap-3 text-xs">
                <span className="inline-flex items-center gap-2 text-white font-semibold">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#25E3A2] text-[#06221B] font-bold">
                    1
                  </span>
                  Set up project
                </span>
                <span className="h-px w-8 bg-[#2D3B4D]" />
                <span className="inline-flex items-center gap-2 text-[#A2AFC0]">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#1D2B3E] font-bold">
                    2
                  </span>
                  Run verification
                </span>
                <span className="h-px w-8 bg-[#2D3B4D]" />
                <span className="inline-flex items-center gap-2 text-[#A2AFC0]">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#1D2B3E] font-bold">
                    3
                  </span>
                  Get results
                </span>
              </div>
            </div>

            {/* 1. Project Details */}
            <div className="space-y-3">
              <h2 className="text-sm font-bold text-white">1. Project details</h2>
              <div className="grid sm:grid-cols-12 gap-3">
                <div className="sm:col-span-6">
                  <label htmlFor="projectName" className="block text-xs text-[#A2AFC0] mb-1">
                    Project name *
                  </label>
                  <input
                    id="projectName"
                    type="text"
                    maxLength={100}
                    required
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                    placeholder="My SaaS Application"
                    className="vt-input w-full px-3.5 py-2.5 text-sm"
                  />
                </div>
                <div className="sm:col-span-4">
                  <label htmlFor="projectType" className="block text-xs text-[#A2AFC0] mb-1">
                    Project type
                  </label>
                  <select
                    id="projectType"
                    value={projectType}
                    onChange={(e) => setProjectType(e.target.value)}
                    className="vt-input w-full px-3 py-2.5 text-sm"
                  >
                    <option>Web App (Next.js / TypeScript)</option>
                    <option>Full-Stack SaaS</option>
                    <option>API / Backend (Python / Node)</option>
                    <option>Library / CLI</option>
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label htmlFor="projectVersion" className="block text-xs text-[#A2AFC0] mb-1">
                    Version
                  </label>
                  <input
                    id="projectVersion"
                    type="text"
                    maxLength={32}
                    value={projectVersion}
                    onChange={(e) => setProjectVersion(e.target.value)}
                    className="vt-input w-full px-3 py-2.5 text-sm font-mono"
                  />
                </div>
              </div>
            </div>

            {/* 2. Add your project (matching Reference 04 3x3 grid!) */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-white">2. Add your project</h2>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setInputMode('fixture_v1')}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold inline-flex items-center gap-1.5 ${
                      inputMode === 'fixture_v1'
                        ? 'border-[#25E3A2] bg-[#10382F] text-[#25E3A2]'
                        : 'border-[#2D3B4D] bg-[#131E2D] text-[#A2AFC0] hover:text-white'
                    }`}
                  >
                    <FlaskConical className="h-3.5 w-3.5" />
                    Sample Fixture V1 (With Issues)
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('fixture_v2')}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold inline-flex items-center gap-1.5 ${
                      inputMode === 'fixture_v2'
                        ? 'border-[#25E3A2] bg-[#10382F] text-[#25E3A2]'
                        : 'border-[#2D3B4D] bg-[#131E2D] text-[#A2AFC0] hover:text-white'
                    }`}
                  >
                    <FlaskConical className="h-3.5 w-3.5" />
                    Sample Fixture V2 (Fixed)
                  </button>
                </div>
              </div>

              <div className="grid sm:grid-cols-3 gap-3">
                {/* Active: Upload ZIP */}
                <button
                  type="button"
                  onClick={() => setInputMode('zip')}
                  className={`text-left rounded-xl p-3.5 border transition-all ${
                    inputMode === 'zip'
                      ? 'bg-[#10382F]/55 border-[#25E3A2]'
                      : 'bg-[#131E2D] border-[#2D3B4D] hover:border-[#415773]'
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-2">
                      <Upload className="h-4 w-4 text-[#25E3A2]" />
                      <span className="text-xs font-bold text-white">Upload ZIP</span>
                    </div>
                    <span className="rounded bg-[#25E3A2]/20 px-1.5 py-0.5 text-[10px] font-semibold text-[#25E3A2]">
                      Recommended
                    </span>
                  </div>
                  <p className="text-[11px] text-[#A2AFC0]">
                    Upload your full project archive (max 12 MiB).
                  </p>
                </button>

                {/* Active: Select local folder */}
                <button
                  type="button"
                  onClick={() => setInputMode('folder')}
                  className={`text-left rounded-xl p-3.5 border transition-all ${
                    inputMode === 'folder'
                      ? 'bg-[#10382F]/55 border-[#25E3A2]'
                      : 'bg-[#131E2D] border-[#2D3B4D] hover:border-[#415773]'
                  }`}
                >
                  <div className="flex items-center gap-2 mb-1.5">
                    <FolderOpen className="h-4 w-4 text-[#25E3A2]" />
                    <span className="text-xs font-bold text-white">Select local folder</span>
                  </div>
                  <p className="text-[11px] text-[#A2AFC0]">
                    Pick a project folder directly from your device.
                  </p>
                </button>

                {/* Active: Paste code */}
                <button
                  type="button"
                  onClick={() => setInputMode('paste')}
                  className={`text-left rounded-xl p-3.5 border transition-all ${
                    inputMode === 'paste'
                      ? 'bg-[#10382F]/55 border-[#25E3A2]'
                      : 'bg-[#131E2D] border-[#2D3B4D] hover:border-[#415773]'
                  }`}
                >
                  <div className="flex items-center gap-2 mb-1.5">
                    <FileCode2 className="h-4 w-4 text-[#25E3A2]" />
                    <span className="text-xs font-bold text-white">Paste code</span>
                  </div>
                  <p className="text-[11px] text-[#A2AFC0]">
                    Paste one or multiple source files directly.
                  </p>
                </button>

                {/* Active addon: Upload project specification */}
                <button
                  type="button"
                  onClick={() => setShowSpecBox(!showSpecBox)}
                  className={`text-left rounded-xl p-3.5 border transition-all ${
                    showSpecBox
                      ? 'bg-[#10382F]/40 border-[#25E3A2]/70'
                      : 'bg-[#131E2D] border-[#2D3B4D] hover:border-[#415773]'
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-2">
                      <FileText className="h-4 w-4 text-[#25E3A2]" />
                      <span className="text-xs font-bold text-white">Project specification</span>
                    </div>
                    <span className="text-[10px] text-[#25E3A2]">
                      {showSpecBox ? 'Added' : 'Optional'}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#A2AFC0]">
                    Add PRD or requirements for VeriSpec coverage.
                  </p>
                </button>

                {/* Available: Install MCP Server (links to /integrations) */}
                <Link
                  href="/integrations"
                  className="text-left rounded-xl p-3.5 border border-[#25E3A2]/45 bg-[#10382F]/35 hover:border-[#25E3A2] transition-all"
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-2">
                      <Link2 className="h-4 w-4 text-[#25E3A2]" />
                      <span className="text-xs font-bold text-white">Install MCP server</span>
                    </div>
                    <span className="rounded bg-[#25E3A2]/20 px-1.5 py-0.5 text-[10px] font-semibold text-[#25E3A2]">
                      Available
                    </span>
                  </div>
                  <p className="text-[11px] text-[#CBD5E1]">
                    Connect Claude Code, Claude Desktop, or Cursor via Streamable HTTP or stdio.
                  </p>
                </Link>

                {/* Planned / Connector-gated cards (explicitly labeled per DESIGN.md) */}
                {[
                  { icon: GitBranch, title: 'Connect GitHub', desc: 'Link repo for push triggers (Connector)', href: '/integrations' },
                  { icon: Globe, title: 'Website URL', desc: 'Live browser check (Worker V0.3+)', href: '/integrations' },
                  { icon: ImageIcon, title: 'Upload screenshots', desc: 'Visual diff review (Worker V0.3+)', href: '/integrations' },
                  { icon: Cloud, title: 'Preview environment', desc: 'Staging E2E test runner (Worker V0.3+)', href: '/integrations' },
                ].map((planned) => {
                  const Icon = planned.icon;
                  return (
                    <Link
                      key={planned.title}
                      href={planned.href}
                      className="text-left rounded-xl p-3.5 border border-[#2D3B4D]/70 bg-[#101926] opacity-80 hover:opacity-100 hover:border-[#415773] transition-all"
                    >
                      <div className="flex items-center justify-between mb-1.5">
                        <div className="flex items-center gap-2">
                          <Icon className="h-4 w-4 text-[#A2AFC0]" />
                          <span className="text-xs font-bold text-[#CBD5E1]">{planned.title}</span>
                        </div>
                        <span className="rounded bg-[#1D2B3E] px-1.5 py-0.5 text-[9px] font-semibold text-[#A2AFC0]">
                          Planned
                        </span>
                      </div>
                      <p className="text-[11px] text-[#A2AFC0]">{planned.desc}</p>
                    </Link>
                  );
                })}
              </div>

              {/* Active input drawer */}
              <div className="vt-card p-4 space-y-3">
                {inputMode === 'zip' && (
                  <div>
                    <input
                      ref={zipInputRef}
                      type="file"
                      accept=".zip,application/zip"
                      className="hidden"
                      onChange={(e) => {
                        const file = e.target.files?.[0] ?? null;
                        setZipFile(file);
                        if (file && !projectName) {
                          setProjectName(file.name.replace(/\.zip$/i, ''));
                        }
                      }}
                    />
                    <div
                      onClick={() => zipInputRef.current?.click()}
                      className="cursor-pointer rounded-xl border border-dashed border-[#2D3B4D] hover:border-[#25E3A2] bg-[#0D1522] p-6 text-center transition-colors"
                    >
                      <Upload className="h-7 w-7 text-[#25E3A2] mx-auto mb-2" />
                      {zipFile ? (
                        <div>
                          <p className="text-sm font-bold text-white">{zipFile.name}</p>
                          <p className="text-xs text-[#25E3A2] mt-0.5">
                            {(zipFile.size / 1024).toFixed(1)} KiB · Ready for bounded in-memory scan
                          </p>
                        </div>
                      ) : (
                        <div>
                          <p className="text-sm font-semibold text-white">
                            Click to choose a ZIP archive
                          </p>
                          <p className="text-xs text-[#A2AFC0] mt-1">
                            Max 12 MiB · Up to 1,500 files · Binary &amp; dependency folders automatically skipped
                          </p>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {inputMode === 'folder' && (
                  <div className="space-y-3">
                    <input
                      ref={folderInputRef}
                      type="file"
                      multiple
                      webkitdirectory=""
                      className="hidden"
                      onChange={handleFolderSelect}
                    />
                    <button
                      type="button"
                      onClick={() => folderInputRef.current?.click()}
                      className="vt-btn-secondary w-full py-4 text-sm font-semibold flex items-center justify-center gap-2"
                    >
                      <FolderOpen className="h-4 w-4 text-[#25E3A2]" />
                      <span>
                        {folderFiles.length > 0
                          ? `Selected ${folderFiles.length} source files (click to change)`
                          : 'Choose local project folder'}
                      </span>
                    </button>
                  </div>
                )}

                {inputMode === 'paste' && (
                  <div className="space-y-3">
                    {pastedFiles.map((file, idx) => (
                      <div key={idx} className="rounded-lg border border-[#2D3B4D] bg-[#0D1522] p-3 space-y-2">
                        <div className="flex items-center gap-2">
                          <input
                            type="text"
                            value={file.path}
                            onChange={(e) => {
                              const next = [...pastedFiles];
                              next[idx].path = e.target.value;
                              setPastedFiles(next);
                            }}
                            placeholder="src/app.ts"
                            className="vt-input flex-1 px-2.5 py-1.5 text-xs font-mono"
                          />
                          {pastedFiles.length > 1 && (
                            <button
                              type="button"
                              onClick={() =>
                                setPastedFiles(pastedFiles.filter((_, i) => i !== idx))
                              }
                              className="p-1.5 text-[#A2AFC0] hover:text-[#FF6977]"
                              aria-label="Remove file"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          )}
                        </div>
                        <textarea
                          rows={5}
                          value={file.content}
                          onChange={(e) => {
                            const next = [...pastedFiles];
                            next[idx].content = e.target.value;
                            setPastedFiles(next);
                          }}
                          placeholder="Paste source code here…"
                          className="vt-input w-full p-2.5 text-xs font-mono"
                        />
                      </div>
                    ))}
                    <button
                      type="button"
                      onClick={() =>
                        setPastedFiles([
                          ...pastedFiles,
                          { path: `src/file${pastedFiles.length + 1}.ts`, content: '' },
                        ])
                      }
                      className="vt-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add another file
                    </button>
                  </div>
                )}

                {(inputMode === 'fixture_v1' || inputMode === 'fixture_v2') && (
                  <div className="rounded-lg border border-[#25E3A2]/35 bg-[#10382F]/35 p-4 text-xs text-[#CBD5E1] space-y-1.5">
                    <div className="font-bold text-[#25E3A2] flex items-center gap-2">
                      <FlaskConical className="h-4 w-4" />
                      <span>
                        {inputMode === 'fixture_v1'
                          ? 'Synthetic Test Fixture V1 (Initial — Contains Intentional Issues)'
                          : 'Synthetic Test Fixture V2 (Post-Fix — Issues Resolved for Re-Verification)'}
                      </span>
                    </div>
                    <p>
                      This is a built-in synthetic test fixture (not a customer project) designed to test the full VeriTask Build → Verify → Diagnose → Correct → Re-verify → Record loop. Run V1 first, then run V2 with the same project name to compare!
                    </p>
                  </div>
                )}

                {showSpecBox && (
                  <div className="pt-2 border-t border-[#2D3B4D]/60">
                    <label className="block text-xs font-semibold text-white mb-1.5">
                      Project Specification / Requirements (Optional — checked by VeriSpec)
                    </label>
                    <textarea
                      rows={3}
                      value={specText}
                      onChange={(e) => setSpecText(e.target.value)}
                      placeholder="- User authentication and ownership isolation&#10;- Stripe webhook signature verification&#10;- Accessible navigation"
                      className="vt-input w-full p-2.5 text-xs"
                    />
                  </div>
                )}
              </div>
            </div>

            {/* 3. Verification Scope (all 12 agents matching Reference 04) */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-bold text-white">3. Verification scope</h2>
                  <p className="text-xs text-[#A2AFC0]">
                    Choose which specialized verification modules to include.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={toggleAllAgents}
                  className="text-xs font-semibold text-[#25E3A2] hover:underline"
                >
                  {selectedScope.length === ALL_AGENTS.length ? 'Deselect all' : 'Select all'}
                </button>
              </div>

              <div className="grid sm:grid-cols-3 gap-2.5">
                {AGENT_CARDS.map((agent) => {
                  const Icon = agent.icon;
                  const active = selectedScope.includes(agent.name);
                  return (
                    <button
                      key={agent.name}
                      type="button"
                      onClick={() => toggleAgent(agent.name)}
                      className={`text-left rounded-xl p-3 border transition-all ${
                        active
                          ? 'bg-[#131E2D] border-[#25E3A2]/50'
                          : 'bg-[#0F1724] border-[#2D3B4D]/70 opacity-65'
                      }`}
                    >
                      <div className="flex items-center justify-between mb-1">
                        <div className="flex items-center gap-2">
                          <Icon className="h-4 w-4 text-[#25E3A2]" />
                          <span className="text-xs font-bold text-white">{agent.name}</span>
                        </div>
                        <span
                          className={`flex h-4 w-4 items-center justify-center rounded border ${
                            active
                              ? 'bg-[#25E3A2] border-[#25E3A2] text-[#06221B]'
                              : 'border-[#415773]'
                          }`}
                        >
                          {active && <Check className="h-3 w-3 stroke-[3]" />}
                        </span>
                      </div>
                      <p className="text-[11px] text-[#A2AFC0] leading-snug">{agent.desc}</p>
                    </button>
                  );
                })}
              </div>
            </div>

            {error && (
              <div className="rounded-xl border border-[#FF6977]/45 bg-[#FF6977]/10 px-4 py-3 text-xs text-[#FF6977]">
                {error}
              </div>
            )}

            {/* Security banner + Submit CTA */}
            <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
              <div className="flex-1 min-w-[260px] rounded-xl border border-[#25E3A2]/30 bg-[#10382F]/35 px-4 py-3 flex items-start gap-3">
                <Lock className="h-4 w-4 text-[#25E3A2] shrink-0 mt-0.5" />
                <div className="text-xs">
                  <div className="font-bold text-white">Security &amp; isolation</div>
                  <p className="text-[#A2AFC0]">
                    Uploaded source is read in memory only — never executed, never extracted to disk, and secrets are redacted from findings.
                  </p>
                </div>
              </div>

              <button
                type="submit"
                className="vt-btn-primary px-7 py-3.5 text-sm inline-flex items-center gap-2 shrink-0"
              >
                <ShieldCheck className="h-5 w-5" />
                <span>Verify My Project</span>
                <ArrowRight className="h-4 w-4" />
              </button>
            </div>
          </div>

          {/* Right sidebar matching Reference 04 */}
          <div className="lg:col-span-4 space-y-5">
            <div className="vt-card p-5 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-[#25E3A2]" />
                <h2 className="text-base font-bold text-white">What we can verify</h2>
              </div>
              <p className="text-xs text-[#A2AFC0]">
                Deterministic static checks across code, security, database, API, design, architecture, and deployment.
              </p>
              <ul className="space-y-2 pt-1 text-xs text-[#CBD5E1]">
                {WHAT_WE_VERIFY.map((item) => (
                  <li key={item} className="flex items-center justify-between gap-2 py-1 border-b border-[#2D3B4D]/40 last:border-0">
                    <span>{item}</span>
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#25E3A2] shrink-0" />
                  </li>
                ))}
              </ul>
            </div>

            <div className="vt-card p-5 space-y-3">
              <h2 className="text-sm font-bold text-white">How it works</h2>
              <ol className="space-y-2.5 text-xs text-[#A2AFC0]">
                {[
                  'Add your project (upload ZIP, folder, or paste code)',
                  'Choose verification scope across 12 modules',
                  'VeriTask runs deterministic read-only checks',
                  'Review evidence and copy AI correction prompts',
                  'Apply fixes and re-verify to compare before/after',
                ].map((step, i) => (
                  <li key={step} className="flex items-start gap-2.5">
                    <span className="flex h-5 w-5 items-center justify-center rounded-full bg-[#10382F] text-[10px] font-bold text-[#25E3A2] shrink-0">
                      {i + 1}
                    </span>
                    <span className="text-[#CBD5E1]">{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </form>
      )}
    </AppShell>
  );
}

export default function VerifyPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-[#0B111D] flex items-center justify-center text-sm text-[#A2AFC0]">
          Loading verification workspace…
        </div>
      }
    >
      <VerifyProjectContent />
    </Suspense>
  );
}
