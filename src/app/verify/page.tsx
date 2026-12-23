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
  Copy,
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
  Terminal,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { useAuth } from '@/components/AuthProvider';
import { ReadinessRing } from '@/components/ReadinessRing';
import { AGENT_REGISTRY } from '@/lib/agents/registry';
import { ALL_AGENTS, type AgentName, type VerificationRun } from '@/lib/types';

type IntakeMode =
  | 'zip'
  | 'folder'
  | 'paste'
  | 'url'
  | 'screenshots'
  | 'spec'
  | 'github'
  | 'mcp'
  | 'preview'
  | 'fixture_v1'
  | 'fixture_v2';

const AGENT_ICONS: Record<AgentName, React.ComponentType<{ className?: string }>> = {
  VeriCode: Code2,
  VeriSecurity: Shield,
  VeriDesign: ImageIcon,
  VeriFunction: Play,
  VeriDatabase: Database,
  VeriAPI: Network,
  VeriPerformance: Gauge,
  VeriArchitecture: Layers,
  VeriSpec: FileText,
  VeriDeploy: Rocket,
  VeriDeps: FileCode2,
  VeriChain: Link2,
  VeriQuantum: FlaskConical,
  VeriFix: Wrench,
  VeriProof: Award,
};

const WHAT_WE_VERIFY = [
  'Code correctness & error handling',
  'Security, secrets & live HTTP headers',
  'Live routes, broken links & workflows',
  'WCAG 2.1 AA markup & UI screenshots',
  'Database RLS & migration safety',
  'API webhooks, CORS & health contracts',
  'Live TTFB latency & payload budgets',
  'Architecture & GitHub repo hygiene',
  'PRD & specification coverage audit',
  'Deployment, lockfiles & TLS readiness',
  'Actionable AI correction prompts',
  'Cryptographic SHA-256 signed receipt',
];

interface ScreenshotUpload {
  name: string;
  base64: string;
  viewportLabel: 'desktop' | 'mobile' | 'tablet';
  bytes: number;
}

function VerifyProjectContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { refreshUser } = useAuth();
  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const screenshotInputRef = useRef<HTMLInputElement | null>(null);
  const specFileInputRef = useRef<HTMLInputElement | null>(null);

  const [projectName, setProjectName] = useState(searchParams.get('project') || '');
  const [nameManuallyEdited, setNameManuallyEdited] = useState(Boolean(searchParams.get('project')));
  const [projectType, setProjectType] = useState(
    searchParams.get('type') || 'Auto-detect (Recommended)'
  );
  const [projectVersion, setProjectVersion] = useState('v1.0.0');
  const [inputMode, setInputMode] = useState<IntakeMode>(
    searchParams.get('fixture') === 'v2'
      ? 'fixture_v2'
      : searchParams.get('fixture') === 'v1'
        ? 'fixture_v1'
        : 'zip'
  );

  // Mode 1: ZIP
  const [zipFile, setZipFile] = useState<File | null>(null);

  // Mode 2: Local Folder
  const [folderFiles, setFolderFiles] = useState<{ path: string; content: string }[]>([]);

  // Mode 3: Paste Code
  const [pastedFiles, setPastedFiles] = useState<{ path: string; content: string }[]>([
    {
      path: 'supabase/migrations/001.sql',
      content:
        'CREATE TABLE users (id uuid primary key, email text);\nCREATE TABLE projects (id uuid primary key, owner_id uuid, name text);',
    },
  ]);

  // Mode 4: Website URL
  const [websiteUrl, setWebsiteUrl] = useState('');
  const [crawlLinks, setCrawlLinks] = useState(true);
  const [probeSensitive, setProbeSensitive] = useState(true);

  // Mode 5: Screenshots
  const [screenshots, setScreenshots] = useState<ScreenshotUpload[]>([]);

  // Mode 6: Specification (standalone OR attached to any mode)
  const [specText, setSpecText] = useState('');
  const [attachSpec, setAttachSpec] = useState(false);

  // Mode 7: GitHub Repository
  const [githubRepo, setGithubRepo] = useState('');
  const [githubBranch, setGithubBranch] = useState('');
  const [githubToken, setGithubToken] = useState('');

  // Mode 8: MCP Server live check
  const [mcpHealth, setMcpHealth] = useState<{ ok: boolean; version?: string } | null>(null);
  const [mcpCopied, setMcpCopied] = useState(false);

  // Mode 9: Preview / Staging Environment
  const [previewUrl, setPreviewUrl] = useState('');
  const [productionUrl, setProductionUrl] = useState('');
  const [expectedRoutesText, setExpectedRoutesText] = useState('/\n/api/health');
  const [authHeaderName, setAuthHeaderName] = useState('');
  const [authHeaderValue, setAuthHeaderValue] = useState('');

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

  useEffect(() => {
    if (inputMode === 'mcp' && !mcpHealth) {
      fetch('/api/health')
        .then((r) => r.json())
        .then((d: { ok?: boolean; version?: string }) =>
          setMcpHealth({ ok: Boolean(d.ok), version: d.version })
        )
        .catch(() => setMcpHealth({ ok: false }));
    }
  }, [inputMode, mcpHealth]);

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
        // skip binary/unreadable
      }
      if (collected.length >= 300) break;
    }
    setFolderFiles(collected);
    if (!projectName && collected.length > 0) {
      const firstSeg = collected[0].path.split('/')[0];
      if (firstSeg) setProjectName(firstSeg);
    }
  }

  async function handleScreenshotSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const files = e.target.files;
    if (!files) return;
    setError('');
    const allowedMime = new Set(['image/png', 'image/jpeg', 'image/webp']);
    const allowedExt = /\.(png|jpe?g|webp)$/i;
    const rejected: string[] = [];
    const next: ScreenshotUpload[] = [];

    for (const file of Array.from(files).slice(0, 10)) {
      if (!allowedExt.test(file.name) || (file.type && !allowedMime.has(file.type))) {
        rejected.push(file.name);
        continue;
      }
      if (file.size > 5 * 1024 * 1024) {
        rejected.push(`${file.name} (> 5 MiB)`);
        continue;
      }
      const base64 = await new Promise<string>((resolve) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ''));
        reader.readAsDataURL(file);
      });
      next.push({
        name: file.name,
        base64,
        viewportLabel: file.name.toLowerCase().includes('mobile') ? 'mobile' : 'desktop',
        bytes: file.size,
      });
    }

    if (rejected.length > 0) {
      setError(
        `Rejected unsupported screenshot file(s): ${rejected.join(', ')}. Upload PNG, JPEG, or WebP images only (max 5 MiB each).`
      );
    }
    if (next.length > 0) {
      setScreenshots((prev) => [...prev, ...next].slice(0, 10));
      if (!nameManuallyEdited && !projectName) {
        setProjectName('UI Design Review');
      }
    }
    e.target.value = '';
  }

  function resetForNewScan() {
    setPhase('setup');
    setCompletedRun(null);
    setError('');
    setProjectName('');
    setNameManuallyEdited(false);
    setProjectType('Auto-detect (Recommended)');
    setProjectVersion('v1.0.0');
    setZipFile(null);
    setFolderFiles([]);
    setScreenshots([]);
    setWebsiteUrl('');
    setPreviewUrl('');
    setProductionUrl('');
    setGithubRepo('');
    setGithubBranch('');
    setGithubToken('');
    setSpecText('');
    setAttachSpec(false);
    if (zipInputRef.current) zipInputRef.current.value = '';
    if (folderInputRef.current) folderInputRef.current.value = '';
    if (screenshotInputRef.current) screenshotInputRef.current.value = '';
  }

  async function handleSpecFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setSpecText(text.slice(0, 50000));
  }

  async function handleStartVerification(e: React.FormEvent) {
    e.preventDefault();
    setError('');

    if (selectedScope.length === 0) {
      setError('Select at least one verification agent.');
      return;
    }

    let effectiveName = projectName.trim();
    if (!effectiveName) {
      if (inputMode === 'url' && websiteUrl.trim()) {
        effectiveName = websiteUrl.trim().replace(/^https?:\/\//i, '').split('/')[0];
      } else if (inputMode === 'preview' && previewUrl.trim()) {
        effectiveName = previewUrl.trim().replace(/^https?:\/\//i, '').split('/')[0];
      } else if (inputMode === 'github' && githubRepo.trim()) {
        effectiveName = githubRepo.trim().replace(/^https?:\/\/github\.com\//i, '');
      } else if (inputMode === 'screenshots') {
        effectiveName = 'UI Design Screenshots';
      } else if (inputMode === 'spec') {
        effectiveName = 'Project Specification Audit';
      } else if (inputMode === 'fixture_v1' || inputMode === 'fixture_v2' || inputMode === 'mcp') {
        effectiveName = 'Sample SaaS Fixture';
      }
    }

    if (!effectiveName) {
      setError('Please enter a project name.');
      return;
    }

    if (inputMode === 'zip' && !zipFile) {
      setError('Please select a ZIP archive to verify.');
      return;
    }
    if (inputMode === 'folder' && folderFiles.length === 0) {
      setError('Please select a local project folder.');
      return;
    }
    if (inputMode === 'url' && !websiteUrl.trim()) {
      setError('Please enter the website URL you want VeriTask AI agents to verify.');
      return;
    }
    if (inputMode === 'preview' && !previewUrl.trim()) {
      setError('Please enter your preview or staging environment URL.');
      return;
    }
    if (inputMode === 'github' && !githubRepo.trim()) {
      setError('Please enter a GitHub repository (e.g. Army161/veritask).');
      return;
    }
    if (inputMode === 'screenshots' && screenshots.length === 0) {
      setError('Please upload at least one PNG, JPEG, or WebP screenshot.');
      return;
    }
    if (inputMode === 'spec' && specText.trim().length < 20) {
      setError('Please paste or upload a specification / PRD (at least 20 characters).');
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
        if (attachSpec && specText.trim()) fd.append('specText', specText.trim());
        res = await fetch('/api/scan', { method: 'POST', body: fd });
      } else if (inputMode === 'url') {
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'url',
            projectName: effectiveName,
            projectType: 'Live Website',
            projectVersion: projectVersion || 'live',
            url: websiteUrl.trim(),
            crawlLinks,
            probeSensitive,
            scope: selectedScope,
            specText: attachSpec && specText.trim() ? specText.trim() : undefined,
          }),
        });
      } else if (inputMode === 'preview') {
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'preview',
            projectName: effectiveName,
            projectType: 'Preview Environment',
            projectVersion: projectVersion || 'preview',
            previewUrl: previewUrl.trim(),
            productionUrl: productionUrl.trim() || undefined,
            expectedRoutes: expectedRoutesText
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter(Boolean),
            authHeaderName: authHeaderName.trim() || undefined,
            authHeaderValue: authHeaderValue.trim() || undefined,
            scope: selectedScope,
            specText: attachSpec && specText.trim() ? specText.trim() : undefined,
          }),
        });
      } else if (inputMode === 'github') {
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'github',
            projectName: effectiveName,
            projectType: 'GitHub Repository',
            projectVersion: githubBranch.trim() || undefined,
            githubRepo: githubRepo.trim(),
            githubBranch: githubBranch.trim() || undefined,
            githubToken: githubToken.trim() || undefined,
            scope: selectedScope,
            specText: attachSpec && specText.trim() ? specText.trim() : undefined,
          }),
        });
      } else if (inputMode === 'screenshots') {
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'screenshots',
            projectName: effectiveName,
            projectType: 'UI / Design Review',
            projectVersion: projectVersion || 'design-v1',
            screenshots: screenshots.map((s) => ({
              name: s.name,
              base64: s.base64,
              viewportLabel: s.viewportLabel,
            })),
            scope: selectedScope,
            specText: attachSpec && specText.trim() ? specText.trim() : undefined,
          }),
        });
      } else if (inputMode === 'spec') {
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'spec',
            projectName: effectiveName,
            projectType: 'Specification / PRD',
            projectVersion: projectVersion || 'spec-v1',
            specText: specText.trim(),
            scope: selectedScope,
          }),
        });
      } else if (inputMode === 'mcp') {
        // Run live fixture through the verification engine to test MCP pipeline
        res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'fixture_v1',
            projectName: effectiveName,
            projectType: 'MCP Test Verification',
            scope: selectedScope,
          }),
        });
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
            specText: attachSpec && specText.trim() ? specText.trim() : undefined,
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
      void refreshUser();
    } catch {
      setError('Network error during verification.');
      setPhase('setup');
    }
  }

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'https://veritask-lac.vercel.app';
  const claudeMcpCmd = `claude mcp add --transport http veritask ${origin}/api/mcp --header "Authorization: Bearer YOUR_VERITASK_API_KEY"`;

  const INTAKE_CARDS: {
    mode: IntakeMode;
    title: string;
    desc: string;
    badge: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    {
      mode: 'zip',
      title: 'Upload ZIP',
      desc: 'Full project archive (max 12 MiB, zero execution).',
      badge: 'Recommended',
      icon: Upload,
    },
    {
      mode: 'folder',
      title: 'Select local folder',
      desc: 'Choose a project folder directly from your device.',
      badge: 'Live',
      icon: FolderOpen,
    },
    {
      mode: 'paste',
      title: 'Paste code',
      desc: 'Paste one or multiple source files directly.',
      badge: 'Live',
      icon: FileCode2,
    },
    {
      mode: 'url',
      title: 'Enter website URL',
      desc: 'Verify any live site (headers, routes, WCAG, TTFB).',
      badge: 'Live',
      icon: Globe,
    },
    {
      mode: 'screenshots',
      title: 'Upload screenshots',
      desc: 'Audit UI captures for resolution, mobile & asset weight.',
      badge: 'Live',
      icon: ImageIcon,
    },
    {
      mode: 'spec',
      title: 'Upload project specification',
      desc: 'Audit a PRD/spec for security, edge cases & testability.',
      badge: 'Live',
      icon: FileText,
    },
    {
      mode: 'github',
      title: 'Connect GitHub',
      desc: 'Scan any public or private GitHub repo by branch/SHA.',
      badge: 'Live',
      icon: GitBranch,
    },
    {
      mode: 'mcp',
      title: 'Install MCP server',
      desc: 'Connect Claude Code, Cursor & Desktop via /api/mcp.',
      badge: 'Live',
      icon: Link2,
    },
    {
      mode: 'preview',
      title: 'Connect preview environment',
      desc: 'Verify staging URLs with auth headers & prod parity.',
      badge: 'Live',
      icon: Cloud,
    },
  ];

  return (
    <AppShell
      breadcrumb={
        <span>
          Workspace &rsaquo; <strong className="text-white">Verify Project</strong>
        </span>
      }
    >
      {/* Live / Completed Pipeline View */}
      {phase !== 'setup' ? (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-2xl font-bold text-white">
                {completedRun?.projectName || projectName || 'Verifying Project'}
              </h1>
              <p className="text-xs text-[#A2AFC0]">
                {completedRun?.projectType || projectType} ·{' '}
                {completedRun?.projectVersion || projectVersion} ·{' '}
                {completedRun
                  ? `Completed in ${completedRun.durationMs} ms · ${completedRun.checksTotal} checks across ${completedRun.filesScanned} target(s)`
                  : 'Running all 12 specialized VeriTask AI agents…'}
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
                onClick={resetForNewScan}
                className="vt-btn-secondary px-4 py-2.5 text-sm font-semibold"
              >
                New Scan
              </button>
            </div>
          </div>

          <div className="grid lg:grid-cols-12 gap-6">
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
                      ? '12-Agent Verification Complete'
                      : 'Running specialized VeriTask AI agents…'}
                  </h2>
                  <p className="text-xs text-[#A2AFC0]">
                    {completedRun
                      ? `Executed ${completedRun.checksTotal} deterministic checks (${completedRun.findings.length} findings). Mode: ${completedRun.inputMethod}.`
                      : 'Executing SSRF-safe live probes and bounded in-memory analysis with secret redaction.'}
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
                      <span className="rounded-md bg-[#B2BFCD]/15 px-2.5 py-1 text-[#B2BFCD] font-semibold">
                        {completedRun.lowCount} Low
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
                  <h3 className="text-sm font-bold text-white">12-Agent Verification Pipeline</h3>
                  <span className="text-xs text-[#A2AFC0]">
                    {completedRun
                      ? `${completedRun.agents.filter((a) => a.status === 'completed' || a.status === 'warning').length} executed`
                      : 'Running…'}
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
                        <div className="text-xs text-[#A2AFC0]">{agent.role}</div>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {agent.tools.slice(0, 2).map((t) => (
                          <span
                            key={t}
                            className="rounded-md border border-[#2D3B4D] bg-[#0D1522] px-2 py-0.5 text-[10px] text-[#CBD5E1]"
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
                        {agent.status === 'not_applicable' && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#1D2B3E] px-2.5 py-0.5 text-xs text-[#A2AFC0]">
                            N/A for intake
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="lg:col-span-4 space-y-5">
              <div className="vt-card p-5 space-y-3">
                <h3 className="text-sm font-bold text-white flex items-center justify-between">
                  <span>Evidence Stream</span>
                  <span className="text-[11px] font-mono text-[#25E3A2]">Live Log</span>
                </h3>
                <div className="space-y-3 max-h-[380px] overflow-y-auto pr-1">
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
                    Isolated &amp; Safe
                  </span>
                </div>
                {[
                  'In-memory archive & binary reader (zero disk extraction)',
                  'Zero uploaded code execution on server or host',
                  'Strict SSRF firewall blocking private/loopback IPs',
                  'Redacted findings & ephemeral in-memory auth tokens',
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
        /* Setup View — ALL 9 Live Intake Modes + ALL 12 Agents */
        <form onSubmit={handleStartVerification} className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 space-y-6">
            <div>
              <p className="text-xs font-semibold text-[#25E3A2]">
                VeriTask 12-Agent Verification Engine
              </p>
              <h1 className="mt-1 text-2xl sm:text-3xl font-bold text-white">
                Create a verification run
              </h1>
              <p className="mt-1 text-sm text-[#A2AFC0]">
                Choose any of the 9 live intake methods below — upload code, enter a website or preview URL, scan a GitHub repo, audit screenshots, or verify a PRD.
              </p>
            </div>

            {/* 1. Project details */}
            <div className="space-y-3">
              <h2 className="text-sm font-bold text-white">1. Project details</h2>
              <div className="grid sm:grid-cols-12 gap-3">
                <div className="sm:col-span-6">
                  <label htmlFor="projectName" className="block text-xs text-[#A2AFC0] mb-1">
                    Project name
                  </label>
                  <input
                    id="projectName"
                    type="text"
                    maxLength={100}
                    value={projectName}
                    onChange={(e) => {
                      setProjectName(e.target.value);
                      setNameManuallyEdited(e.target.value.trim().length > 0);
                    }}
                    placeholder="My SaaS Application (auto-filled from ZIP, URL, or repo)"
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
                    <option>Auto-detect (Recommended)</option>
                    <option>Web App (Next.js / TypeScript)</option>
                    <option>Full-Stack SaaS</option>
                    <option>Live Website / Landing Page</option>
                    <option>API / Backend (Python / Node)</option>
                    <option>GitHub Repository</option>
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

            {/* 2. Add your project — ALL 9 LIVE CARDS */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-white">
                  2. Add your project (all 9 methods live)
                </h2>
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
                    Sample Fixture V1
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
                    Sample Fixture V2
                  </button>
                </div>
              </div>

              <div className="grid sm:grid-cols-3 gap-3">
                {INTAKE_CARDS.map((card) => {
                  const Icon = card.icon;
                  const active = inputMode === card.mode;
                  return (
                    <button
                      key={card.mode}
                      type="button"
                      onClick={() => setInputMode(card.mode)}
                      className={`text-left rounded-xl p-3.5 border transition-all ${
                        active
                          ? 'bg-[#10382F]/60 border-[#25E3A2] shadow-[0_0_16px_rgba(37,227,162,0.14)]'
                          : 'bg-[#131E2D] border-[#2D3B4D] hover:border-[#415773]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1 mb-1.5">
                        <div className="flex items-center gap-2 min-w-0">
                          <Icon className="h-4 w-4 text-[#25E3A2] shrink-0" />
                          <span className="text-xs font-bold text-white truncate">
                            {card.title}
                          </span>
                        </div>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-semibold shrink-0 ${
                            active || card.badge === 'Recommended'
                              ? 'bg-[#25E3A2]/20 text-[#25E3A2]'
                              : 'bg-[#1D2B3E] text-[#CBD5E1]'
                          }`}
                        >
                          {card.badge}
                        </span>
                      </div>
                      <p className="text-[11px] text-[#A2AFC0] leading-snug">{card.desc}</p>
                    </button>
                  );
                })}
              </div>

              {/* Active Intake Workspace Drawer */}
              <div className="vt-card p-5 space-y-4">
                {/* 1. ZIP */}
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
                        if (file && !nameManuallyEdited) {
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

                {/* 2. Local Folder */}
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
                      className="vt-btn-secondary w-full py-5 text-sm font-semibold flex items-center justify-center gap-2"
                    >
                      <FolderOpen className="h-5 w-5 text-[#25E3A2]" />
                      <span>
                        {folderFiles.length > 0
                          ? `Selected ${folderFiles.length} source files (click to change folder)`
                          : 'Choose local project folder from your computer'}
                      </span>
                    </button>
                  </div>
                )}

                {/* 3. Paste Code */}
                {inputMode === 'paste' && (
                  <div className="space-y-3">
                    {pastedFiles.map((file, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-[#2D3B4D] bg-[#0D1522] p-3 space-y-2"
                      >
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

                {/* 4. Enter Website URL */}
                {inputMode === 'url' && (
                  <div className="space-y-4">
                    <div>
                      <label htmlFor="websiteUrl" className="block text-xs font-bold text-white mb-1.5">
                        Website URL to verify *
                      </label>
                      <div className="flex flex-wrap gap-2">
                        <div className="relative flex-1 min-w-[240px]">
                          <Globe className="h-4 w-4 text-[#25E3A2] absolute left-3.5 top-1/2 -translate-y-1/2" />
                          <input
                            id="websiteUrl"
                            type="url"
                            value={websiteUrl}
                            onChange={(e) => {
                              setWebsiteUrl(e.target.value);
                              if (!projectName && e.target.value.includes('.')) {
                                setProjectName(
                                  e.target.value.replace(/^https?:\/\//i, '').split('/')[0]
                                );
                              }
                            }}
                            placeholder="https://your-project.vercel.app"
                            className="vt-input w-full pl-10 pr-3.5 py-2.5 text-sm font-mono"
                          />
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setWebsiteUrl('https://veritask-lac.vercel.app');
                            if (!projectName) setProjectName('VeriTask Live Site');
                          }}
                          className="vt-btn-secondary px-3 py-2 text-xs font-semibold shrink-0"
                        >
                          Use VeriTask Live URL
                        </button>
                      </div>
                      <p className="mt-1.5 text-[11px] text-[#A2AFC0]">
                        AI agents will live-probe HTTPS, security headers (HSTS, CSP, X-Frame-Options), exposed dotfiles, WCAG 2.1 AA markup, internal route links, and real TTFB latency.
                      </p>
                    </div>

                    <div className="flex flex-wrap gap-5 text-xs text-[#CBD5E1]">
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={crawlLinks}
                          onChange={(e) => setCrawlLinks(e.target.checked)}
                          className="accent-[#25E3A2]"
                        />
                        <span>Crawl discovered internal links (up to 6 routes)</span>
                      </label>
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={probeSensitive}
                          onChange={(e) => setProbeSensitive(e.target.checked)}
                          className="accent-[#25E3A2]"
                        />
                        <span>Probe exposed dotfiles (/.env, /.git/config)</span>
                      </label>
                    </div>
                  </div>
                )}

                {/* 5. Upload Screenshots */}
                {inputMode === 'screenshots' && (
                  <div className="space-y-4">
                    <input
                      ref={screenshotInputRef}
                      type="file"
                      multiple
                      accept="image/png,image/jpeg,image/webp"
                      className="hidden"
                      onChange={handleScreenshotSelect}
                    />
                    <div
                      onClick={() => screenshotInputRef.current?.click()}
                      className="cursor-pointer rounded-xl border border-dashed border-[#2D3B4D] hover:border-[#25E3A2] bg-[#0D1522] p-6 text-center transition-colors"
                    >
                      <ImageIcon className="h-7 w-7 text-[#25E3A2] mx-auto mb-2" />
                      <p className="text-sm font-semibold text-white">
                        Click to upload UI screenshots (PNG, JPEG, WebP)
                      </p>
                      <p className="text-xs text-[#A2AFC0] mt-1">
                        Up to 10 screenshots (5 MiB max each). VeriDesign, VeriPerformance &amp; VeriSecurity inspect binary headers, resolution, responsive breakpoints, and asset budgets.
                      </p>
                    </div>

                    {screenshots.length > 0 && (
                      <div className="grid sm:grid-cols-2 gap-3">
                        {screenshots.map((s, idx) => (
                          <div
                            key={`${s.name}-${idx}`}
                            className="rounded-xl border border-[#2D3B4D] bg-[#0D1522] p-3 flex items-center gap-3"
                          >
                            {/* eslint-disable-next-line @next/next/no-img-element */}
                            <img
                              src={s.base64}
                              alt={`Preview of ${s.name}`}
                              className="h-14 w-20 object-cover rounded-lg border border-[#2D3B4D]"
                            />
                            <div className="flex-1 min-w-0 space-y-1">
                              <div className="text-xs font-bold text-white truncate">{s.name}</div>
                              <div className="text-[11px] text-[#A2AFC0]">
                                {(s.bytes / 1024).toFixed(0)} KiB
                              </div>
                              <select
                                value={s.viewportLabel}
                                onChange={(e) => {
                                  const next = [...screenshots];
                                  next[idx].viewportLabel = e.target.value as
                                    | 'desktop'
                                    | 'mobile'
                                    | 'tablet';
                                  setScreenshots(next);
                                }}
                                className="vt-input px-2 py-0.5 text-[11px]"
                              >
                                <option value="desktop">Desktop viewport</option>
                                <option value="mobile">Mobile viewport</option>
                                <option value="tablet">Tablet viewport</option>
                              </select>
                            </div>
                            <button
                              type="button"
                              onClick={() =>
                                setScreenshots(screenshots.filter((_, i) => i !== idx))
                              }
                              className="p-1.5 text-[#A2AFC0] hover:text-[#FF6977]"
                              aria-label="Remove screenshot"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* 6. Project Specification / PRD */}
                {inputMode === 'spec' && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <label htmlFor="specTextarea" className="text-xs font-bold text-white">
                        Project Specification / PRD *
                      </label>
                      <div>
                        <input
                          ref={specFileInputRef}
                          type="file"
                          accept=".md,.txt,text/markdown,text/plain"
                          className="hidden"
                          onChange={handleSpecFileUpload}
                        />
                        <button
                          type="button"
                          onClick={() => specFileInputRef.current?.click()}
                          className="vt-btn-secondary px-3 py-1 text-[11px] font-semibold"
                        >
                          Load .md / .txt file
                        </button>
                      </div>
                    </div>
                    <textarea
                      id="specTextarea"
                      rows={7}
                      value={specText}
                      onChange={(e) => setSpecText(e.target.value)}
                      placeholder="Paste your PRD, architecture spec, or feature checklist here. VeriSpec and VeriSecurity will audit requirement completeness, auth/security coverage, edge-case handling, and testability."
                      className="vt-input w-full p-3 text-xs font-mono"
                    />
                  </div>
                )}

                {/* 7. Connect GitHub */}
                {inputMode === 'github' && (
                  <div className="space-y-4">
                    <div className="grid sm:grid-cols-12 gap-3">
                      <div className="sm:col-span-8">
                        <label htmlFor="githubRepo" className="block text-xs font-bold text-white mb-1">
                          GitHub repository URL or owner/repo *
                        </label>
                        <div className="relative">
                          <GitBranch className="h-4 w-4 text-[#25E3A2] absolute left-3.5 top-1/2 -translate-y-1/2" />
                          <input
                            id="githubRepo"
                            type="text"
                            value={githubRepo}
                            onChange={(e) => {
                              setGithubRepo(e.target.value);
                              if (!projectName && e.target.value.includes('/')) {
                                setProjectName(
                                  e.target.value.replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '')
                                );
                              }
                            }}
                            placeholder="Army161/veritask or https://github.com/owner/repo"
                            className="vt-input w-full pl-10 pr-3.5 py-2.5 text-sm font-mono"
                          />
                        </div>
                      </div>
                      <div className="sm:col-span-4">
                        <label htmlFor="githubBranch" className="block text-xs font-bold text-white mb-1">
                          Branch (optional)
                        </label>
                        <input
                          id="githubBranch"
                          type="text"
                          value={githubBranch}
                          onChange={(e) => setGithubBranch(e.target.value)}
                          placeholder="main (auto-detected)"
                          className="vt-input w-full px-3.5 py-2.5 text-sm font-mono"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="githubToken" className="block text-xs font-semibold text-[#CBD5E1] mb-1">
                        GitHub Personal Access Token (optional — only needed for private repos)
                      </label>
                      <input
                        id="githubToken"
                        type="password"
                        value={githubToken}
                        onChange={(e) => setGithubToken(e.target.value)}
                        placeholder="ghp_... (used in memory for this scan only, never saved)"
                        className="vt-input w-full px-3.5 py-2 text-xs font-mono"
                      />
                    </div>

                    <div className="flex items-center justify-between text-[11px] text-[#A2AFC0]">
                      <span>Downloads live repository snapshot in memory and binds commit SHA into your Signed Receipt.</span>
                      <button
                        type="button"
                        onClick={() => {
                          setGithubRepo('Army161/veritask');
                          setProjectName('Army161/veritask');
                        }}
                        className="text-[#25E3A2] font-semibold hover:underline shrink-0 ml-2"
                      >
                        Try Army161/veritask
                      </button>
                    </div>
                  </div>
                )}

                {/* 8. MCP Server Live Workbench */}
                {inputMode === 'mcp' && (
                  <div className="space-y-4 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-bold text-sm text-white">
                        <Terminal className="h-4 w-4 text-[#25E3A2]" />
                        <span>Live VeriTask MCP Server ({origin}/api/mcp)</span>
                      </div>
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                          mcpHealth?.ok
                            ? 'bg-[#25E3A2]/15 text-[#25E3A2]'
                            : 'bg-[#1D2B3E] text-[#A2AFC0]'
                        }`}
                      >
                        {mcpHealth?.ok
                          ? `Endpoint Online (v${mcpHealth.version || '0.1.0'})`
                          : 'Checking endpoint…'}
                      </span>
                    </div>

                    <p className="text-[#CBD5E1] leading-relaxed">
                      Expose all 12 VeriTask agents directly inside <strong>Claude Code</strong>, <strong>Cursor</strong>, or <strong>Claude Desktop</strong> with tools:{' '}
                      <code className="font-mono text-[#25E3A2]">veritask_scan</code>,{' '}
                      <code className="font-mono text-[#25E3A2]">veritask_scan_url</code>,{' '}
                      <code className="font-mono text-[#25E3A2]">veritask_scan_github</code>,{' '}
                      <code className="font-mono text-[#25E3A2]">veritask_get_run</code>, and{' '}
                      <code className="font-mono text-[#25E3A2]">veritask_list_runs</code>.
                    </p>

                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-white">Quick Connect (Claude Code CLI)</span>
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard.writeText(claudeMcpCmd);
                            setMcpCopied(true);
                            setTimeout(() => setMcpCopied(false), 2000);
                          }}
                          className="vt-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                        >
                          <Copy className="h-3 w-3" />
                          {mcpCopied ? 'Copied!' : 'Copy'}
                        </button>
                      </div>
                      <pre className="rounded-lg bg-[#0B111D] border border-[#2D3B4D] p-3 font-mono text-[11px] text-[#D1FAE5] overflow-x-auto">
                        {claudeMcpCmd}
                      </pre>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <Link
                        href="/integrations"
                        className="vt-btn-secondary px-4 py-2 text-xs font-semibold text-[#25E3A2] border-[#25E3A2]/40"
                      >
                        Generate API Key &amp; View All Client Configs →
                      </Link>
                      <span className="text-[#A2AFC0]">
                        Or click <strong>Verify My Project</strong> below to run an instant MCP pipeline check.
                      </span>
                    </div>
                  </div>
                )}

                {/* 9. Connect Preview Environment */}
                {inputMode === 'preview' && (
                  <div className="space-y-4">
                    <div className="grid sm:grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="previewUrl" className="block text-xs font-bold text-white mb-1">
                          Staging / Preview URL *
                        </label>
                        <input
                          id="previewUrl"
                          type="url"
                          value={previewUrl}
                          onChange={(e) => setPreviewUrl(e.target.value)}
                          placeholder="https://my-app-git-feature.vercel.app"
                          className="vt-input w-full px-3.5 py-2 text-xs font-mono"
                        />
                      </div>
                      <div>
                        <label htmlFor="prodUrl" className="block text-xs font-semibold text-[#CBD5E1] mb-1">
                          Production URL (optional parity check)
                        </label>
                        <input
                          id="prodUrl"
                          type="url"
                          value={productionUrl}
                          onChange={(e) => setProductionUrl(e.target.value)}
                          placeholder="https://my-app.com"
                          className="vt-input w-full px-3.5 py-2 text-xs font-mono"
                        />
                      </div>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs font-semibold text-[#CBD5E1] mb-1">
                          Bypass / Auth Header Name (optional)
                        </label>
                        <input
                          type="text"
                          value={authHeaderName}
                          onChange={(e) => setAuthHeaderName(e.target.value)}
                          placeholder="x-vercel-protection-bypass"
                          className="vt-input w-full px-3 py-2 text-xs font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-semibold text-[#CBD5E1] mb-1">
                          Header Value (ephemeral, never stored)
                        </label>
                        <input
                          type="password"
                          value={authHeaderValue}
                          onChange={(e) => setAuthHeaderValue(e.target.value)}
                          placeholder="Secret header value"
                          className="vt-input w-full px-3 py-2 text-xs font-mono"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-xs font-semibold text-[#CBD5E1] mb-1">
                        Expected Routes to Probe (one per line)
                      </label>
                      <textarea
                        rows={3}
                        value={expectedRoutesText}
                        onChange={(e) => setExpectedRoutesText(e.target.value)}
                        className="vt-input w-full p-2.5 text-xs font-mono"
                      />
                    </div>
                  </div>
                )}

                {/* Synthetic Sample Fixtures */}
                {(inputMode === 'fixture_v1' || inputMode === 'fixture_v2') && (
                  <div className="rounded-lg border border-[#25E3A2]/35 bg-[#10382F]/35 p-4 text-xs text-[#CBD5E1] space-y-1.5">
                    <div className="font-bold text-[#25E3A2] flex items-center gap-2">
                      <FlaskConical className="h-4 w-4" />
                      <span>
                        {inputMode === 'fixture_v1'
                          ? 'Synthetic Test Fixture V1 (Initial — Contains Intentional Issues)'
                          : 'Synthetic Test Fixture V2 (Post-Fix — Issues Resolved)'}
                      </span>
                    </div>
                    <p>
                      Built-in synthetic test fixture for validating the full Build → Verify → Diagnose → Correct → Re-verify → Record loop.
                    </p>
                  </div>
                )}

                {/* Optional Attached Specification for any non-spec intake */}
                {inputMode !== 'spec' && (
                  <div className="pt-3 border-t border-[#2D3B4D]/60 space-y-2">
                    <label className="inline-flex items-center gap-2 text-xs font-semibold text-[#CBD5E1] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={attachSpec}
                        onChange={(e) => setAttachSpec(e.target.checked)}
                        className="accent-[#25E3A2]"
                      />
                      <span>Attach project specification / PRD for VeriSpec requirement coverage</span>
                    </label>
                    {attachSpec && (
                      <textarea
                        rows={3}
                        value={specText}
                        onChange={(e) => setSpecText(e.target.value)}
                        placeholder="- User authentication and ownership isolation&#10;- Stripe webhook signature verification&#10;- Accessible navigation"
                        className="vt-input w-full p-2.5 text-xs"
                      />
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* 3. Verification Scope (all 12 active specialized agents) */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-bold text-white">
                    3. Verification scope (12 specialized AI agents)
                  </h2>
                  <p className="text-xs text-[#A2AFC0]">
                    Every agent has dedicated skills, rules, and instructions.{' '}
                    <Link href="/agents" className="text-[#25E3A2] hover:underline">
                      Inspect agent skills →
                    </Link>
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
                {ALL_AGENTS.map((name) => {
                  const def = AGENT_REGISTRY[name];
                  const Icon = AGENT_ICONS[name];
                  const active = selectedScope.includes(name);
                  return (
                    <button
                      key={name}
                      type="button"
                      onClick={() => toggleAgent(name)}
                      className={`text-left rounded-xl p-3 border transition-all ${
                        active
                          ? 'bg-[#131E2D] border-[#25E3A2]/50'
                          : 'bg-[#0F1724] border-[#2D3B4D]/70 opacity-60'
                      }`}
                    >
                      <div className="flex items-center justify-between mb-1">
                        <div className="flex items-center gap-2">
                          <Icon className="h-4 w-4 text-[#25E3A2]" />
                          <span className="text-xs font-bold text-white">{name}</span>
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
                      <p className="text-[11px] text-[#A2AFC0] leading-snug line-clamp-2">
                        {def.description}
                      </p>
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

            <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
              <div className="flex-1 min-w-[260px] rounded-xl border border-[#25E3A2]/30 bg-[#10382F]/35 px-4 py-3 flex items-start gap-3">
                <Lock className="h-4 w-4 text-[#25E3A2] shrink-0 mt-0.5" />
                <div className="text-xs">
                  <div className="font-bold text-white">Security &amp; isolation</div>
                  <p className="text-[#A2AFC0]">
                    Code is read in memory (zero execution), live URLs are SSRF-protected, and secrets are redacted from all findings.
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

          {/* Right sidebar */}
          <div className="lg:col-span-4 space-y-5">
            <div className="vt-card p-5 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-[#25E3A2]" />
                <h2 className="text-base font-bold text-white">What we can verify</h2>
              </div>
              <p className="text-xs text-[#A2AFC0]">
                12 specialized VeriTask AI agents covering code, live websites, GitHub repos, screenshots, preview environments, and PRDs.
              </p>
              <ul className="space-y-1.5 pt-1 text-xs text-[#CBD5E1]">
                {WHAT_WE_VERIFY.map((item) => (
                  <li
                    key={item}
                    className="flex items-center justify-between gap-2 py-1 border-b border-[#2D3B4D]/40 last:border-0"
                  >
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
                  'Pick any intake: ZIP, URL, GitHub, Preview, Screenshots, Folder, Code, Spec, or MCP',
                  'Select your verification scope across all 12 specialized agents',
                  'VeriTask runs SSRF-safe live probes and bounded in-memory analysis',
                  'Review evidence and copy targeted AI correction prompts',
                  'Re-verify after fixes and export a SHA-256 signed receipt',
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
