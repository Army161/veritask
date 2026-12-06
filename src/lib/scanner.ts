/**
 * VeriTask AI — Safe Bounded Static Verification Engine (V1)
 *
 * Security invariants (from SPEC.md & ARCH.md):
 * - NEVER extracts archives to disk.
 * - NEVER executes uploaded source code.
 * - Enforces strict archive bounds: <= 12 MiB upload, <= 1500 entries,
 *   <= 32 MiB expanded total, <= 256 KiB per text file.
 * - Rejects unsafe/traversal paths, backslashes, drive letters, control chars,
 *   paths > 400 chars, symlinks, encrypted entries, and case-fold duplicates.
 * - Strictly redacts matched source text so secrets are never echoed in findings.
 * - Honestly marks dynamic-only modules (VeriFunction, VeriPerformance) as `not_run`.
 * - Critical findings ALWAYS block deployment recommendation regardless of score.
 */

import crypto from 'crypto';
import JSZip from 'jszip';
import {
  ALL_AGENTS,
  type AgentName,
  type AgentRunResult,
  type CategoryScore,
  type ComparisonResult,
  type DeploymentDecision,
  type EvidenceEvent,
  type Finding,
  type Severity,
  type VerificationReceipt,
  type VerificationRun,
} from './types';

export const MAX_UPLOAD = 12 * 1024 * 1024; // 12 MiB
export const MAX_EXPANDED = 32 * 1024 * 1024; // 32 MiB
export const MAX_FILES = 1500;
export const MAX_FILE = 256 * 1024; // 256 KiB
export const MAX_FINDINGS = 500;

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'vendor',
  '__pycache__',
  '.venv',
  'coverage',
  '.turbo',
]);

const SUPPORTED_EXT = new Set([
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '.mjs',
  '.cjs',
  '.py',
  '.sql',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.html',
  '.css',
  '.scss',
  '.md',
  '.txt',
  '.env',
  '.sh',
  '.sol',
  '.go',
  '.rs',
  '.java',
  '.prisma',
]);

interface LineRule {
  rule: string;
  severity: Severity;
  agent: AgentName;
  category: string;
  pattern: RegExp;
  extensions?: string[];
  title: string;
  problem: string;
  impact: string;
  fix: string;
  evidenceNote: string;
}

const LINE_RULES: LineRule[] = [
  {
    rule: 'credential-pattern',
    severity: 'critical',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /(?:AKIA[A-Z0-9]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{32,})/i,
    title: 'Possible embedded credential or private key',
    problem:
      'A high-entropy credential or private key pattern was matched in tracked source code.',
    impact:
      'Committed credentials can be harvested for unauthorized access to cloud infrastructure, payment processors, or customer data.',
    fix: 'Remove the credential from tracked source, rotate it immediately if real, load secrets from environment configuration, and add a secret scan regression check.',
    evidenceNote:
      'Static credential pattern matched; raw source text is intentionally withheld to prevent secret leakage.',
  },
  {
    rule: 'sql-injection-risk',
    severity: 'critical',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)[^\n]*?(?:\$\{[^}]+\}|"\s*\+\s*\w+|f["'][^"']*\{)/i,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.py', '.go', '.java'],
    title: 'Potential SQL injection via string interpolation',
    problem:
      'A SQL statement appears to interpolate variables directly into a query string instead of using parameterized bindings.',
    impact:
      'Untrusted input reaching an interpolated SQL query can allow attackers to read, modify, or delete arbitrary database records.',
    fix: 'Replace string interpolation with parameterized queries or prepared statements provided by your database driver or ORM, and add negative tests with SQL metacharacters.',
    evidenceNote:
      'SQL keyword paired with dynamic string interpolation detected in source.',
  },
  {
    rule: 'dynamic-eval',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern: /\b(?:eval|exec)\s*\(|new\s+Function\s*\(/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.py'],
    title: 'Dynamic code evaluation call',
    problem:
      'Dynamic evaluation (`eval`, `exec`, or `new Function`) executes arbitrary strings as code at runtime.',
    impact:
      'If any untrusted input reaches this call, it enables arbitrary remote code execution or client-side script injection.',
    fix: 'Trace the input to this call. Replace dynamic execution with an explicit parser, JSON.parse, or allowlisted operation, and add negative tests.',
    evidenceNote:
      'Dynamic evaluation primitive matched; source line redacted to prevent secret exposure.',
  },
  {
    rule: 'shell-true',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern: /\bshell\s*=\s*True\b|child_process\.exec\s*\(\s*`[^`]*\$\{/,
    extensions: ['.py', '.js', '.ts'],
    title: 'Shell command execution enabled',
    problem:
      'Subprocess execution invokes an OS shell directly or interpolates variables into a shell command string.',
    impact:
      'Command injection can allow arbitrary OS command execution if user-influenced values reach command arguments.',
    fix: 'Inspect subprocess arguments and trust boundaries. Use an explicit argument array with shell=False (or execFile) and test hostile inputs.',
    evidenceNote:
      'Shell execution flag or interpolated shell command detected.',
  },
  {
    rule: 'xss-sink',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern: /\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bdocument\.write\s*\(/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.html'],
    title: 'Unsafe HTML injection sink',
    problem:
      'Raw HTML is injected directly into the DOM without guaranteed framework escaping.',
    impact:
      'If unsanitized user or external data flows into this sink, attackers can execute cross-site scripting (XSS) payloads in user sessions.',
    fix: 'Render structured JSX/text nodes instead of raw HTML, or sanitize strictly with a vetted HTML sanitizer and add XSS regression tests.',
    evidenceNote: 'DOM HTML injection sink matched during static scan.',
  },
  {
    rule: 'insecure-cors',
    severity: 'medium',
    agent: 'VeriAPI',
    category: 'API & Integrations',
    pattern: /Access-Control-Allow-Origin['":\s]+\*|origin\s*:\s*['"]\*['"]/i,
    extensions: ['.js', '.ts', '.py', '.go', '.json', '.yaml', '.yml'],
    title: 'Wildcard CORS origin policy',
    problem:
      'API responses allow wildcard (`*`) cross-origin requests.',
    impact:
      'Overly permissive CORS can expose sensitive API endpoints to unauthorized browser origins.',
    fix: 'Restrict CORS origins to an explicit allowlist of trusted application domains and validate preflight behavior.',
    evidenceNote: 'Wildcard CORS header or configuration pattern matched.',
  },
  {
    rule: 'http-insecure-url',
    severity: 'medium',
    agent: 'VeriAPI',
    category: 'API & Integrations',
    pattern: /http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|schemas\.|www\.w3\.org))[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.py', '.env', '.yaml', '.yml', '.json'],
    title: 'Unencrypted external HTTP endpoint',
    problem:
      'An external non-localhost URL uses plaintext `http://` instead of `https://`.',
    impact:
      'Requests over plaintext HTTP are vulnerable to interception and tampering in transit.',
    fix: 'Upgrade the external endpoint URL to HTTPS and verify TLS certificate validation is enabled.',
    evidenceNote: 'Plaintext external HTTP URL pattern matched.',
  },
  {
    rule: 'destructive-migration',
    severity: 'high',
    agent: 'VeriDatabase',
    category: 'Database integrity',
    pattern: /\b(?:DROP\s+TABLE|TRUNCATE\s+TABLE)\b/i,
    extensions: ['.sql'],
    title: 'Destructive database migration statement',
    problem:
      'SQL migration contains an irreversible `DROP TABLE` or `TRUNCATE TABLE` statement.',
    impact:
      'Running this migration against production or staging databases could cause permanent customer data loss.',
    fix: 'Review whether table removal is intentional; archive or migrate data first and guard destructive DDL behind an explicit backup plan.',
    evidenceNote: 'Destructive SQL DDL statement detected in migration file.',
  },
  {
    rule: 'debug-enabled',
    severity: 'medium',
    agent: 'VeriDeploy',
    category: 'Deployment readiness',
    pattern: /\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*true\b/,
    extensions: ['.py', '.env', '.yaml', '.yml', '.toml', '.ts', '.js'],
    title: 'Debug mode enabled in configuration',
    problem:
      'Application or server configuration enables debug mode unconditionally.',
    impact:
      'Debug mode in production can leak stack traces, environment variables, and internal routes.',
    fix: 'Make debug mode explicitly development-only via environment flags and verify production build settings.',
    evidenceNote: 'Unconditional debug flag matched in source or config.',
  },
  {
    rule: 'empty-catch-block',
    severity: 'medium',
    agent: 'VeriCode',
    category: 'Code quality',
    pattern: /catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+\w+)?\s*:\s*pass\b/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.py'],
    title: 'Silent error suppression in catch/except block',
    problem:
      'An exception handler silently swallows errors without logging, recovery, or rethrowing.',
    impact:
      'Silent failures hide production bugs, auth errors, and failed writes from operators and users.',
    fix: 'Handle the specific error explicitly, surface actionable status to the caller, or log structured diagnostics.',
    evidenceNote: 'Empty catch or bare except-pass pattern detected.',
  },
  {
    rule: 'missing-img-alt',
    severity: 'medium',
    agent: 'VeriDesign',
    category: 'UI / UX design',
    pattern: /<img\b(?![^>]*\balt=)[^>]*>/i,
    extensions: ['.html', '.jsx', '.tsx'],
    title: 'Image element missing alt attribute',
    problem:
      'An `<img>` tag does not declare an `alt` attribute for screen readers and fallback rendering.',
    impact:
      'Breaks WCAG 2.1 accessibility compliance for assistive technology users.',
    fix: 'Add a concise descriptive `alt` attribute (or `alt=""` if purely decorative) and re-check accessibility.',
    evidenceNote: 'Static markup check found an <img> tag without an alt attribute.',
  },
  {
    rule: 'unfinished-work',
    severity: 'low',
    agent: 'VeriSpec',
    category: 'Requirements coverage',
    pattern: /\b(?:TODO|FIXME|NotImplementedError|HACK)\b/,
    title: 'Potential unfinished implementation marker',
    problem:
      'Source contains a `TODO`, `FIXME`, `HACK`, or `NotImplementedError` marker.',
    impact:
      'Incomplete paths may leave promised product requirements or error handling unimplemented.',
    fix: 'Compare this marker against your project requirements; implement or document the missing behavior and add a regression test.',
    evidenceNote: 'Unfinished work marker detected in source file.',
  },
];

export const AGENT_METADATA: Record<
  AgentName,
  { description: string; tools: string[]; category: string; supportsStatic: boolean }
> = {
  VeriCode: {
    description: 'Code quality, error handling, and static best practices',
    tools: ['Static AST/Pattern Rules', 'Maintainability Checks'],
    category: 'Code quality',
    supportsStatic: true,
  },
  VeriSecurity: {
    description: 'Vulnerabilities, embedded secrets, injection sinks, and unsafe primitives',
    tools: ['Secret Pattern Scanner', 'OWASP Static Rules'],
    category: 'Security',
    supportsStatic: true,
  },
  VeriDesign: {
    description: 'UI/UX markup accessibility, semantic alt tags, and layout checks',
    tools: ['Static A11y Markup Check', 'Layout Heuristics'],
    category: 'UI / UX design',
    supportsStatic: true,
  },
  VeriFunction: {
    description: 'End-to-end user workflows and browser feature testing',
    tools: ['Playwright (Worker Required)'],
    category: 'Functionality',
    supportsStatic: false,
  },
  VeriDatabase: {
    description: 'Schema migrations, Row-Level Security (RLS), and data access policies',
    tools: ['SQL Migration Analyzer', 'RLS Policy Check'],
    category: 'Database integrity',
    supportsStatic: true,
  },
  VeriAPI: {
    description: 'API endpoints, webhook signature verification, CORS, and transport security',
    tools: ['Route & Webhook Analyzer', 'REST Security Checks'],
    category: 'API & Integrations',
    supportsStatic: true,
  },
  VeriPerformance: {
    description: 'Runtime load speed, Core Web Vitals, and resource budgets',
    tools: ['Lighthouse (Worker Required)'],
    category: 'Performance',
    supportsStatic: false,
  },
  VeriArchitecture: {
    description: 'Project structure, file modularity, documentation, and repo hygiene',
    tools: ['Structure & Hygiene Analyzer'],
    category: 'Architecture',
    supportsStatic: true,
  },
  VeriSpec: {
    description: 'Requirements vs. implementation coverage and unfinished markers',
    tools: ['Spec Keyword Matcher', 'TODO/FIXME Audit'],
    category: 'Requirements coverage',
    supportsStatic: true,
  },
  VeriDeploy: {
    description: 'Build reproducibility, lockfiles, debug flags, and container config',
    tools: ['Manifest & Lockfile Check', 'Env/Config Audit'],
    category: 'Deployment readiness',
    supportsStatic: true,
  },
  VeriFix: {
    description: 'Generates targeted, evidence-linked AI correction prompts',
    tools: ['Prompt Builder', 'Guardrail Templates'],
    category: 'Remediation',
    supportsStatic: true,
  },
  VeriProof: {
    description: 'Cryptographic evidence commitment and scoped verification receipt',
    tools: ['SHA-256 Digest', 'HMAC Receipt Signer'],
    category: 'Verification Proof',
    supportsStatic: true,
  },
};

export interface VirtualFileInput {
  path: string;
  content: string | Buffer;
}

export interface ScanOptions {
  userId: string;
  projectId: string;
  projectName: string;
  projectType?: string;
  projectVersion?: string;
  inputMethod: 'zip' | 'folder' | 'paste' | 'fixture';
  isSampleFixture?: boolean;
  selectedScope?: AgentName[];
  specText?: string;
}

function validateSafePosixPath(filePath: string): void {
  if (!filePath || filePath.length > 400) {
    throw new Error('Archive contains an empty or overly long path.');
  }
  if (filePath.includes('\\') || filePath.includes(':') || filePath.startsWith('/')) {
    throw new Error('Archive contains an unsupported or unsafe entry.');
  }
  for (let i = 0; i < filePath.length; i++) {
    if (filePath.charCodeAt(i) < 32) {
      throw new Error('Archive contains control characters in entry path.');
    }
  }
  const parts = filePath.split('/');
  if (parts.some((part) => part === '..')) {
    throw new Error('Archive contains a path traversal entry.');
  }
}

function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function getExtension(filePath: string): string {
  const base = filePath.split('/').pop() || '';
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot).toLowerCase();
}

function getBaseName(filePath: string): string {
  return filePath.split('/').pop() || '';
}

function getParentDir(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx === -1 ? '' : filePath.slice(0, idx);
}

function makeFindingId(rule: string, filePath: string, ordinal: number): string {
  return crypto
    .createHash('sha256')
    .update(`${rule}:${filePath}:${ordinal}`)
    .digest('hex')
    .slice(0, 20);
}

function buildCorrectionPrompt(params: {
  path: string;
  line: number | null;
  title: string;
  problem: string;
  fix: string;
}): string {
  const loc = params.line ? `${JSON.stringify(params.path)} near line ${params.line}` : JSON.stringify(params.path);
  return [
    `Independently inspect ${loc}.`,
    `Issue: ${params.title}.`,
    `Context: ${params.problem}`,
    `Required fix: ${params.fix}`,
    `Guardrails: Preserve legitimate application functionality and unrelated files. Add or update automated tests proving the issue is resolved without regressions. Report the exact changed files and actual test results; do not claim success without evidence.`,
  ].join(' ');
}

function signReceipt(payload: Omit<VerificationReceipt, 'evidenceCommitment' | 'signature'>): VerificationReceipt {
  const canonical = JSON.stringify({
    receiptId: payload.receiptId,
    projectName: payload.projectName,
    projectVersion: payload.projectVersion,
    runId: payload.runId,
    verifiedAt: payload.verifiedAt,
    checksPerformed: payload.checksPerformed,
    scope: payload.scope,
    notRunModules: payload.notRunModules,
    archiveSha256: payload.archiveSha256,
    scannedManifestSha256: payload.scannedManifestSha256,
    evaluatorStatus: payload.evaluatorStatus,
  });
  const commitment = '0x' + crypto.createHash('sha256').update(canonical).digest('hex');
  const secret =
    process.env.VERITASK_RECEIPT_SECRET ||
    'veritask-local-receipt-signing-key-v1';
  const signature = crypto
    .createHmac('sha256', secret)
    .update(commitment)
    .digest('hex');

  return {
    ...payload,
    evidenceCommitment: commitment,
    signature,
  };
}

function validateRawZipHeaders(blob: Buffer): void {
  // Scan ZIP Central Directory headers (PK\x01\x02) directly so JSZip path
  // normalization cannot hide traversal, backslashes, symlinks, or encryption.
  let offset = 0;
  let cdCount = 0;
  while (offset + 46 <= blob.length) {
    if (
      blob[offset] === 0x50 &&
      blob[offset + 1] === 0x4b &&
      blob[offset + 2] === 0x01 &&
      blob[offset + 3] === 0x02
    ) {
      cdCount += 1;
      if (cdCount > MAX_FILES) {
        throw new Error('Too many archive entries (maximum 1,500).');
      }
      const gpFlag = blob.readUInt16LE(offset + 8);
      if (gpFlag & 1) {
        throw new Error('Archive contains an encrypted entry, which is rejected.');
      }
      const nameLen = blob.readUInt16LE(offset + 28);
      const extraLen = blob.readUInt16LE(offset + 30);
      const commentLen = blob.readUInt16LE(offset + 32);
      const externalAttr = blob.readUInt32LE(offset + 38);
      const unixMode = (externalAttr >>> 16) & 0o170000;
      if (unixMode === 0o120000) {
        throw new Error('Archive contains a symlink entry, which is rejected for safety.');
      }
      if (offset + 46 + nameLen <= blob.length) {
        const rawName = blob
          .subarray(offset + 46, offset + 46 + nameLen)
          .toString('utf-8');
        const cleaned = rawName.endsWith('/') ? rawName.replace(/\/+$/, '') : rawName;
        if (cleaned) {
          validateSafePosixPath(cleaned);
        }
      }
      offset += 46 + nameLen + extraLen + commentLen;
      continue;
    }
    offset += 1;
  }
}

export async function scanZipBuffer(
  blob: Buffer,
  options: ScanOptions
): Promise<VerificationRun> {
  if (!blob || blob.length === 0 || blob.length > MAX_UPLOAD) {
    throw new Error('ZIP must be between 1 byte and 12 MiB.');
  }

  validateRawZipHeaders(blob);

  let zip: JSZip;
  try {
    zip = await JSZip.loadAsync(blob, { checkCRC32: true });
  } catch {
    throw new Error('Invalid ZIP archive.');
  }

  const entryNames = Object.keys(zip.files);
  if (entryNames.length > MAX_FILES) {
    throw new Error('Too many archive entries (maximum 1,500).');
  }

  const seenCasefold = new Set<string>();
  const virtualFiles: VirtualFileInput[] = [];
  const skippedPaths: string[] = [];
  let expandedTotal = 0;

  for (const name of entryNames) {
    const entry = zip.files[name];
    // Strip trailing slash for directory check
    const cleanPath = entry.dir ? name.replace(/\/+$/, '') : name;
    if (!cleanPath && entry.dir) continue;

    validateSafePosixPath(cleanPath);

    // Check symlink via unixPermissions (S_IFLNK = 0o120000)
    const unixPerms = entry.unixPermissions;
    if (typeof unixPerms === 'number' && (unixPerms & 0o170000) === 0o120000) {
      throw new Error('Archive contains a symlink entry, which is rejected for safety.');
    }

    const canonical = cleanPath.toLowerCase();
    if (seenCasefold.has(canonical)) {
      throw new Error('Duplicate archive path (case-insensitive collision).');
    }
    seenCasefold.add(canonical);

    if (entry.dir) continue;

    const parts = cleanPath.split('/');
    const base = getBaseName(cleanPath);
    const ext = getExtension(cleanPath);

    if (
      parts.some((p) => SKIP_DIRS.has(p)) ||
      (!SUPPORTED_EXT.has(ext) &&
        !base.startsWith('.env') &&
        base !== 'Dockerfile' &&
        base !== 'Makefile')
    ) {
      skippedPaths.push(cleanPath);
      continue;
    }

    let raw: Buffer;
    try {
      raw = await entry.async('nodebuffer');
    } catch {
      throw new Error('Archive entry could not be read (may be encrypted or corrupted).');
    }

    expandedTotal += raw.length;
    if (expandedTotal > MAX_EXPANDED) {
      throw new Error('Expanded archive exceeds 32 MiB safety limit.');
    }

    if (raw.length > MAX_FILE || isBinaryBuffer(raw)) {
      skippedPaths.push(cleanPath);
      continue;
    }

    virtualFiles.push({ path: cleanPath, content: raw });
  }

  const archiveSha256 = crypto.createHash('sha256').update(blob).digest('hex');
  return runStaticAnalysis(virtualFiles, skippedPaths, archiveSha256, options);
}

export async function scanVirtualFiles(
  files: VirtualFileInput[],
  options: ScanOptions
): Promise<VerificationRun> {
  if (!files || files.length === 0) {
    throw new Error('No files provided for verification.');
  }
  if (files.length > MAX_FILES) {
    throw new Error('Too many files (maximum 1,500).');
  }

  const seenCasefold = new Set<string>();
  const accepted: VirtualFileInput[] = [];
  const skippedPaths: string[] = [];
  let totalBytes = 0;
  const archiveHash = crypto.createHash('sha256');

  for (const f of files) {
    const cleanPath = f.path.replace(/^\/+/, '');
    validateSafePosixPath(cleanPath);
    const canonical = cleanPath.toLowerCase();
    if (seenCasefold.has(canonical)) {
      throw new Error('Duplicate file path (case-insensitive collision).');
    }
    seenCasefold.add(canonical);

    const buf = Buffer.isBuffer(f.content) ? f.content : Buffer.from(f.content, 'utf-8');
    archiveHash.update(cleanPath);
    archiveHash.update(buf);

    totalBytes += buf.length;
    if (totalBytes > MAX_EXPANDED) {
      throw new Error('Total file size exceeds 32 MiB safety limit.');
    }

    const parts = cleanPath.split('/');
    const base = getBaseName(cleanPath);
    const ext = getExtension(cleanPath);

    if (
      parts.some((p) => SKIP_DIRS.has(p)) ||
      buf.length > MAX_FILE ||
      isBinaryBuffer(buf) ||
      (!SUPPORTED_EXT.has(ext) &&
        !base.startsWith('.env') &&
        base !== 'Dockerfile' &&
        base !== 'Makefile')
    ) {
      skippedPaths.push(cleanPath);
      continue;
    }

    accepted.push({ path: cleanPath, content: buf });
  }

  return runStaticAnalysis(accepted, skippedPaths, archiveHash.digest('hex'), options);
}

function runStaticAnalysis(
  files: VirtualFileInput[],
  skippedPaths: string[],
  archiveSha256: string,
  options: ScanOptions
): VerificationRun {
  const startedAt = Date.now();
  const runId = crypto.randomUUID();
  const scopeSet = new Set<AgentName>(
    options.selectedScope && options.selectedScope.length > 0
      ? options.selectedScope
      : ALL_AGENTS
  );

  if (files.length === 0) {
    throw new Error('No supported text source files found to scan.');
  }

  const events: EvidenceEvent[] = [];
  const nowStr = () => new Date().toISOString();

  events.push({
    timestamp: nowStr(),
    level: 'info',
    title: `Starting verification for "${options.projectName}"`,
    detail: `Bounded static intake received ${files.length} supported files (${skippedPaths.length} skipped).`,
  });

  events.push({
    timestamp: nowStr(),
    level: 'success',
    title: 'In-memory archive verification initialized',
    detail: 'Read-only static analysis · Zero code execution · No disk extraction · Secret redaction enabled.',
  });

  const findings: Finding[] = [];
  const manifestHash = crypto.createHash('sha256');
  const rulesRun = new Set<string>();
  const checksPerAgent: Record<AgentName, number> = {
    VeriCode: 0,
    VeriSecurity: 0,
    VeriDesign: 0,
    VeriFunction: 0,
    VeriDatabase: 0,
    VeriAPI: 0,
    VeriPerformance: 0,
    VeriArchitecture: 0,
    VeriSpec: 0,
    VeriDeploy: 0,
    VeriFix: 0,
    VeriProof: 0,
  };

  function addFinding(input: {
    rule: string;
    severity: Severity;
    agent: AgentName;
    category: string;
    path: string;
    line: number | null;
    title: string;
    problem: string;
    impact: string;
    fix: string;
    evidenceSummary: string[];
  }) {
    if (findings.length >= MAX_FINDINGS) {
      throw new Error('Too many findings for local scan (500 cap); narrow the archive scope.');
    }
    const ordinal =
      findings.filter((f) => f.rule === input.rule && f.path === input.path).length + 1;
    findings.push({
      id: makeFindingId(input.rule, input.path, ordinal),
      rule: input.rule,
      severity: input.severity,
      agent: input.agent,
      category: input.category,
      path: input.path,
      line: input.line,
      title: input.title,
      problem: input.problem,
      impact: input.impact,
      recommendedFix: input.fix,
      confidence: 'suspected',
      evidenceSummary: input.evidenceSummary,
      prompt: buildCorrectionPrompt({
        path: input.path,
        line: input.line,
        title: input.title,
        problem: input.problem,
        fix: input.fix,
      }),
    });
  }

  const filePaths = new Set(files.map((f) => f.path));
  const decodedFiles: { path: string; text: string; lines: string[]; ext: string; base: string }[] = [];

  for (const f of files) {
    const buf = Buffer.isBuffer(f.content) ? f.content : Buffer.from(f.content, 'utf-8');
    const fileHash = crypto.createHash('sha256').update(buf).digest('hex');
    manifestHash.update(JSON.stringify([f.path, fileHash]));
    const text = buf.toString('utf-8').replace(/^\uFEFF/, '');
    decodedFiles.push({
      path: f.path,
      text,
      lines: text.split(/\r?\n/),
      ext: getExtension(f.path),
      base: getBaseName(f.path),
    });
  }

  // 1. Line-by-line deterministic rules
  for (const file of decodedFiles) {
    for (const rule of LINE_RULES) {
      if (!scopeSet.has(rule.agent)) continue;
      if (rule.extensions && !rule.extensions.includes(file.ext)) continue;
      rulesRun.add(rule.rule);
      checksPerAgent[rule.agent] += 1;

      for (let i = 0; i < file.lines.length; i++) {
        if (rule.pattern.test(file.lines[i])) {
          addFinding({
            rule: rule.rule,
            severity: rule.severity,
            agent: rule.agent,
            category: rule.category,
            path: file.path,
            line: i + 1,
            title: rule.title,
            problem: rule.problem,
            impact: rule.impact,
            fix: rule.fix,
            evidenceSummary: [
              rule.evidenceNote,
              `Matched in ${file.path} at line ${i + 1}.`,
              'Confirm in context before applying automated fixes.',
            ],
          });
        }
      }
    }
  }

  // 2. File-level & cross-file structural checks

  // VeriDatabase: SQL migrations creating tables without Row-Level Security (RLS)
  if (scopeSet.has('VeriDatabase')) {
    rulesRun.add('rls-not-enabled');
    for (const file of decodedFiles) {
      if (file.ext === '.sql' && /CREATE\s+TABLE/i.test(file.text)) {
        checksPerAgent.VeriDatabase += 1;
        const hasRls = /ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(file.text);
        const hasPolicy = /CREATE\s+POLICY/i.test(file.text);
        if (!hasRls || !hasPolicy) {
          addFinding({
            rule: 'rls-not-enabled',
            severity: 'critical',
            agent: 'VeriDatabase',
            category: 'Database integrity',
            path: file.path,
            line: 1,
            title: 'Database access is not restricted (RLS missing)',
            problem:
              'The SQL migration creates application tables without enabling Row-Level Security (RLS) and ownership policies.',
            impact:
              'Users or client tokens may be able to read, modify, or delete records belonging to other accounts.',
            fix: 'Inspect the affected database tables and access policies. Implement ownership-based authorization and ENABLE ROW LEVEL SECURITY with explicit CREATE POLICY rules. Add tests proving one authenticated user cannot access another user’s records.',
            evidenceSummary: [
              'CREATE TABLE statements detected in SQL migration.',
              !hasRls
                ? 'Row-level security (ENABLE ROW LEVEL SECURITY) not found in migration.'
                : 'Row-level security enabled, but no CREATE POLICY statements found.',
              'Cross-account access risk requires independent confirmation against runtime DB config.',
            ],
          });
        }
      }
    }
  }

  // VeriAPI: Stripe / Webhook handlers missing signature verification
  if (scopeSet.has('VeriAPI')) {
    rulesRun.add('missing-webhook-verify');
    for (const file of decodedFiles) {
      const lowerPath = file.path.toLowerCase();
      if (
        (lowerPath.includes('webhook') || lowerPath.includes('stripe')) &&
        ['.ts', '.tsx', '.js', '.jsx', '.py'].includes(file.ext)
      ) {
        checksPerAgent.VeriAPI += 1;
        const hasSigCheck =
          /constructEvent|stripe-signature|createHmac|timingSafeEqual|verifySignature/i.test(
            file.text
          );
        if (!hasSigCheck) {
          addFinding({
            rule: 'missing-webhook-verify',
            severity: 'high',
            agent: 'VeriAPI',
            category: 'API & Integrations',
            path: file.path,
            line: 1,
            title: 'Webhook / subscription signature verification is incomplete',
            problem:
              'A webhook or payment handler file does not appear to verify cryptographic request signatures.',
            impact:
              'Attackers could forge webhook payloads to activate unpaid subscriptions or tamper with billing state.',
            fix: 'Verify the raw request payload against the provider signature header (e.g. stripe.webhooks.constructEvent or HMAC-SHA256 with timingSafeEqual) before processing events, and add negative tests for invalid signatures.',
            evidenceSummary: [
              `Webhook/payment handler detected at ${file.path}.`,
              'No signature verification primitive (constructEvent / HMAC / timingSafeEqual) observed.',
            ],
          });
        }
      }
    }
  }

  // VeriDeploy: package.json without lockfile
  if (scopeSet.has('VeriDeploy')) {
    rulesRun.add('lockfile-not-seen');
    for (const file of decodedFiles) {
      if (file.base === 'package.json') {
        checksPerAgent.VeriDeploy += 1;
        const parent = getParentDir(file.path);
        const lockfiles = [
          'package-lock.json',
          'pnpm-lock.yaml',
          'yarn.lock',
          'bun.lock',
          'bun.lockb',
        ];
        const hasLock = lockfiles.some((lf) =>
          filePaths.has(parent ? `${parent}/${lf}` : lf)
        );
        if (!hasLock) {
          addFinding({
            rule: 'lockfile-not-seen',
            severity: 'medium',
            agent: 'VeriDeploy',
            category: 'Deployment readiness',
            path: file.path,
            line: null,
            title: 'No supported lockfile observed beside package manifest',
            problem:
              'A `package.json` manifest was found without a matching lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, or `bun.lock`).',
            impact:
              'Builds may pull drifted or compromised transitive dependency versions across environments.',
            fix: 'Commit the lockfile generated by your package manager and verify a clean reproducible install in CI.',
            evidenceSummary: [
              `Found ${file.path} without sibling lockfile in scanned archive.`,
            ],
          });
        }
      }
    }
  }

  // VeriArchitecture: committed .env files & oversized files
  if (scopeSet.has('VeriArchitecture')) {
    rulesRun.add('env-file-committed');
    rulesRun.add('oversized-file');
    checksPerAgent.VeriArchitecture += 1;

    for (const file of decodedFiles) {
      if (
        (file.base === '.env' || file.base === '.env.local' || file.base === '.env.production') &&
        !file.base.includes('example') &&
        !file.base.includes('sample')
      ) {
        addFinding({
          rule: 'env-file-committed',
          severity: 'critical',
          agent: 'VeriArchitecture',
          category: 'Architecture',
          path: file.path,
          line: 1,
          title: 'Environment secrets file bundled in project archive',
          problem:
            'A `.env` file was included inside the uploaded project snapshot.',
          impact:
            'Environment files frequently contain database passwords, API tokens, and signing keys that should never be tracked or shared.',
          fix: 'Remove `.env` from version control, add `.env*` to `.gitignore`, commit only `.env.example` with placeholder values, and rotate any exposed keys.',
          evidenceSummary: [
            `Bundled environment file detected: ${file.path}.`,
            'Contents withheld to prevent exposing secrets.',
          ],
        });
      }

      if (file.lines.length > 600 && ['.ts', '.tsx', '.js', '.jsx', '.py'].includes(file.ext)) {
        addFinding({
          rule: 'oversized-file',
          severity: 'low',
          agent: 'VeriArchitecture',
          category: 'Architecture',
          path: file.path,
          line: null,
          title: `Large monolithic source file (${file.lines.length} lines)`,
          problem:
            'Source file exceeds 600 lines, increasing coupling and review difficulty.',
          impact:
            'Monolithic files are harder for both human reviewers and AI coding agents to modify safely without regressions.',
          fix: 'Split cohesive responsibilities into smaller focused modules with unit tests.',
          evidenceSummary: [`${file.path} contains ${file.lines.length} lines.`],
        });
      }
    }
  }

  // VeriSpec: Optional PRD / Specification requirement keyword coverage
  if (scopeSet.has('VeriSpec') && options.specText && options.specText.trim().length > 0) {
    rulesRun.add('spec-requirement-coverage');
    const reqLines = options.specText
      .split(/\r?\n/)
      .map((l) => l.replace(/^[\s\-*#\d.)]+/, '').trim())
      .filter((l) => l.length >= 6)
      .slice(0, 20);

    const corpus = decodedFiles.map((f) => `${f.path}\n${f.text}`).join('\n').toLowerCase();

    for (const req of reqLines) {
      checksPerAgent.VeriSpec += 1;
      const keywords = req
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((w) => w.length >= 4 && !['with', 'that', 'this', 'from', 'have', 'must', 'should', 'user', 'users', 'page', 'system'].includes(w));
      const matched = keywords.some((kw) => corpus.includes(kw));
      if (keywords.length > 0 && !matched) {
        addFinding({
          rule: 'spec-requirement-coverage',
          severity: 'medium',
          agent: 'VeriSpec',
          category: 'Requirements coverage',
          path: 'SPECIFICATION.md',
          line: null,
          title: `Requirement may be unimplemented: "${req.slice(0, 68)}"`,
          problem:
            'Key terms from your provided project specification were not observed in the scanned source files.',
          impact:
            'Specified product features may be missing or incomplete prior to release.',
          fix: `Verify whether requirement "${req}" is implemented in the codebase. If missing, implement it with clear tests and re-verify.`,
          evidenceSummary: [
            `Checked requirement keywords (${keywords.slice(0, 4).join(', ')}) across ${decodedFiles.length} scanned files.`,
            'Keyword matching is heuristic; confirm implementation manually.',
          ],
        });
      }
    }
  }

  // Build agent results
  const agents: AgentRunResult[] = ALL_AGENTS.map((name) => {
    const meta = AGENT_METADATA[name];
    const agentFindings = findings.filter((f) => f.agent === name).length;

    if (!scopeSet.has(name)) {
      return {
        name,
        description: meta.description,
        tools: meta.tools,
        status: 'not_applicable',
        checksRun: 0,
        findings: 0,
        note: 'Excluded from selected verification scope.',
      };
    }

    if (!meta.supportsStatic) {
      return {
        name,
        description: meta.description,
        tools: meta.tools,
        status: 'not_run',
        checksRun: 0,
        findings: 0,
        note: 'Not run in local static engine — requires isolated dynamic worker runtime (V0.3+).',
      };
    }

    if (name === 'VeriFix') {
      return {
        name,
        description: meta.description,
        tools: meta.tools,
        status: 'completed',
        checksRun: Math.max(1, findings.length),
        findings: 0,
        note: findings.length
          ? `Generated ${findings.length} evidence-linked AI correction prompts.`
          : 'No findings required remediation prompts.',
      };
    }

    if (name === 'VeriProof') {
      return {
        name,
        description: meta.description,
        tools: meta.tools,
        status: 'completed',
        checksRun: 1,
        findings: 0,
        note: 'Signed scoped verification receipt with SHA-256 evidence commitment.',
      };
    }

    const ran = Math.max(1, checksPerAgent[name]);
    return {
      name,
      description: meta.description,
      tools: meta.tools,
      status: agentFindings > 0 ? 'warning' : 'completed',
      checksRun: ran,
      findings: agentFindings,
      note:
        agentFindings > 0
          ? `${agentFindings} suspected static finding(s) across ${ran} check(s).`
          : `Completed ${ran} static check(s) with no pattern matches.`,
    };
  });

  // Sort findings by severity (critical -> high -> medium -> low)
  const sevOrder: Record<Severity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const lowCount = findings.filter((f) => f.severity === 'low').length;

  // Category scores (transparent deterministic deduction per category)
  const categoryAgents: AgentName[] = [
    'VeriCode',
    'VeriSecurity',
    'VeriFunction',
    'VeriDesign',
    'VeriDatabase',
    'VeriAPI',
    'VeriPerformance',
    'VeriDeploy',
  ];

  const categories: CategoryScore[] = categoryAgents.map((agentName) => {
    const meta = AGENT_METADATA[agentName];
    const agentRes = agents.find((a) => a.name === agentName)!;
    if (agentRes.status === 'not_run' || agentRes.status === 'not_applicable') {
      return {
        key: agentName.toLowerCase(),
        label: meta.category,
        agent: agentName,
        score: null,
        status: agentRes.status,
        passedChecks: 0,
        failedChecks: 0,
      };
    }
    const catFindings = findings.filter((f) => f.agent === agentName);
    const penalty = catFindings.reduce((acc, f) => {
      if (f.severity === 'critical') return acc + 30;
      if (f.severity === 'high') return acc + 18;
      if (f.severity === 'medium') return acc + 10;
      return acc + 4;
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const passed = Math.max(0, agentRes.checksRun - catFindings.length);
    return {
      key: agentName.toLowerCase(),
      label: meta.category,
      agent: agentName,
      score,
      status: agentRes.status,
      passedChecks: passed,
      failedChecks: catFindings.length,
    };
  });

  // Aggregate readiness score (strictly derived from evaluated static categories)
  const evaluatedCats = categories.filter((c) => c.score !== null);
  const rawAvg =
    evaluatedCats.length > 0
      ? Math.round(
          evaluatedCats.reduce((sum, c) => sum + (c.score ?? 0), 0) /
            evaluatedCats.length
        )
      : 0;
  // Critical findings cap readiness score at 74 max so critical issues are never masked
  const readinessScore = criticalCount > 0 ? Math.min(rawAvg, 74) : rawAvg;

  const checksTotal = agents.reduce((sum, a) => sum + a.checksRun, 0);
  const checksPassed = Math.max(0, checksTotal - findings.length);

  let decision: DeploymentDecision;
  if (criticalCount > 0) {
    decision = 'deployment_not_recommended';
  } else if (highCount > 0) {
    decision = 'conditionally_recommended';
  } else if (mediumCount > 0 || lowCount > 0) {
    decision = 'review_required';
  } else {
    decision = 'limited_checks_no_findings';
  }

  // Emit completion evidence events
  for (const agent of agents) {
    if (agent.status === 'completed' || agent.status === 'warning') {
      events.push({
        timestamp: nowStr(),
        level: agent.findings > 0 ? 'warning' : 'success',
        title: `${agent.name} scan completed`,
        detail: agent.note,
      });
    } else if (agent.status === 'not_run') {
      events.push({
        timestamp: nowStr(),
        level: 'info',
        title: `${agent.name} skipped (worker required)`,
        detail: agent.note,
      });
    }
  }

  const manifestDigest = manifestHash.digest('hex');
  const verifiedAt = new Date().toISOString();
  const notRunModules = agents
    .filter((a) => a.status === 'not_run' || a.status === 'not_applicable')
    .map((a) => a.name);

  const receipt = signReceipt({
    receiptId: `vtr_${runId.slice(0, 12)}`,
    schemaVersion: 1,
    projectName: options.projectName,
    projectVersion: options.projectVersion || 'v1.0.0',
    runId,
    verifiedAt,
    checksPerformed: checksTotal,
    scope: Array.from(scopeSet),
    notRunModules,
    archiveSha256,
    scannedManifestSha256: manifestDigest,
    evaluatorStatus: findings.length === 0 ? 'verified_limited_static' : 'issues_detected',
    disclaimer:
      'Verification does not guarantee an application is bug-free or secure. It provides an independent static evaluation based strictly on the checks performed at the time of verification.',
  });

  events.push({
    timestamp: nowStr(),
    level: 'success',
    title: 'Scoped Verification Receipt signed',
    detail: `Commitment ${receipt.evidenceCommitment.slice(0, 18)}… generated for ${files.length} files.`,
  });

  const durationMs = Math.max(12, Date.now() - startedAt);

  return {
    id: runId,
    userId: options.userId,
    projectId: options.projectId,
    projectName: options.projectName,
    projectType: options.projectType || 'Web App',
    projectVersion: options.projectVersion || 'v1.0.0',
    inputMethod: options.inputMethod,
    isSampleFixture: Boolean(options.isSampleFixture),
    schemaVersion: 1,
    createdAt: verifiedAt,
    durationMs,
    archiveSha256,
    scannedManifestSha256: manifestDigest,
    filesScanned: files.length,
    filesSkipped: skippedPaths.length,
    skippedPaths: skippedPaths.slice(0, 200),
    selectedScope: Array.from(scopeSet),
    specProvided: Boolean(options.specText && options.specText.trim().length > 0),
    rulesRun: Array.from(rulesRun),
    checksPassed,
    checksTotal,
    readinessScore,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    decision,
    findings,
    agents,
    categories,
    evidenceStream: events,
    limitations: [
      'Static heuristic and structural checks only; no user code is executed on this server.',
      'Dynamic browser tests (VeriFunction / Playwright) and runtime profiling (VeriPerformance / Lighthouse) are marked not_run until an isolated worker runtime is connected.',
      'Findings are suspected until independently reproduced. Clean scans do not certify universal security or bug-free status.',
      'Comparison matches rule/path/occurrence; confirm code changes manually.',
    ],
    receipt,
  };
}

export function compareRuns(
  before: VerificationRun,
  after: VerificationRun
): ComparisonResult {
  const beforeMap = new Map(before.findings.map((f) => [f.id, f]));
  const afterMap = new Map(after.findings.map((f) => [f.id, f]));

  const resolvedFindings = before.findings.filter((f) => !afterMap.has(f.id));
  const newFindings = after.findings.filter((f) => !beforeMap.has(f.id));
  const persistentFindings = after.findings.filter((f) => beforeMap.has(f.id));

  return {
    projectId: after.projectId,
    projectName: after.projectName,
    before,
    after,
    scoreDelta: after.readinessScore - before.readinessScore,
    resolvedFindings,
    newFindings,
    persistentFindings,
    criticalDelta: after.criticalCount - before.criticalCount,
    highDelta: after.highCount - before.highCount,
    mediumDelta: after.mediumCount - before.mediumCount,
    lowDelta: after.lowCount - before.lowCount,
  };
}
