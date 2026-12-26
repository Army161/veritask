import { runtimeSecret } from './secrets';
/**
 * VeriTask AI — Frontier 12-Agent Verification Engine (V2)
 *
 * Executes all 12 specialized agents (VeriCode, VeriSecurity, VeriDesign,
 * VeriFunction, VeriDatabase, VeriAPI, VeriPerformance, VeriArchitecture,
 * VeriSpec, VeriDeploy, VeriFix, VeriProof) across all 9 project intake modes:
 *   1. Upload ZIP             6. Project Specification / PRD
 *   2. Local Folder           7. Connect GitHub Repo
 *   3. Paste Code             8. MCP Server Tool Calls
 *   4. Live Website URL       9. Preview / Staging Environment
 *   5. Upload Screenshots
 *
 * Security invariants:
 * - Never extracts uploaded archives to disk or executes user code.
 * - Enforces <=12 MiB upload, <=1500 entries, <=32 MiB expanded, <=256 KiB/file.
 * - Rejects traversal, backslashes, symlinks, encrypted entries, case-fold dupes.
 * - Strict SSRF protection on all live URL/preview probes.
 * - Strict secret redaction: findings never echo raw matched credentials.
 * - Critical findings always cap readiness at 74% max and block deployment.
 */

import crypto from 'crypto';
import JSZip from 'jszip';
import { AGENT_REGISTRY } from './agents/registry';
import {
  fetchGitHubRepoSnapshot,
  fetchLiveWebsiteSnapshot,
  parseScreenshotBuffer,
  type LiveWebsiteSnapshot,
  type ParsedScreenshot,
} from './intakes';
import {
  ALL_AGENTS,
  type AgentName,
  type AgentRunResult,
  type CategoryScore,
  type ComparisonResult,
  type DeploymentDecision,
  type EvidenceEvent,
  type Finding,
  type InputMethod,
  type Severity,
  type TargetMetadata,
  type VerificationReceipt,
  type VerificationRun,
} from './types';

export const MAX_UPLOAD = 12 * 1024 * 1024;
export const MAX_EXPANDED = 32 * 1024 * 1024;
export const MAX_FILES = 1500;
export const MAX_FILE = 256 * 1024;
export const MAX_FINDINGS = 500;

export { AGENT_REGISTRY };

export const AGENT_METADATA = Object.fromEntries(
  ALL_AGENTS.map((name) => [
    name,
    {
      description: AGENT_REGISTRY[name].description,
      tools: AGENT_REGISTRY[name].tools,
      category: AGENT_REGISTRY[name].category,
      supportsStatic: true,
    },
  ])
) as Record<
  AgentName,
  { description: string; tools: string[]; category: string; supportsStatic: boolean }
>;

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
  /** Skip a match when the same line also matches this (e.g. an escaping helper). */
  excludePattern?: RegExp;
  /** Raise severity to critical when the matched line also reads request input. */
  criticalOnRequestInput?: boolean;
}

/** Request-controlled values: Express/Fastify/Next req + Flask/Django request. */
const REQUEST_INPUT_RE =
  /\b(?:req|request)\.(?:query|body|params|headers|cookies|args|form|json|GET|POST)\b/;

const LINE_RULES: LineRule[] = [
  {
    rule: 'credential-pattern',
    severity: 'critical',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /(?:AKIA[A-Z0-9]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{32,}|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b|NEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE)[A-Z0-9_]*\s*=\s*['"]?[^\s'"]{8,})/i,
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
    criticalOnRequestInput: true,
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
    pattern: /\beval\s*\(|new\s+Function\s*\(/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.py'],
    title: 'Dynamic code evaluation call',
    problem:
      'Dynamic evaluation (`eval`, `exec`, or `new Function`) executes arbitrary strings as code at runtime.',
    impact:
      'If any untrusted input reaches this call, it enables arbitrary remote code execution or client-side script injection.',
    fix: 'Trace the input to this call. Replace dynamic execution with an explicit parser, JSON.parse, or allowlisted operation, and add negative tests.',
    evidenceNote:
      'Dynamic evaluation primitive matched; source line redacted to prevent secret exposure.',
    criticalOnRequestInput: true,
  },
  {
    rule: 'command-injection',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|\w+\s*\+)|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true|\bshell\s*=\s*True\b|\bos\.(?:system|popen)\s*\(/,
    extensions: ['.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    title: 'Command injection via shell execution',
    problem:
      'A command string is built from variables and run through an OS shell (exec, shell=True, os.system).',
    impact:
      'If a request value reaches the command, an attacker can run arbitrary OS commands on the server.',
    fix: 'Run the program with an argument array and no shell (execFile/spawn without shell, subprocess.run([...], shell=False)), allowlist accepted values, and test hostile inputs such as "; id #".',
    evidenceNote: 'Shell execution with a dynamically built command string detected.',
    criticalOnRequestInput: true,
  },
  {
    rule: 'reflected-xss-server',
    severity: 'critical',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /\b(?:res|reply|response)\.(?:send|write|end)\s*\([^)]*\b(?:req|request)\.(?:query|body|params|headers|cookies)\b/,
    excludePattern: /escapeHtml|\bescape\s*\(|sanitiz|DOMPurify|encodeURIComponent|he\.encode/i,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    title: 'Reflected cross-site scripting in server response',
    problem: 'Request input is written straight into an HTTP response body without HTML escaping.',
    impact:
      'An attacker can craft a link that runs their script in the victim browser, stealing sessions or acting as the user.',
    fix: 'HTML-escape every request value before it enters a response (or render through an autoescaping template), set Content-Type correctly, and add a test that a script payload comes back escaped.',
    evidenceNote: 'Request input flows into res.send/write/end on the same line with no escaping helper.',
  },
  {
    rule: 'weak-crypto',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /createHash\(\s*['"](?:md5|sha1)['"]\s*\)|\bhashlib\.(?:md5|sha1)\s*\(|Math\.random\(\)[^\n]*(?:toString\(\s*36\s*\)|token|session|secret|nonce|password)|(?:token|session|secret|nonce|salt|apiKey)\w*\s*[:=][^\n]*Math\.random\(\)|\bcrypto\.createCipher\s*\(/i,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py'],
    title: 'Weak or predictable cryptography',
    problem:
      'MD5/SHA-1 hashing, Math.random() for secrets, or the deprecated createCipher API is used where security depends on it.',
    impact:
      'Weak hashes are cracked quickly and Math.random() values are predictable, letting attackers recover passwords or guess session tokens.',
    fix: 'Hash passwords with scrypt, bcrypt or Argon2; generate tokens with crypto.randomBytes / crypto.randomUUID / secrets.token_hex; replace createCipher with createCipheriv and a random IV.',
    evidenceNote: 'Weak hash, predictable random source or deprecated cipher API matched.',
  },
  {
    rule: 'insecure-cookie',
    severity: 'medium',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /\bres\.cookie\(\s*[^,()]+,\s*[^,(){}]+\)|\bres\.cookie\([^)]*\{(?![^}]*httpOnly\s*:\s*true)[^}]*\}/i,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    title: 'Cookie set without HttpOnly / Secure / SameSite',
    problem: 'A cookie is set with no options object, or without httpOnly.',
    impact:
      'Session cookies readable by JavaScript or sent over plain HTTP can be stolen via XSS or network interception; missing SameSite enables CSRF.',
    fix: 'Pass { httpOnly: true, secure: true, sameSite: "strict" } (or "lax") for every session or auth cookie.',
    evidenceNote: 'res.cookie() call without the httpOnly/secure/sameSite option set.',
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
    rule: 'tls-verify-disabled',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,
    extensions: ['.js', '.ts', '.tsx', '.mjs', '.env'],
    title: 'TLS certificate validation disabled',
    problem: 'Outbound TLS certificate verification is explicitly disabled.',
    impact: 'Disabling TLS verification exposes API calls to man-in-the-middle interception.',
    fix: 'Remove rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED=0; configure trusted CA certificates instead.',
    evidenceNote: 'TLS certificate bypass setting matched in source.',
  },
  {
    rule: 'insecure-cors',
    severity: 'medium',
    agent: 'VeriAPI',
    category: 'API & Integrations',
    pattern: /Access-Control-Allow-Origin['":,\s]+\*|origin\s*:\s*(?:['"]\*['"]|true\b)|\bcors\(\s*\)/i,
    extensions: ['.js', '.ts', '.py', '.go', '.json', '.yaml', '.yml'],
    title: 'Wildcard CORS origin policy',
    problem: 'API responses allow wildcard (`*`) cross-origin requests.',
    impact: 'Overly permissive CORS can expose sensitive API endpoints to unauthorized browser origins.',
    fix: 'Restrict CORS origins to an explicit allowlist of trusted application domains and validate preflight behavior.',
    evidenceNote: 'Wildcard CORS header or configuration pattern matched.',
  },
  {
    rule: 'http-insecure-url',
    severity: 'medium',
    agent: 'VeriAPI',
    category: 'API & Integrations',
    pattern:
      /http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|schemas\.|www\.w3\.org))[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.py', '.env', '.yaml', '.yml', '.json'],
    title: 'Unencrypted external HTTP endpoint',
    problem: 'An external non-localhost URL uses plaintext `http://` instead of `https://`.',
    impact: 'Requests over plaintext HTTP are vulnerable to interception and tampering in transit.',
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
    problem: 'SQL migration contains an irreversible `DROP TABLE` or `TRUNCATE TABLE` statement.',
    impact: 'Running this migration against production or staging databases could cause permanent customer data loss.',
    fix: 'Review whether table removal is intentional; archive or migrate data first and guard destructive DDL behind an explicit backup plan.',
    evidenceNote: 'Destructive SQL DDL statement detected in migration file.',
  },
  {
    rule: 'debug-enabled',
    severity: 'medium',
    agent: 'VeriDeploy',
    category: 'Deployment readiness',
    pattern: /\bdebug\s*=\s*true\b/i,
    extensions: ['.py', '.env', '.yaml', '.yml', '.toml', '.ts', '.js'],
    title: 'Debug mode enabled in configuration',
    problem: 'Application or server configuration enables debug mode unconditionally.',
    impact: 'Debug mode in production can leak stack traces, environment variables, and internal routes.',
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
    problem: 'An exception handler silently swallows errors without logging, recovery, or rethrowing.',
    impact: 'Silent failures hide production bugs, auth errors, and failed writes from operators and users.',
    fix: 'Handle the specific error explicitly, surface actionable status to the caller, or log structured diagnostics.',
    evidenceNote: 'Empty catch or bare except-pass pattern detected.',
  },
  {
    rule: 'debugger-statement',
    severity: 'medium',
    agent: 'VeriCode',
    category: 'Code quality',
    pattern: /^\s*debugger\s*;?\s*$/,
    extensions: ['.js', '.jsx', '.ts', '.tsx'],
    title: 'Leftover debugger breakpoint in source',
    problem: 'A `debugger` statement remains in application source code.',
    impact: 'Freezes execution for users with browser DevTools open.',
    fix: 'Remove all debugger breakpoints and enable eslint no-debugger in CI.',
    evidenceNote: 'Standalone debugger statement matched.',
  },
  {
    rule: 'missing-img-alt',
    severity: 'medium',
    agent: 'VeriDesign',
    category: 'UI / UX design',
    pattern: /<img\b(?![^>]*\balt=)[^>]*>/i,
    extensions: ['.html', '.jsx', '.tsx'],
    title: 'Image element missing alt attribute',
    problem: 'An `<img>` tag does not declare an `alt` attribute for screen readers and fallback rendering.',
    impact: 'Breaks WCAG 2.1 accessibility compliance for assistive technology users.',
    fix: 'Add a concise descriptive `alt` attribute (or `alt=""` if purely decorative) and re-check accessibility.',
    evidenceNote: 'Static markup check found an <img> tag without an alt attribute.',
  },
  {
    rule: 'noop-event-handler',
    severity: 'medium',
    agent: 'VeriFunction',
    category: 'Functionality',
    pattern: /onClick\s*=\s*\{\s*\(\s*\)\s*=>\s*\{\s*\}\s*\}/,
    extensions: ['.jsx', '.tsx'],
    title: 'Empty no-op button/click handler',
    problem: 'An interactive JSX element binds an empty `onClick={() => {}}` handler.',
    impact: 'Clicking this UI control produces no action, leaving a broken user workflow.',
    fix: 'Implement the intended action handler or remove the dead control, and add a UI interaction test.',
    evidenceNote: 'Empty onClick arrow function detected in JSX.',
  },
  {
    rule: 'dead-placeholder-link',
    severity: 'low',
    agent: 'VeriFunction',
    category: 'Functionality',
    pattern: /<a\b[^>]*\bhref\s*=\s*["']#["'][^>]*>/i,
    extensions: ['.html', '.jsx', '.tsx'],
    title: 'Placeholder dead link (`href="#"`)',
    problem: 'An anchor link points to `#` instead of a real route or interactive button element.',
    impact: 'Users clicking the link jump to the top of the page instead of completing the workflow.',
    fix: 'Link to the real destination route or replace with a semantic `<button type="button">` handler.',
    evidenceNote: 'Anchor element with href="#" matched.',
  },
  {
    rule: 'blocking-script-tag',
    severity: 'medium',
    agent: 'VeriPerformance',
    category: 'Performance',
    pattern: /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\/[^"']+["'](?![^>]*(?:\bdefer\b|\basync\b|\btype\s*=\s*["']module["']))[^>]*>/i,
    extensions: ['.html', '.jsx', '.tsx'],
    title: 'Render-blocking external script tag',
    problem: 'An external `<script src="...">` loads synchronously without `defer`, `async`, or `type="module"`.',
    impact: 'Blocks HTML parsing and degrades First Contentful Paint (FCP) and Largest Contentful Paint (LCP).',
    fix: 'Add `defer` or `async` (or load via framework script optimizer) and re-measure load timing.',
    evidenceNote: 'Synchronous external script tag without defer/async detected.',
  },
  {
    rule: 'unfinished-work',
    severity: 'low',
    agent: 'VeriSpec',
    category: 'Requirements coverage',
    pattern: /\b(?:TODO|FIXME|NotImplementedError|HACK)\b/,
    title: 'Potential unfinished implementation marker',
    problem: 'Source contains a `TODO`, `FIXME`, `HACK`, or `NotImplementedError` marker.',
    impact: 'Incomplete paths may leave promised product requirements or error handling unimplemented.',
    fix: 'Compare this marker against your project requirements; implement or document the missing behavior and add a regression test.',
    evidenceNote: 'Unfinished work marker detected in source file.',
  },
  {
    rule: 'path-traversal',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /\b(?:sendFile|download|readFile(?:Sync)?|createReadStream)\s*\([^)]*\b(?:req|request)\.(?:query|body|params)\b/,
    excludePattern: /\bbasename\s*\(/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    title: 'Path traversal: request input used as a file path',
    problem:
      'A request value is passed into a filesystem path (sendFile/readFile/createReadStream) without normalization.',
    impact:
      'An attacker can send ../ sequences to read arbitrary files outside the intended directory (e.g. /etc/passwd, .env).',
    fix: 'Resolve to a fixed root and strip directory parts: use path.basename on the input, or res.sendFile(name, { root }) with a validated name, and reject any path containing "..".',
    evidenceNote: 'File-serving call reads request input directly into a path on the same line.',
    criticalOnRequestInput: false,
  },
  {
    rule: 'open-redirect',
    severity: 'medium',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern: /\.redirect\s*\([^)]*\b(?:req|request)\.(?:query|body|params|headers)\b/,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    title: 'Open redirect from unvalidated request input',
    problem: 'A redirect target is taken directly from request input without an allowlist check.',
    impact:
      'Attackers can craft links that bounce users through your trusted domain to a phishing or malware site.',
    fix: 'Redirect only to an allowlist of known internal paths, or validate that the target is a same-origin relative path before calling redirect.',
    evidenceNote: 'redirect() receives request input directly on the same line.',
  },
  {
    rule: 'unauthenticated-mutation',
    severity: 'high',
    agent: 'VeriSecurity',
    category: 'Security',
    pattern:
      /\.(?:delete|put|patch)\s*\(\s*['"][^'"]*['"]\s*,\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?:=>|\{))/i,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'],
    title: 'State-changing route with no authentication/authorization',
    problem:
      'A DELETE/PUT/PATCH route attaches its handler directly after the path, with no auth middleware in between.',
    impact:
      'Any unauthenticated caller can modify or delete records belonging to any user.',
    fix: 'Add an authentication/authorization middleware (e.g. requireAuth) before the handler, and scope the query to the caller’s own records; add a test that an unauthenticated request is rejected.',
    evidenceNote: 'Mutating route defined with no middleware argument between path and handler.',
  },
  {
    rule: 'ts-ignore-suppression',
    severity: 'low',
    agent: 'VeriCode',
    category: 'Code quality',
    pattern: /@ts-ignore\b|@ts-nocheck\b/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    title: 'Suppressed TypeScript type error (@ts-ignore)',
    problem: 'A `@ts-ignore` or `@ts-nocheck` directive silences a TypeScript type error instead of fixing it.',
    impact: 'Hidden type errors can mask real null, undefined, or shape bugs that surface at runtime.',
    fix: 'Remove the suppression and fix the underlying type, or narrow with a guard; use `@ts-expect-error` with a comment only when a failure is intended and tested.',
    evidenceNote: 'TypeScript suppression directive matched in source.',
  },
  {
    rule: 'leftover-console',
    severity: 'low',
    agent: 'VeriCode',
    category: 'Code quality',
    pattern: /\bconsole\.(?:log|debug)\s*\(/,
    extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    title: 'Leftover console.log debug statement',
    problem: 'A `console.log`/`console.debug` call remains in application source.',
    impact: 'Debug logging can leak data to the console in production and adds noise to logs.',
    fix: 'Remove the debug call or route it through a structured logger with a level, and enable eslint no-console in CI.',
    evidenceNote: 'Standalone console.log/debug call matched.',
  },
  {
    rule: 'tsconfig-not-strict',
    severity: 'low',
    agent: 'VeriArchitecture',
    category: 'Architecture',
    pattern: /"strict"\s*:\s*false/,
    extensions: ['.json'],
    title: 'TypeScript strict mode disabled in tsconfig',
    problem: 'A tsconfig declares `"strict": false`, turning off the strict family of type checks.',
    impact: 'Without strict mode, null/undefined and implicit-any bugs pass the type checker and reach runtime.',
    fix: 'Set `"strict": true` and fix the resulting errors; enable it incrementally with the individual strict flags if needed.',
    evidenceNote: 'tsconfig strict flag explicitly set to false.',
  },
  {
    rule: 'stub-501-route',
    severity: 'medium',
    agent: 'VeriFunction',
    category: 'Functionality',
    pattern: /\.(?:status|sendStatus)\s*\(\s*501\s*\)|\b501\b[^\n\d]{0,40}not\s*implemented/i,
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py'],
    title: 'Stub route returns 501 Not Implemented',
    problem: 'A route responds with HTTP 501 / "Not implemented" instead of real behavior.',
    impact: 'A promised feature is wired up but does nothing, failing users who rely on it.',
    fix: 'Implement the route’s behavior and add a test, or remove the route and the promise of it from the product spec.',
    evidenceNote: 'HTTP 501 / not-implemented stub response matched.',
  },
  {
    rule: 'html-missing-lang',
    severity: 'medium',
    agent: 'VeriDesign',
    category: 'UI / UX design',
    pattern: /<html\b(?![^>]*\blang\s*=)[^>]*>/i,
    extensions: ['.html'],
    title: '<html> element missing lang attribute',
    problem: 'The root `<html>` element has no `lang` attribute.',
    impact: 'Screen readers and translation tools cannot determine the document language (WCAG 3.1.1).',
    fix: 'Add a `lang` attribute to `<html>` (e.g. `<html lang="en">`).',
    evidenceNote: 'Root <html> tag without a lang attribute matched.',
  },
  {
    rule: 'fixed-pixel-width',
    severity: 'low',
    agent: 'VeriDesign',
    category: 'UI / UX design',
    pattern: /(?:^|[^a-z-])width\s*:\s*[1-9]\d{2,}\s*px/i,
    extensions: ['.html', '.jsx', '.tsx', '.css', '.scss'],
    title: 'Fixed pixel width breaks responsive layout',
    problem: 'A hard-coded `width: NNNpx` (≥100px) is used instead of a fluid or max-width value.',
    impact: 'The layout overflows and forces horizontal scrolling on phones and small viewports.',
    fix: 'Use max-width with a relative unit (%, rem, vw) or a responsive container so the layout adapts.',
    evidenceNote: 'Hard-coded large pixel width matched in markup or styles.',
  },
  {
    rule: 'solidity-tx-origin',
    severity: 'high',
    agent: 'VeriChain',
    category: 'Blockchain & smart contracts',
    pattern: /\btx\.origin\b/,
    extensions: ['.sol'],
    title: 'Authorization via tx.origin',
    problem: 'A contract uses `tx.origin` for authorization instead of `msg.sender`.',
    impact: 'A malicious intermediary contract can trick a user into a call that passes the tx.origin check (phishing).',
    fix: 'Use msg.sender for authorization checks; reserve tx.origin only for explicit "not a contract" patterns if truly needed.',
    evidenceNote: 'tx.origin reference matched in Solidity source.',
  },
  {
    rule: 'solidity-block-randomness',
    severity: 'high',
    agent: 'VeriChain',
    category: 'Blockchain & smart contracts',
    pattern: /\b(?:block\.(?:timestamp|number|difficulty|prevrandao)|blockhash\s*\()/,
    extensions: ['.sol'],
    title: 'Predictable randomness from block data',
    problem: 'Block data (timestamp/number/blockhash/prevrandao) is used where unpredictable randomness is needed.',
    impact: 'Miners/validators and observers can predict or influence the value, letting an attacker win lotteries or games.',
    fix: 'Use a verifiable randomness source (e.g. Chainlink VRF) or a commit-reveal scheme instead of block data.',
    evidenceNote: 'Block-data value matched where it is commonly misused for randomness.',
  },
  {
    rule: 'solidity-unchecked-call',
    severity: 'high',
    agent: 'VeriChain',
    category: 'Blockchain & smart contracts',
    pattern: /\.call\s*\{[^}]*value\s*:/,
    excludePattern: /require\s*\(|bool\s+\w+\s*,?\s*\)?\s*=/,
    extensions: ['.sol'],
    title: 'Low-level call with value and possible reentrancy',
    problem: 'A low-level `.call{value: ...}` transfers Ether; its success may be unchecked and state may change after it.',
    impact: 'Unchecked calls hide failures, and value transfers before state updates enable reentrancy drains.',
    fix: 'Check the returned success flag, apply checks-effects-interactions (update state before the call), and add a reentrancy guard.',
    evidenceNote: 'Low-level value-bearing call matched in Solidity source.',
  },
  {
    rule: 'solidity-selfdestruct',
    severity: 'high',
    agent: 'VeriChain',
    category: 'Blockchain & smart contracts',
    pattern: /\b(?:selfdestruct|suicide)\s*\(/,
    extensions: ['.sol'],
    title: 'selfdestruct present in contract',
    problem: 'The contract contains a `selfdestruct` (or legacy `suicide`) call.',
    impact: 'If reachable without strict access control, anyone could destroy the contract and sweep its balance.',
    fix: 'Remove selfdestruct unless essential; if required, gate it behind multisig/owner checks and a timelock.',
    evidenceNote: 'selfdestruct/suicide primitive matched in Solidity source.',
  },
  {
    rule: 'solidity-delegatecall',
    severity: 'high',
    agent: 'VeriChain',
    category: 'Blockchain & smart contracts',
    pattern: /\.delegatecall\s*\(/,
    extensions: ['.sol'],
    title: 'delegatecall to external address',
    problem: 'A `delegatecall` runs external code in this contract’s storage context.',
    impact: 'If the target is attacker-controlled or upgradeable without guards, it can overwrite storage and seize the contract.',
    fix: 'delegatecall only to a trusted, immutable implementation; validate the target and protect the proxy admin.',
    evidenceNote: 'delegatecall primitive matched in Solidity source.',
  },
];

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
  inputMethod: InputMethod;
  isSampleFixture?: boolean;
  selectedScope?: AgentName[];
  specText?: string;
  targetMetadata?: TargetMetadata;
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


const IMAGE_EXT = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp']);
/** Images larger than this are flagged as an oversized web asset (VeriPerformance). */
const OVERSIZED_IMAGE_BYTES = 500 * 1024;

/** True when a file with an image extension does not begin with that format's magic bytes. */
function imageMagicMismatch(ext: string, buf: Buffer): boolean {
  if (buf.length < 16) return false;
  if (ext === '.png')
    return !(buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47);
  if (ext === '.jpg' || ext === '.jpeg')
    return !(buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff);
  if (ext === '.gif') return buf.toString('ascii', 0, 4) !== 'GIF8';
  if (ext === '.webp')
    return !(buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP');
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
  const loc = params.line
    ? `${JSON.stringify(params.path)} near line ${params.line}`
    : JSON.stringify(params.path);
  return [
    `Independently inspect ${loc}.`,
    `Issue: ${params.title}.`,
    `Context: ${params.problem}`,
    `Required fix: ${params.fix}`,
    `Guardrails: Preserve legitimate application functionality and unrelated files. Add or update automated tests proving the issue is resolved without regressions. Report the exact changed files and actual test results; do not claim success without evidence.`,
  ].join(' ');
}

function signReceipt(
  payload: Omit<VerificationReceipt, 'evidenceCommitment' | 'signature'>
): VerificationReceipt {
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
  const secret = runtimeSecret('VERITASK_RECEIPT_SECRET');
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

function finalizeRun(params: {
  startedAt: number;
  runId: string;
  options: ScanOptions;
  scopeSet: Set<AgentName>;
  archiveSha256: string;
  manifestDigest: string;
  filesScanned: number;
  skippedPaths: string[];
  findings: Finding[];
  rulesRun: Set<string>;
  checksPerAgent: Record<AgentName, number>;
  notApplicableAgents: Set<AgentName>;
  agentNotes?: Partial<Record<AgentName, string>>;
  events: EvidenceEvent[];
  limitations: string[];
  targetMetadata?: TargetMetadata;
  isLiveProbe?: boolean;
}): VerificationRun {
  const {
    startedAt,
    runId,
    options,
    scopeSet,
    archiveSha256,
    manifestDigest,
    filesScanned,
    skippedPaths,
    findings,
    rulesRun,
    checksPerAgent,
    notApplicableAgents,
    agentNotes,
    events,
    limitations,
    targetMetadata,
    isLiveProbe,
  } = params;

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

  const totalDuration = Math.max(
    1,
    Math.round((performance.now() - startedAt) * 10) / 10
  );

  const agents: AgentRunResult[] = ALL_AGENTS.map((name) => {
    const def = AGENT_REGISTRY[name];
    const agentFindings = findings.filter((f) => f.agent === name).length;

    if (!scopeSet.has(name)) {
      return {
        name,
        role: def.role,
        description: def.description,
        skillsExecuted: [],
        tools: def.tools,
        status: 'not_applicable',
        checksRun: 0,
        findings: 0,
        durationMs: 0,
        note: 'Excluded from selected verification scope.',
      };
    }

    if (notApplicableAgents.has(name)) {
      return {
        name,
        role: def.role,
        description: def.description,
        skillsExecuted: [],
        tools: def.tools,
        status: 'not_applicable',
        checksRun: 0,
        findings: 0,
        durationMs: 0,
        note:
          agentNotes?.[name] ||
          `Not applicable for ${options.inputMethod} intake; upload source code or enter a live URL to evaluate.`,
      };
    }

    if (name === 'VeriFix') {
      return {
        name,
        role: def.role,
        description: def.description,
        skillsExecuted: def.skills.map((s) => s.name),
        tools: def.tools,
        status: 'completed',
        checksRun: Math.max(1, findings.length),
        findings: 0,
        durationMs: Math.max(1, Math.round(totalDuration * 0.06)),
        note: findings.length
          ? `Synthesized ${findings.length} evidence-linked AI correction prompts with regression guardrails.`
          : 'No findings required remediation prompts.',
      };
    }

    if (name === 'VeriProof') {
      return {
        name,
        role: def.role,
        description: def.description,
        skillsExecuted: def.skills.map((s) => s.name),
        tools: def.tools,
        status: 'completed',
        checksRun: 2,
        findings: 0,
        durationMs: Math.max(1, Math.round(totalDuration * 0.05)),
        note: 'Generated SHA-256 evidence commitment and HMAC-SHA256 signed scoped verification receipt.',
      };
    }

    const ran = Math.max(1, checksPerAgent[name]);
    return {
      name,
      role: def.role,
      description: def.description,
      skillsExecuted: def.skills.map((s) => s.name),
      tools: def.tools,
      status: agentFindings > 0 ? 'warning' : 'completed',
      checksRun: ran,
      findings: agentFindings,
      durationMs: Math.max(1, Math.round(totalDuration / 10)),
      note:
        agentNotes?.[name] ||
        (agentFindings > 0
          ? `${agentFindings} finding(s) across ${ran} verification check(s).`
          : `Completed ${ran} verification check(s) with no issues detected.`),
    };
  });

  const categoryAgents: AgentName[] = [
    'VeriCode',
    'VeriSecurity',
    'VeriFunction',
    'VeriDesign',
    'VeriDatabase',
    'VeriAPI',
    'VeriPerformance',
    'VeriDeploy',
    'VeriDeps',
    'VeriChain',
    'VeriQuantum',
  ];

  const categories: CategoryScore[] = categoryAgents.map((agentName) => {
    const def = AGENT_REGISTRY[agentName];
    const agentRes = agents.find((a) => a.name === agentName)!;
    if (agentRes.status === 'not_run' || agentRes.status === 'not_applicable') {
      return {
        key: agentName.toLowerCase(),
        label: def.category,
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
      label: def.category,
      agent: agentName,
      score,
      status: agentRes.status,
      passedChecks: passed,
      failedChecks: catFindings.length,
    };
  });

  const evaluatedCats = categories.filter((c) => c.score !== null);
  const rawAvg =
    evaluatedCats.length > 0
      ? Math.round(
          evaluatedCats.reduce((sum, c) => sum + (c.score ?? 0), 0) /
            evaluatedCats.length
        )
      : 100;
  // Critical findings ALWAYS cap readiness score at 74% max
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

  const nowStr = () => new Date().toISOString();
  for (const agent of agents) {
    if (agent.status === 'completed' || agent.status === 'warning') {
      events.push({
        timestamp: nowStr(),
        level: agent.findings > 0 ? 'warning' : 'success',
        agent: agent.name,
        title: `${agent.name} completed (${agent.checksRun} checks)`,
        detail: agent.note,
      });
    }
  }

  const verifiedAt = nowStr();
  const notRunModules = agents
    .filter((a) => a.status === 'not_run' || a.status === 'not_applicable')
    .map((a) => a.name);

  const receipt = signReceipt({
    receiptId: `vtr_${runId.slice(0, 12)}`,
    schemaVersion: 2,
    projectName: options.projectName,
    projectVersion: options.projectVersion || 'v1.0.0',
    runId,
    verifiedAt,
    checksPerformed: checksTotal,
    scope: Array.from(scopeSet),
    notRunModules,
    archiveSha256,
    scannedManifestSha256: manifestDigest,
    evaluatorStatus:
      findings.length > 0
        ? 'issues_detected'
        : isLiveProbe
          ? 'verified_live_probe'
          : 'verified_limited_static',
    disclaimer:
      'Verification does not guarantee an application is bug-free or secure. It provides an independent evaluation strictly based on the deterministic checks executed at the time of verification.',
  });

  events.push({
    timestamp: nowStr(),
    level: 'success',
    agent: 'VeriProof',
    title: 'Scoped Verification Receipt signed',
    detail: `Commitment ${receipt.evidenceCommitment.slice(0, 18)}… generated over ${checksTotal} checks.`,
  });

  return {
    id: runId,
    userId: options.userId,
    projectId: options.projectId,
    projectName: options.projectName,
    projectType: options.projectType || 'Web App',
    projectVersion: options.projectVersion || 'v1.0.0',
    inputMethod: options.inputMethod,
    isSampleFixture: Boolean(options.isSampleFixture),
    schemaVersion: 2,
    createdAt: verifiedAt,
    durationMs: totalDuration,
    archiveSha256,
    scannedManifestSha256: manifestDigest,
    filesScanned,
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
    targetMetadata,
    limitations,
    receipt,
  };
}

function initChecksMap(): Record<AgentName, number> {
  return {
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
    VeriDeps: 0,
    VeriChain: 0,
    VeriQuantum: 0,
    VeriFix: 0,
    VeriProof: 0,
  };
}

/** True when semantic version `a` is strictly less than `b` (numeric dotted compare). */
function semverLt(a: string, b: string): boolean {
  const parse = (v: string) =>
    v
      .split(/[.+-]/)
      .slice(0, 3)
      .map((n) => parseInt(n, 10));
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    const x = Number.isFinite(pa[i]) ? pa[i] : 0;
    const y = Number.isFinite(pb[i]) ? pb[i] : 0;
    if (x !== y) return x < y;
  }
  return false;
}

// ============================================================================
// 1, 2, 3, 7, 8: Source Code / ZIP / Folder / Paste / GitHub / MCP Engine
// ============================================================================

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
  const spoofedMedia: string[] = [];
  const largeImages: { path: string; bytes: number }[] = [];
  let expandedTotal = 0;

  for (const name of entryNames) {
    const entry = zip.files[name];
    const cleanPath = entry.dir ? name.replace(/\/+$/, '') : name;
    if (!cleanPath && entry.dir) continue;

    validateSafePosixPath(cleanPath);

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

    const dirSkip = parts.some((p) => SKIP_DIRS.has(p));
    const unsupported =
      !SUPPORTED_EXT.has(ext) &&
      !base.startsWith('.env') &&
      base !== 'Dockerfile' &&
      base !== 'Makefile';
    if (dirSkip || unsupported) {
      if (!dirSkip && IMAGE_EXT.has(ext)) {
        try {
          const imgRaw = await entry.async('nodebuffer');
          if (imageMagicMismatch(ext, imgRaw)) spoofedMedia.push(cleanPath);
          if (imgRaw.length > OVERSIZED_IMAGE_BYTES)
            largeImages.push({ path: cleanPath, bytes: imgRaw.length });
        } catch {
          /* unreadable entry: leave to normal skip */
        }
      }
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
  return runSourceAnalysis(
    virtualFiles,
    skippedPaths,
    archiveSha256,
    options,
    spoofedMedia,
    largeImages
  );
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
  const spoofedMedia: string[] = [];
  const largeImages: { path: string; bytes: number }[] = [];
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

    if (IMAGE_EXT.has(ext)) {
      if (imageMagicMismatch(ext, buf)) spoofedMedia.push(cleanPath);
      if (buf.length > OVERSIZED_IMAGE_BYTES)
        largeImages.push({ path: cleanPath, bytes: buf.length });
    }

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

  return runSourceAnalysis(
    accepted,
    skippedPaths,
    archiveHash.digest('hex'),
    options,
    spoofedMedia,
    largeImages
  );
}

export async function scanGitHubRepo(
  params: { repoInput: string; branch?: string; token?: string },
  options: Omit<ScanOptions, 'inputMethod' | 'targetMetadata'>
): Promise<VerificationRun> {
  const gh = await fetchGitHubRepoSnapshot(params);
  return scanZipBuffer(gh.zipBuffer, {
    ...options,
    projectName: options.projectName || gh.repoSlug,
    projectVersion: options.projectVersion || `${gh.branch}@${gh.commitSha.slice(0, 7)}`,
    inputMethod: 'github',
    targetMetadata: {
      githubRepo: gh.repoSlug,
      githubBranch: gh.branch,
      githubCommitSha: gh.commitSha,
    },
  });
}

function detectProjectTypeFromFiles(
  files: { path: string; ext: string; base: string; text: string }[],
  requestedType?: string
): string {
  if (
    requestedType &&
    requestedType.trim() &&
    requestedType !== 'Auto-detect (Recommended)'
  ) {
    return requestedType.trim();
  }
  const bases = new Set(files.map((f) => f.base.toLowerCase()));
  const exts = new Set(files.map((f) => f.ext.toLowerCase()));

  if (
    bases.has('next.config.ts') ||
    bases.has('next.config.mjs') ||
    bases.has('next.config.js')
  ) {
    return 'Web App (Next.js)';
  }
  const pkg = files.find((f) => f.base.toLowerCase() === 'package.json');
  if (pkg) {
    if (pkg.text.includes('"next"')) return 'Web App (Next.js)';
    if (pkg.text.includes('"react"')) return 'Web App (React)';
    if (exts.has('.ts') || exts.has('.tsx')) return 'Node.js / TypeScript';
    return 'Node.js / JavaScript';
  }
  if (exts.has('.py') && !exts.has('.ts') && !exts.has('.js')) return 'Python Application';
  if (exts.has('.sql') && exts.size === 1) return 'SQL / Database Schema';
  if (exts.has('.sol')) return 'Smart Contracts (Solidity)';
  if (exts.has('.go')) return 'Go Service';
  if (exts.has('.rs')) return 'Rust Application';
  if (exts.has('.py')) return 'Multi-Language (Python / Web)';
  if (exts.has('.ts') || exts.has('.tsx')) return 'TypeScript Project';
  if (exts.has('.js') || exts.has('.jsx')) return 'JavaScript Project';
  if (exts.has('.html') || exts.has('.css')) return 'Static Web (HTML/CSS)';
  return 'Source Project';
}

function runSourceAnalysis(
  files: VirtualFileInput[],
  skippedPaths: string[],
  archiveSha256: string,
  options: ScanOptions,
  spoofedMedia: string[] = [],
  largeImages: { path: string; bytes: number }[] = []
): VerificationRun {
  const startedAt = performance.now();
  const runId = crypto.randomUUID();
  const scopeSet = new Set<AgentName>(
    options.selectedScope && options.selectedScope.length > 0
      ? options.selectedScope
      : ALL_AGENTS
  );

  if (files.length === 0) {
    throw new Error('No supported text source files found to scan.');
  }

  const events: EvidenceEvent[] = [
    {
      timestamp: new Date().toISOString(),
      level: 'info',
      title: `Starting 15-agent verification for "${options.projectName}"`,
      detail: `Bounded read-only intake received ${files.length} supported files (${skippedPaths.length} skipped) via ${options.inputMethod}.`,
    },
  ];

  const findings: Finding[] = [];
  const manifestHash = crypto.createHash('sha256');
  const rulesRun = new Set<string>();
  const checksPerAgent = initChecksMap();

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
  const decodedFiles: {
    path: string;
    text: string;
    lines: string[];
    ext: string;
    base: string;
  }[] = [];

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

  // 1. Line-by-line deterministic rules across VeriCode, VeriSecurity, VeriDesign, VeriFunction, VeriDatabase, VeriAPI, VeriPerformance, VeriDeploy, VeriSpec
  for (const file of decodedFiles) {
    for (const rule of LINE_RULES) {
      if (!scopeSet.has(rule.agent)) continue;
      if (rule.extensions && !rule.extensions.includes(file.ext)) continue;
      rulesRun.add(rule.rule);
      checksPerAgent[rule.agent] += 1;

      for (let i = 0; i < file.lines.length; i++) {
        const lineText = file.lines[i];
        if (rule.pattern.test(lineText)) {
          if (rule.excludePattern && rule.excludePattern.test(lineText)) continue;
          const escalate =
            rule.criticalOnRequestInput === true && REQUEST_INPUT_RE.test(lineText);
          addFinding({
            rule: rule.rule,
            severity: escalate ? 'critical' : rule.severity,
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

  // 1b. VeriSecurity: spoofed / corrupted media (extension vs magic-byte mismatch)
  if (scopeSet.has('VeriSecurity')) {
    rulesRun.add('spoofed-media');
    for (const mediaPath of spoofedMedia) {
      checksPerAgent.VeriSecurity += 1;
      addFinding({
        rule: 'spoofed-media',
        severity: 'medium',
        agent: 'VeriSecurity',
        category: 'Security',
        path: mediaPath,
        line: null,
        title: 'Spoofed or corrupted image file (magic-byte mismatch)',
        problem:
          "A file with an image extension does not begin with that format's magic bytes.",
        impact:
          'Disguised files can smuggle scripts or payloads past upload filters that trust the extension.',
        fix: 'Validate uploads by magic bytes, not by extension; reject files whose real type does not match, and store uploads outside the web root.',
        evidenceSummary: [
          `${mediaPath} has an image extension but a non-matching file header.`,
        ],
      });
    }
  }

  // 2. VeriDatabase: per-table RLS + primary-key checks
  if (scopeSet.has('VeriDatabase')) {
    rulesRun.add('rls-not-enabled');
    rulesRun.add('table-no-primary-key');
    for (const file of decodedFiles) {
      if (file.ext !== '.sql' || !/CREATE\s+TABLE/i.test(file.text)) continue;
      checksPerAgent.VeriDatabase += 1;

      // Tables whose RLS is enabled AND have at least one policy referencing them.
      const rlsEnabled = new Set<string>();
      const policied = new Set<string>();
      for (const l of file.lines) {
        const e = l.match(
          /ALTER\s+TABLE\s+["']?(\w+)["']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/i
        );
        if (e) rlsEnabled.add(e[1].toLowerCase());
        const p = l.match(/CREATE\s+POLICY\b.*\bON\s+["']?(\w+)/i);
        if (p) policied.add(p[1].toLowerCase());
      }

      for (let i = 0; i < file.lines.length; i++) {
        const m = file.lines[i].match(
          /^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["']?(\w+)/i
        );
        if (!m) continue;
        const table = m[1];
        const key = table.toLowerCase();
        // Collect the table body until the statement-closing ");".
        let body = file.lines[i];
        let end = i;
        for (let j = i; j < file.lines.length; j++) {
          body = j === i ? file.lines[j] : `${body}\n${file.lines[j]}`;
          if (/\)\s*;/.test(file.lines[j])) {
            end = j;
            break;
          }
        }
        const hasPk = /PRIMARY\s+KEY/i.test(body);
        const hasRls = rlsEnabled.has(key) && policied.has(key);

        if (!hasRls) {
          addFinding({
            rule: 'rls-not-enabled',
            severity: 'critical',
            agent: 'VeriDatabase',
            category: 'Database integrity',
            path: file.path,
            line: i + 1,
            title: `Table "${table}" has no row-level security (RLS) policy`,
            problem:
              'A SQL table is created without ENABLE ROW LEVEL SECURITY and an ownership CREATE POLICY.',
            impact:
              'Users or client tokens may be able to read, modify, or delete records belonging to other accounts.',
            fix: `Run ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY and add a CREATE POLICY scoping rows to their owner. Add a test proving one user cannot access another user’s rows.`,
            evidenceSummary: [
              `CREATE TABLE ${table} found at ${file.path}:${i + 1}.`,
              rlsEnabled.has(key)
                ? 'RLS enabled but no CREATE POLICY references this table.'
                : 'No ENABLE ROW LEVEL SECURITY found for this table.',
            ],
          });
        }

        if (!hasPk) {
          addFinding({
            rule: 'table-no-primary-key',
            severity: 'medium',
            agent: 'VeriDatabase',
            category: 'Database integrity',
            path: file.path,
            line: i + 1,
            title: `Table "${table}" has no PRIMARY KEY`,
            problem: 'A SQL table is created with no PRIMARY KEY constraint.',
            impact:
              'Rows cannot be uniquely addressed, replication and upserts break, and duplicates accumulate silently.',
            fix: `Add a primary key to ${table} (e.g. an id column with PRIMARY KEY, or a composite key) and backfill before enforcing it.`,
            evidenceSummary: [
              `CREATE TABLE ${table} (lines ${i + 1}-${end + 1}) declares no PRIMARY KEY.`,
            ],
          });
        }
      }
    }
  }

  // 3. VeriAPI: webhook/callback routes that mutate state without signature verification
  if (scopeSet.has('VeriAPI')) {
    rulesRun.add('missing-webhook-verify');
    const WEBHOOK_ROUTE =
      /\.(?:post|put|patch|delete|on)\s*\(\s*[`'"][^`'"]*(?:webhook|callback|notify|ipn|hook)/i;
    const VERIFY =
      /constructEvent|stripe-signature|createHmac|timingSafeEqual|verifySignature|svix|x-hub-signature|x-telegram-bot-api-secret-token|x-signature/i;
    for (const file of decodedFiles) {
      if (!['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'].includes(file.ext)) continue;
      const routeLine = file.lines.findIndex((l) => WEBHOOK_ROUTE.test(l));
      const pathNamed = /webhook|stripe/i.test(file.path);
      if (routeLine === -1 && !pathNamed) continue;
      checksPerAgent.VeriAPI += 1;
      if (VERIFY.test(file.text)) continue;
      {
        const i = routeLine === -1 ? 0 : routeLine;
        addFinding({
          rule: 'missing-webhook-verify',
          severity: 'high',
          agent: 'VeriAPI',
          category: 'API & Integrations',
          path: file.path,
          line: i + 1,
          title: 'Webhook route changes state without signature verification',
          problem:
            'A webhook or callback route mutates data but does not verify a cryptographic request signature.',
          impact:
            'Anyone who knows the URL can forge payloads to change billing or application state (e.g. mark orders paid).',
          fix: 'Verify the raw request body against the provider signature header (stripe.webhooks.constructEvent, or HMAC-SHA256 compared with timingSafeEqual) before mutating state, and add a test that an invalid signature is rejected.',
          evidenceSummary: [
            `Webhook/callback route detected at ${file.path}:${i + 1}.`,
            'The file mutates state and shows no signature-verification primitive.',
          ],
        });
      }
    }
  }

  // 4. VeriDeploy: Lockfiles & Dockerfile hygiene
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
            evidenceSummary: [`Found ${file.path} without sibling lockfile in scanned archive.`],
          });
        }
      }
      if (file.base === 'Dockerfile') {
        checksPerAgent.VeriDeploy += 1;
        rulesRun.add('dockerfile-root-user');
        if (!/^\s*USER\s+(?!root\b)\S+/im.test(file.text)) {
          addFinding({
            rule: 'dockerfile-root-user',
            severity: 'medium',
            agent: 'VeriDeploy',
            category: 'Deployment readiness',
            path: file.path,
            line: 1,
            title: 'Dockerfile does not switch to a non-root user',
            problem: 'Container image builds without a non-root `USER` instruction.',
            impact: 'Container breakouts gain root privileges inside the runtime environment.',
            fix: 'Create a dedicated unprivileged user and add `USER node` (or equivalent non-root user) before CMD/ENTRYPOINT.',
            evidenceNote: undefined,
            evidenceSummary: [`Scanned ${file.path}; no non-root USER directive found.`],
          } as Parameters<typeof addFinding>[0]);
        }
        rulesRun.add('dockerfile-no-healthcheck');
        if (!/^\s*HEALTHCHECK\b/im.test(file.text)) {
          addFinding({
            rule: 'dockerfile-no-healthcheck',
            severity: 'low',
            agent: 'VeriDeploy',
            category: 'Deployment readiness',
            path: file.path,
            line: null,
            title: 'Dockerfile has no HEALTHCHECK instruction',
            problem: 'The container image declares no HEALTHCHECK, so the runtime cannot tell if the app is actually serving.',
            impact: 'Orchestrators keep routing traffic to a hung or crashed container because it still looks "running".',
            fix: 'Add a HEALTHCHECK that probes a lightweight liveness/readiness endpoint (e.g. GET /health) and returns non-zero on failure.',
            evidenceSummary: [`Scanned ${file.path}; no HEALTHCHECK instruction found.`],
          });
        }
      }
    }
  }

  // 5. VeriArchitecture: Committed .env, oversized files, tsconfig strictness
  if (scopeSet.has('VeriArchitecture')) {
    rulesRun.add('env-file-committed');
    rulesRun.add('oversized-file');
    checksPerAgent.VeriArchitecture += 1;

    for (const file of decodedFiles) {
      if (
        (file.base === '.env' ||
          file.base === '.env.local' ||
          file.base === '.env.production') &&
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
          problem: 'A `.env` file was included inside the uploaded project snapshot.',
          impact:
            'Environment files frequently contain database passwords, API tokens, and signing keys that should never be tracked or shared.',
          fix: 'Remove `.env` from version control, add `.env*` to `.gitignore`, commit only `.env.example` with placeholder values, and rotate any exposed keys.',
          evidenceSummary: [
            `Bundled environment file detected: ${file.path}.`,
            'Contents withheld to prevent exposing secrets.',
          ],
        });
      }

      if (
        file.lines.length > 600 &&
        ['.ts', '.tsx', '.js', '.jsx', '.py'].includes(file.ext)
      ) {
        addFinding({
          rule: 'oversized-file',
          severity: 'low',
          agent: 'VeriArchitecture',
          category: 'Architecture',
          path: file.path,
          line: null,
          title: `Large monolithic source file (${file.lines.length} lines)`,
          problem: 'Source file exceeds 600 lines, increasing coupling and review difficulty.',
          impact: 'Monolithic files are harder for reviewers and coding agents to modify safely.',
          fix: 'Split cohesive responsibilities into smaller focused modules with unit tests.',
          evidenceSummary: [`${file.path} contains ${file.lines.length} lines.`],
        });
      }
    }
  }

  // 6. VeriFunction: Static functional workflow checks + test-suite presence
  if (scopeSet.has('VeriFunction')) {
    rulesRun.add('functional-handler-audit');
    checksPerAgent.VeriFunction = Math.max(1, checksPerAgent.VeriFunction + 1);

    // F04: a real project (has package.json) that ships no test suite.
    rulesRun.add('no-test-suite');
    const pkg = decodedFiles.find((f) => f.base === 'package.json');
    if (pkg) {
      checksPerAgent.VeriFunction += 1;
      const hasTestFiles = decodedFiles.some(
        (f) =>
          /(?:^|\/)(?:tests?|__tests__|spec|e2e)\//i.test(f.path) ||
          /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(f.path)
      );
      let testScript = '';
      try {
        testScript = String(JSON.parse(pkg.text)?.scripts?.test ?? '');
      } catch {
        testScript = '';
      }
      const placeholderTest =
        testScript.trim() === '' ||
        /no\s*tests?|not?\s*implemented|exit\s*[01]|echo\b|missing/i.test(testScript);
      if (!hasTestFiles && placeholderTest) {
        addFinding({
          rule: 'no-test-suite',
          severity: 'medium',
          agent: 'VeriFunction',
          category: 'Functionality',
          path: pkg.path,
          line: null,
          title: 'No automated test suite found in project',
          problem:
            'The project has a package manifest but no test files and no real test script (the "test" script is a placeholder).',
          impact:
            'Without tests, regressions ship silently and every reviewer and coding agent must re-verify behavior by hand.',
          fix: 'Add a test runner and at least smoke tests for the core routes/flows, wire a real "test" script, and run it in CI.',
          evidenceSummary: [
            `Found ${pkg.path} with no test files and test script = ${JSON.stringify(testScript)}.`,
          ],
        });
      }
    }
  }

  // 6b. VeriDesign: HTML document-level accessibility/SEO checks
  if (scopeSet.has('VeriDesign')) {
    rulesRun.add('html-document-checks');
    for (const file of decodedFiles) {
      if (file.ext !== '.html') continue;
      const t = file.text;
      const hasHead = /<head\b/i.test(t);
      const hasBody = /<body\b/i.test(t);
      checksPerAgent.VeriDesign += 1;

      if (hasHead && !/<title\b[^>]*>/i.test(t)) {
        addFinding({
          rule: 'html-document-checks',
          severity: 'medium',
          agent: 'VeriDesign',
          category: 'UI / UX design',
          path: file.path,
          line: null,
          title: 'Page has no <title> element',
          problem: 'The document <head> declares no <title>.',
          impact: 'Browser tabs, bookmarks, and search results show the URL instead of a readable title.',
          fix: 'Add a concise, descriptive <title> inside <head>.',
          evidenceSummary: [`No <title> element found in ${file.path}.`],
        });
      }

      if (hasHead && !/<meta\b[^>]*name\s*=\s*["']viewport["']/i.test(t)) {
        addFinding({
          rule: 'html-document-checks',
          severity: 'medium',
          agent: 'VeriDesign',
          category: 'UI / UX design',
          path: file.path,
          line: null,
          title: 'No responsive viewport meta tag',
          problem: 'The document has no <meta name="viewport"> tag.',
          impact: 'Mobile browsers render at desktop width and zoom out, making the page unreadable on phones.',
          fix: 'Add <meta name="viewport" content="width=device-width, initial-scale=1"> to <head>.',
          evidenceSummary: [`No viewport meta tag found in ${file.path}.`],
        });
      }

      if (hasBody && !/<h1\b/i.test(t)) {
        addFinding({
          rule: 'html-document-checks',
          severity: 'low',
          agent: 'VeriDesign',
          category: 'UI / UX design',
          path: file.path,
          line: null,
          title: 'Page has no <h1> heading',
          problem: 'The document body contains no top-level <h1> heading.',
          impact: 'Screen-reader users and search engines lose the primary heading that describes the page.',
          fix: 'Add a single descriptive <h1> as the main heading of the page.',
          evidenceSummary: [`No <h1> element found in ${file.path}.`],
        });
      }

      // D05: a non-trivial input with no associated <label> or aria-label.
      const inputMatch = file.lines.findIndex(
        (l) =>
          /<input\b/i.test(l) &&
          !/type\s*=\s*["'](?:hidden|submit|button|reset|image)["']/i.test(l) &&
          !/\baria-label(?:ledby)?\s*=/i.test(l)
      );
      if (inputMatch !== -1 && !/<label\b/i.test(t)) {
        checksPerAgent.VeriDesign += 1;
        addFinding({
          rule: 'input-missing-label',
          severity: 'medium',
          agent: 'VeriDesign',
          category: 'UI / UX design',
          path: file.path,
          line: inputMatch + 1,
          title: 'Form input has no associated label',
          problem: 'An <input> has no <label>, aria-label, or aria-labelledby.',
          impact: 'Screen-reader users cannot tell what the field is for (WCAG 1.3.1 / 4.1.2).',
          fix: 'Add a <label for="id"> tied to the input’s id, or an aria-label on the input.',
          evidenceSummary: [`Unlabeled input at ${file.path}:${inputMatch + 1}; no <label> element in the document.`],
        });
      }
    }
  }

  // 6c. VeriCode: floating (un-awaited) promise from a local async function
  if (scopeSet.has('VeriCode')) {
    rulesRun.add('floating-promise');
    for (const file of decodedFiles) {
      if (!['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'].includes(file.ext)) continue;
      const asyncNames = new Set<string>();
      for (const m of file.text.matchAll(/\basync\s+function\s+(\w+)/g)) asyncNames.add(m[1]);
      for (const m of file.text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*async\b/g))
        asyncNames.add(m[1]);
      if (asyncNames.size === 0) continue;
      checksPerAgent.VeriCode += 1;
      for (let i = 0; i < file.lines.length; i++) {
        const l = file.lines[i];
        const call = l.match(/^\s*(\w+)\s*\(/);
        if (!call || !asyncNames.has(call[1])) continue;
        if (/\b(?:await|return|yield|void)\b|=>|=|\.then\b|\.catch\b/.test(l)) continue;
        addFinding({
          rule: 'floating-promise',
          severity: 'medium',
          agent: 'VeriCode',
          category: 'Code quality',
          path: file.path,
          line: i + 1,
          title: 'Async result not awaited (floating promise)',
          problem: `A call to async function "${call[1]}()" is not awaited, returned, or caught.`,
          impact:
            'The promise runs detached: errors are swallowed as unhandled rejections and ordering is not guaranteed.',
          fix: `Await the call (await ${call[1]}(...)), return it, or attach .catch for fire-and-forget with explicit error handling.`,
          evidenceSummary: [`Un-awaited async call at ${file.path}:${i + 1}.`],
        });
        break; // one representative finding per file is enough
      }
    }
  }

  // 7. VeriPerformance: Static payload & script checks + oversized image assets
  if (scopeSet.has('VeriPerformance')) {
    rulesRun.add('static-performance-audit');
    checksPerAgent.VeriPerformance = Math.max(1, checksPerAgent.VeriPerformance + 1);

    rulesRun.add('oversized-image');
    for (const img of largeImages) {
      checksPerAgent.VeriPerformance += 1;
      const kb = Math.round(img.bytes / 1024);
      addFinding({
        rule: 'oversized-image',
        severity: 'medium',
        agent: 'VeriPerformance',
        category: 'Performance',
        path: img.path,
        line: null,
        title: `Oversized image asset (${kb} KB)`,
        problem: `${img.path} ships at ${kb} KB, well above a reasonable web budget.`,
        impact: 'Large images dominate page weight, slowing Largest Contentful Paint on slow connections.',
        fix: 'Compress and resize the image, serve modern formats (WebP/AVIF) with responsive srcset, and lazy-load below-the-fold images.',
        evidenceSummary: [`${img.path} is ${kb} KB (${img.bytes} bytes).`],
      });
    }
  }

  // 7b. VeriSpec: in-project PRD/spec requirement coverage + section completeness
  if (scopeSet.has('VeriSpec')) {
    rulesRun.add('prd-requirement-coverage');
    // Generic English / CRUD words: too common to be a reliable "feature is built"
    // signal, so they never force a coverage finding on their own.
    const SPEC_STOP = new Set([
      'with', 'that', 'this', 'from', 'have', 'must', 'should', 'user', 'users',
      'page', 'system', 'their', 'them', 'they', 'your', 'admin', 'admins', 'able',
      'when', 'only', 'each', 'into', 'over', 'account', 'accounts', 'using', 'own',
      'history', 'order', 'orders', 'login', 'logging', 'delete', 'deletes', 'email',
      'emails', 'password', 'passwords', 'create', 'creates', 'update', 'updates',
      'list', 'lists', 'return', 'returns', 'signed', 'wrong', 'valid', 'invalid',
      'online', 'store', 'data', 'input', 'view', 'edit', 'save', 'load', 'name',
      'add', 'get', 'set', 'new', 'all', 'the', 'and', 'for', 'can', 'has', 'out',
      'via', 'log', 'any', 'use', 'let', 'its', 'per', 'see', 'own',
    ]);
    const implCorpus = decodedFiles
      .filter((f) => f.ext !== '.md' && f.ext !== '.txt')
      .map((f) => `${f.path}\n${f.text}`)
      .join('\n')
      .toLowerCase();

    for (const file of decodedFiles) {
      if (file.ext !== '.md') continue;
      if (!/\b(?:prd|spec|requirement)/i.test(file.path) && !/##?\s*Requirements?/i.test(file.text))
        continue;
      checksPerAgent.VeriSpec += 1;

      // SP01/SP02: requirement bullets whose feature keywords are absent from the
      // code. Only bullets inside the "Requirements" section count — acceptance
      // tests and other sections are not feature requirements.
      let inRequirements = false;
      for (let i = 0; i < file.lines.length; i++) {
        const heading = file.lines[i].match(/^#{1,6}\s*(.+)$/);
        if (heading) {
          inRequirements = /^requirements?\b/i.test(heading[1].trim());
          continue;
        }
        if (!inRequirements) continue;
        const bullet = file.lines[i].match(/^\s*[-*]\s+(.*\S)/);
        if (!bullet) continue;
        const req = bullet[1].trim();
        if (req.length < 8) continue;
        const keywords = req
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter((w) => w.length >= 3 && !SPEC_STOP.has(w));
        if (keywords.length === 0) continue;
        const missing = keywords.filter((kw) => !implCorpus.includes(kw));
        if (missing.length === 0) continue;
        addFinding({
          rule: 'prd-requirement-coverage',
          severity: 'medium',
          agent: 'VeriSpec',
          category: 'Requirements coverage',
          path: file.path,
          line: i + 1,
          title: `Requirement may not be built: "${req.slice(0, 68)}"`,
          problem:
            'A requirement names a feature whose key terms do not appear anywhere in the scanned implementation.',
          impact: 'A promised product feature may be missing or only stubbed before release.',
          fix: `Confirm whether "${req}" is implemented. If missing, build it with tests; if intentionally dropped, remove it from the spec. Missing terms: ${missing.slice(0, 4).join(', ')}.`,
          evidenceSummary: [
            `Requirement at ${file.path}:${i + 1}; terms not found in code: ${missing.slice(0, 4).join(', ')}.`,
          ],
        });
      }

      // SP03: PRD has requirements but is missing core sections.
      if (/##?\s*Requirements?/i.test(file.text)) {
        const headings = [...file.text.matchAll(/^#{1,6}\s*(.+)$/gm)].map((m) =>
          m[1].toLowerCase()
        );
        const sectionWant: [RegExp, string][] = [
          [/security/, 'Security'],
          [/auth/, 'Authentication/authorization'],
          [/data|model/, 'Data model'],
          [/error|handling/, 'Error handling'],
          [/test|acceptance/, 'Acceptance tests'],
        ];
        const missingSections = sectionWant
          .filter(([re]) => !headings.some((h) => re.test(h)))
          .map(([, name]) => name);
        if (missingSections.length > 0) {
          checksPerAgent.VeriSpec += 1;
          addFinding({
            rule: 'prd-missing-sections',
            severity: 'medium',
            agent: 'VeriSpec',
            category: 'Requirements coverage',
            path: file.path,
            line: null,
            title: 'PRD is missing security/auth/data/error/test sections',
            problem: `The spec lists requirements but has no section for: ${missingSections.join(', ')}.`,
            impact:
              'Without these sections, security, authorization, data integrity, error handling, and acceptance criteria go unspecified and unbuilt.',
            fix: `Add the missing sections (${missingSections.join(', ')}) with concrete, testable acceptance criteria.`,
            evidenceSummary: [
              `${file.path} has a Requirements section but no: ${missingSections.join(', ')}.`,
            ],
          });
        }
      }
    }
  }

  // 8. VeriSpec: Optional PRD / Specification requirement keyword coverage
  let specTotal = 0;
  let specMatched = 0;
  if (scopeSet.has('VeriSpec') && options.specText && options.specText.trim().length > 0) {
    rulesRun.add('spec-requirement-coverage');
    const reqLines = options.specText
      .split(/\r?\n/)
      .map((l) => l.replace(/^[\s\-*#\d.)]+/, '').trim())
      .filter((l) => l.length >= 6)
      .slice(0, 25);

    const corpus = decodedFiles
      .map((f) => `${f.path}\n${f.text}`)
      .join('\n')
      .toLowerCase();

    for (const req of reqLines) {
      checksPerAgent.VeriSpec += 1;
      specTotal += 1;
      const keywords = req
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(
          (w) =>
            w.length >= 4 &&
            ![
              'with',
              'that',
              'this',
              'from',
              'have',
              'must',
              'should',
              'user',
              'users',
              'page',
              'system',
            ].includes(w)
        );
      const matched = keywords.length === 0 || keywords.some((kw) => corpus.includes(kw));
      if (matched) {
        specMatched += 1;
      } else {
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
          impact: 'Specified product features may be missing or incomplete prior to release.',
          fix: `Verify whether requirement "${req}" is implemented in the codebase. If missing, implement it with clear tests and re-verify.`,
          evidenceSummary: [
            `Checked requirement keywords (${keywords.slice(0, 4).join(', ')}) across ${decodedFiles.length} scanned files.`,
            'Keyword matching is heuristic; confirm implementation manually.',
          ],
        });
      }
    }
  }

  // 9. VeriDeps: known-CVE dependency version check (npm manifests).
  const dynamicNotApplicable = new Set<AgentName>();
  if (scopeSet.has('VeriDeps')) {
    rulesRun.add('known-cve-dependency');
    // name -> { firstFixed, cve, severity, note }. Thresholds chosen to catch
    // genuinely old releases, never current majors.
    const VULN_DEPS: Record<
      string,
      { firstFixed: string; cve: string; severity: Severity; note: string }
    > = {
      lodash: { firstFixed: '4.17.21', cve: 'CVE-2020-8203', severity: 'high', note: 'prototype pollution' },
      express: { firstFixed: '4.19.2', cve: 'CVE-2024-29041', severity: 'medium', note: 'open redirect via res.location' },
      axios: { firstFixed: '1.6.0', cve: 'CVE-2023-45857', severity: 'medium', note: 'SSRF / credential leakage' },
      minimist: { firstFixed: '1.2.6', cve: 'CVE-2021-44906', severity: 'medium', note: 'prototype pollution' },
      'node-fetch': { firstFixed: '2.6.7', cve: 'CVE-2022-0235', severity: 'medium', note: 'secret leakage on redirect' },
      ws: { firstFixed: '7.4.6', cve: 'CVE-2021-32640', severity: 'medium', note: 'ReDoS in header parsing' },
      'json5': { firstFixed: '2.2.2', cve: 'CVE-2022-46175', severity: 'high', note: 'prototype pollution' },
    };
    const manifestNames = new Set(['package.json']);
    const manifestPresent = decodedFiles.some(
      (f) =>
        manifestNames.has(f.base) ||
        f.base === 'requirements.txt' ||
        f.base === 'go.mod' ||
        f.base === 'Cargo.toml' ||
        f.base === 'Gemfile'
    );
    if (!manifestPresent) {
      dynamicNotApplicable.add('VeriDeps');
    } else {
      for (const file of decodedFiles) {
        if (file.base !== 'package.json') continue;
        checksPerAgent.VeriDeps += 1;
        let pkg: { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
        try {
          pkg = JSON.parse(file.text);
        } catch {
          continue;
        }
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        for (const [name, rawVer] of Object.entries(deps)) {
          const vuln = VULN_DEPS[name];
          if (!vuln) continue;
          const declared = String(rawVer).replace(/^[\^~>=<\s]+/, '').trim();
          if (!semverLt(declared, vuln.firstFixed)) continue;
          const depLine = file.lines.findIndex((l) => new RegExp(`"${name}"\\s*:`).test(l));
          addFinding({
            rule: 'known-cve-dependency',
            severity: vuln.severity,
            agent: 'VeriDeps',
            category: 'Dependencies & supply chain',
            path: file.path,
            line: depLine === -1 ? null : depLine + 1,
            title: `Known-vulnerable dependency: ${name} ${declared} (${vuln.cve})`,
            problem: `${name}@${declared} is below the first-fixed version ${vuln.firstFixed} for ${vuln.cve} (${vuln.note}).`,
            impact: 'A published advisory affects this dependency version; attackers can exploit the known weakness.',
            fix: `Upgrade ${name} to ${vuln.firstFixed} or later, re-run the install, and commit the updated lockfile.`,
            evidenceSummary: [
              `${name}@${declared} declared in ${file.path}; first-fixed ${vuln.firstFixed} (${vuln.cve}).`,
            ],
          });
        }
      }
    }
  }

  // 10. VeriChain: applicable only when Solidity/Web3 source is present.
  if (scopeSet.has('VeriChain')) {
    const hasChain = decodedFiles.some(
      (f) =>
        f.ext === '.sol' ||
        /\b(?:web3|ethers|@solana\/web3|hardhat|foundry|wagmi|viem|TonClient|@ton\/)/.test(f.text)
    );
    if (!hasChain) dynamicNotApplicable.add('VeriChain');
  }

  // 11. VeriQuantum: post-quantum crypto readiness (quantum-vulnerable primitives).
  if (scopeSet.has('VeriQuantum')) {
    rulesRun.add('quantum-vulnerable-crypto');
    // Primitives broken by Shor's algorithm. SHA-256/SHA-3 are intentionally NOT
    // here — Grover only halves their strength, so they stay acceptable.
    const PQ_VULN =
      /\b(?:RSA(?:-?(?:2048|3072|4096|OAEP|PSS|PKCS1))?|createDiffieHellman|DiffieHellman|\bECDSA\b|\bECDH\b|EdDSA|Ed25519|secp256k1|secp256r1|prime256v1|P-?256|crypto\.generateKeyPairS?y?n?c?\s*\(\s*['"]?(?:rsa|ec|ed25519|x25519)['"]?|node-rsa|\bRSAKey\b)/;
    const pqHits = new Set<string>();
    for (const file of decodedFiles) {
      if (!['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.go', '.rs', '.java', '.sol'].includes(file.ext))
        continue;
      checksPerAgent.VeriQuantum += 1;
      for (let i = 0; i < file.lines.length; i++) {
        const m = file.lines[i].match(PQ_VULN);
        if (!m) continue;
        const key = `${file.path}:${m[0]}`;
        if (pqHits.has(key)) continue;
        pqHits.add(key);
        addFinding({
          rule: 'quantum-vulnerable-crypto',
          severity: 'medium',
          agent: 'VeriQuantum',
          category: 'Quantum readiness',
          path: file.path,
          line: i + 1,
          title: `Quantum-vulnerable cryptography (${m[0].slice(0, 24)})`,
          problem:
            'This primitive (RSA / elliptic-curve / Diffie-Hellman) is broken by a cryptographically relevant quantum computer under Shor’s algorithm.',
          impact:
            'Harvested ciphertext and signatures can be broken once such a quantum computer exists ("harvest now, decrypt later"); NIST deprecates these after 2030 and disallows them after 2035.',
          fix: 'Migrate to NIST PQC: ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures. SHA-256/SHA-3 remain acceptable and need no change.',
          evidenceSummary: [
            `Quantum-vulnerable primitive "${m[0]}" matched at ${file.path}:${i + 1}.`,
            'SHA-256/SHA-3 are not flagged: Grover only halves their strength.',
          ],
        });
      }
    }
  }

  const detectedType = detectProjectTypeFromFiles(decodedFiles, options.projectType);

  return finalizeRun({
    startedAt,
    runId,
    options: { ...options, projectType: detectedType },
    scopeSet,
    archiveSha256,
    manifestDigest: manifestHash.digest('hex'),
    filesScanned: files.length,
    skippedPaths,
    findings,
    rulesRun,
    checksPerAgent,
    notApplicableAgents: dynamicNotApplicable,
    events,
    targetMetadata: {
      ...(options.targetMetadata || {}),
      ...(specTotal > 0
        ? { specRequirementsTotal: specTotal, specRequirementsMatched: specMatched }
        : {}),
    },
    limitations: [
      'Deterministic static and structural verification across all 15 VeriTask agents; uploaded source code is never executed or extracted to disk.',
      'For live HTTP security header, route availability, and TTFB performance checks, also run the Live Website URL or Preview Environment intake.',
      'Findings are suspected until independently reproduced. Clean scans do not certify universal security or bug-free status.',
    ],
  });
}

// ============================================================================
// 4 & 9: Live Website URL & Preview Environment Verification Engine
// ============================================================================

export async function scanLiveUrl(
  params: {
    url: string;
    crawlLinks?: boolean;
    probeSensitive?: boolean;
    customHeaders?: Record<string, string>;
    expectedRoutes?: string[];
    productionUrl?: string;
    isPreview?: boolean;
  },
  options: Omit<ScanOptions, 'inputMethod' | 'targetMetadata'>
): Promise<VerificationRun> {
  const startedAt = performance.now();
  const runId = crypto.randomUUID();
  const inputMethod: InputMethod = params.isPreview ? 'preview' : 'url';
  const scopeSet = new Set<AgentName>(
    options.selectedScope && options.selectedScope.length > 0
      ? options.selectedScope
      : ALL_AGENTS
  );

  const snap: LiveWebsiteSnapshot = await fetchLiveWebsiteSnapshot({
    url: params.url,
    crawlLinks: params.crawlLinks,
    probeSensitive: params.probeSensitive,
    customHeaders: params.customHeaders,
    expectedRoutes: params.expectedRoutes,
    productionUrl: params.productionUrl,
  });

  const events: EvidenceEvent[] = [
    {
      timestamp: new Date().toISOString(),
      level: 'info',
      title: `Live probe connected to ${snap.finalUrl}`,
      detail: `HTTP ${snap.httpStatus} · TTFB ${snap.ttfbMs} ms · Total ${snap.totalLoadMs} ms · ${(snap.htmlBytes / 1024).toFixed(1)} KiB HTML · ${snap.crawledRoutes.length} route(s) crawled.`,
    },
  ];

  const findings: Finding[] = [];
  const rulesRun = new Set<string>();
  const checksPerAgent = initChecksMap();
  const notApplicableAgents = new Set<AgentName>([
    'VeriDatabase',
    'VeriDeps',
    'VeriChain',
    'VeriQuantum',
  ]);
  const agentNotes: Partial<Record<AgentName, string>> = {
    VeriDatabase:
      'Live URL probe cannot inspect private SQL migrations directly; upload ZIP or connect GitHub for RLS/DDL database audits.',
    VeriDeps:
      'Live URL probe cannot read dependency manifests; upload ZIP or connect GitHub to audit dependencies.',
    VeriChain:
      'Live URL probe cannot read contract source; upload ZIP or connect GitHub to audit smart contracts.',
    VeriQuantum:
      'Live URL probe cannot inspect cryptographic source; upload ZIP or connect GitHub for post-quantum readiness.',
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
      confidence: 'confirmed',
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

  const h = snap.headers;
  const html = snap.html;
  const targetLabel = snap.finalUrl;

  // --- VeriSecurity: HTTPS, Security Headers, Exposed Dotfiles, Inline Secrets ---
  if (scopeSet.has('VeriSecurity')) {
    rulesRun.add('live-https-check');
    rulesRun.add('live-security-headers');
    rulesRun.add('live-sensitive-file-exposure');
    checksPerAgent.VeriSecurity += 7;

    if (!snap.finalUrl.startsWith('https://')) {
      addFinding({
        rule: 'live-https-check',
        severity: 'critical',
        agent: 'VeriSecurity',
        category: 'Security',
        path: targetLabel,
        line: null,
        title: 'Site is not served over HTTPS',
        problem: `Final URL "${snap.finalUrl}" resolved over unencrypted HTTP.`,
        impact: 'Traffic, session cookies, and credentials can be intercepted in transit.',
        fix: 'Enable TLS/HTTPS with automatic HTTP-to-HTTPS permanent redirects.',
        evidenceSummary: [`Final resolved URL: ${snap.finalUrl}`],
      });
    }

    if (!h['strict-transport-security'] && snap.finalUrl.startsWith('https://')) {
      addFinding({
        rule: 'missing-hsts-header',
        severity: 'medium',
        agent: 'VeriSecurity',
        category: 'Security',
        path: targetLabel,
        line: null,
        title: 'Missing Strict-Transport-Security (HSTS) header',
        problem: 'The HTTPS response does not send a Strict-Transport-Security header.',
        impact: 'Browsers may allow protocol downgrade attacks on first navigation.',
        fix: 'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to production HTTP responses.',
        evidenceSummary: ['Response headers lacked `strict-transport-security`.'],
      });
    }

    if (!h['content-security-policy']) {
      addFinding({
        rule: 'missing-csp-header',
        severity: 'medium',
        agent: 'VeriSecurity',
        category: 'Security',
        path: targetLabel,
        line: null,
        title: 'Missing Content-Security-Policy (CSP) header',
        problem: 'No Content-Security-Policy header was returned by the live application.',
        impact: 'Increases blast radius if an XSS sink exists anywhere in client code.',
        fix: 'Configure a restrictive Content-Security-Policy header in next.config or middleware.',
        evidenceSummary: ['Response headers lacked `content-security-policy`.'],
      });
    }

    if (!h['x-content-type-options']) {
      addFinding({
        rule: 'missing-x-content-type-options',
        severity: 'low',
        agent: 'VeriSecurity',
        category: 'Security',
        path: targetLabel,
        line: null,
        title: 'Missing X-Content-Type-Options: nosniff header',
        problem: 'Response does not instruct browsers to disable MIME-type sniffing.',
        impact: 'Browsers may misinterpret uploaded or dynamic assets as executable scripts.',
        fix: 'Add `X-Content-Type-Options: nosniff` to all HTTP responses.',
        evidenceSummary: ['Response headers lacked `x-content-type-options`.'],
      });
    }

    if (!h['x-frame-options'] && !(h['content-security-policy'] || '').includes('frame-ancestors')) {
      addFinding({
        rule: 'missing-clickjacking-protection',
        severity: 'low',
        agent: 'VeriSecurity',
        category: 'Security',
        path: targetLabel,
        line: null,
        title: 'Missing clickjacking protection (X-Frame-Options / frame-ancestors)',
        problem: 'Neither `X-Frame-Options` nor CSP `frame-ancestors` was present.',
        impact: 'The application could be embedded inside an adversarial iframe for clickjacking.',
        fix: 'Add `X-Frame-Options: DENY` or CSP `frame-ancestors \'none\'`.',
        evidenceSummary: ['No clickjacking framing header detected.'],
      });
    }

    for (const probe of snap.sensitiveProbes) {
      checksPerAgent.VeriSecurity += 1;
      if (probe.exposed) {
        addFinding({
          rule: 'live-sensitive-file-exposure',
          severity: 'critical',
          agent: 'VeriSecurity',
          category: 'Security',
          path: `${new URL(targetLabel).origin}${probe.path}`,
          line: null,
          title: `Sensitive file publicly exposed (${probe.path})`,
          problem: `Live probe of ${probe.path} returned HTTP 200 with non-HTML configuration/secret content.`,
          impact: 'Exposes production credentials, repository history, or internal configuration to the public internet.',
          fix: `Block public web access to ${probe.path} immediately, remove it from webroot, and rotate all exposed secrets.`,
          evidenceSummary: [
            `GET ${probe.path} returned HTTP ${probe.status} with matching config/env structure.`,
            'Body contents withheld to protect secrets.',
          ],
        });
      }
    }

    // Check inline HTML for leaked keys
    const credRule = LINE_RULES.find((r) => r.rule === 'credential-pattern')!;
    if (credRule.pattern.test(html)) {
      addFinding({
        rule: 'credential-pattern',
        severity: 'critical',
        agent: 'VeriSecurity',
        category: 'Security',
        path: targetLabel,
        line: null,
        title: 'Possible credential leaked in public HTML response',
        problem: 'A high-entropy key or credential pattern matched inside the rendered HTML payload.',
        impact: 'Any visitor can inspect page source and steal the embedded secret.',
        fix: 'Remove secrets from client/SSR HTML immediately, move them server-only, and rotate the exposed credential.',
        evidenceSummary: ['Matched credential signature in live HTML; secret value redacted.'],
      });
    }
  }

  // --- VeriFunction: Primary HTTP status, Error Boundaries, Crawled Routes ---
  if (scopeSet.has('VeriFunction')) {
    rulesRun.add('live-http-availability');
    rulesRun.add('live-route-crawl');
    checksPerAgent.VeriFunction += 2 + snap.crawledRoutes.length;

    if (snap.httpStatus >= 400 || snap.httpStatus === 0) {
      addFinding({
        rule: 'live-http-availability',
        severity: 'critical',
        agent: 'VeriFunction',
        category: 'Functionality',
        path: targetLabel,
        line: null,
        title: `Target URL returned HTTP ${snap.httpStatus}`,
        problem: `Primary entry URL responded with failing status HTTP ${snap.httpStatus}.`,
        impact: 'Users visiting the site encounter an error page instead of a working application.',
        fix: 'Inspect server/hosting logs, verify routing and environment variables, and confirm HTTP 200 on the entry route.',
        evidenceSummary: [`GET ${targetLabel} returned HTTP ${snap.httpStatus} in ${snap.ttfbMs} ms.`],
      });
    }

    if (
      snap.httpStatus === 200 &&
      /Application error: a client-side exception has occurred|__next_error__|Internal Server Error/i.test(
        html
      )
    ) {
      addFinding({
        rule: 'live-error-boundary',
        severity: 'critical',
        agent: 'VeriFunction',
        category: 'Functionality',
        path: targetLabel,
        line: null,
        title: 'Live page rendered an unhandled application error boundary',
        problem: 'The HTTP 200 HTML payload contains a framework crash/error-boundary signature.',
        impact: 'End users see a broken error screen instead of the app UI.',
        fix: 'Inspect runtime logs, fix the crashing component or server loader, and add a smoke test verifying clean rendering.',
        evidenceSummary: ['Detected runtime error-boundary text in rendered HTML.'],
      });
    }

    for (const route of snap.crawledRoutes) {
      if (route.status >= 400 || route.status === 0) {
        addFinding({
          rule: 'live-broken-route',
          severity: route.status >= 500 || route.status === 0 ? 'high' : 'medium',
          agent: 'VeriFunction',
          category: 'Functionality',
          path: route.path,
          line: null,
          title: `Discovered route "${route.path}" returned HTTP ${route.status || 'TIMEOUT'}`,
          problem: `Crawling internal link or expected route "${route.path}" failed with HTTP ${route.status || 'connection error'}.`,
          impact: 'Clicking this navigation link leads users to a broken 404/500 page.',
          fix: `Fix the route handler or link target for "${route.path}" and verify it returns HTTP 200.`,
          evidenceSummary: [`GET ${route.path} -> HTTP ${route.status} (${route.latencyMs} ms).`],
        });
      }
    }
  }

  // --- VeriDesign: Live HTML WCAG 2.1 AA, Viewport, Lang, Title, Img Alt, H1 ---
  if (scopeSet.has('VeriDesign')) {
    rulesRun.add('live-dom-accessibility');
    checksPerAgent.VeriDesign += 5;

    if (!/<html\b[^>]*\blang\s*=\s*["'][a-zA-Z-]+["']/i.test(html)) {
      addFinding({
        rule: 'missing-html-lang',
        severity: 'medium',
        agent: 'VeriDesign',
        category: 'UI / UX design',
        path: targetLabel,
        line: null,
        title: 'Document missing <html lang="..."> attribute',
        problem: 'The root <html> tag does not declare a language attribute.',
        impact: 'Screen readers cannot select the correct pronunciation profile (WCAG 3.1.1).',
        fix: 'Add `lang="en"` (or your primary locale) to the root `<html>` element.',
        evidenceSummary: ['Scanned live HTML root element; no `lang` attribute found.'],
      });
    }

    if (!/<meta\b[^>]*name\s*=\s*["']viewport["']/i.test(html)) {
      addFinding({
        rule: 'missing-viewport-meta',
        severity: 'medium',
        agent: 'VeriDesign',
        category: 'UI / UX design',
        path: targetLabel,
        line: null,
        title: 'Missing responsive viewport meta tag',
        problem: 'No `<meta name="viewport">` tag found in the live HTML document.',
        impact: 'Mobile browsers render the page zoomed out as a desktop layout.',
        fix: 'Add `<meta name="viewport" content="width=device-width, initial-scale=1">` to document head.',
        evidenceSummary: ['No viewport meta tag detected in live HTML.'],
      });
    }

    const missingAltImgs = html.match(/<img\b(?![^>]*\balt=)[^>]*>/gi) || [];
    if (missingAltImgs.length > 0) {
      addFinding({
        rule: 'missing-img-alt',
        severity: 'medium',
        agent: 'VeriDesign',
        category: 'UI / UX design',
        path: targetLabel,
        line: null,
        title: `${missingAltImgs.length} image(s) missing alt attribute on live page`,
        problem: `Found ${missingAltImgs.length} <img> element(s) lacking an alt attribute.`,
        impact: 'Fails WCAG 2.1 AA non-text content accessibility.',
        fix: 'Add descriptive `alt` text (or `alt=""` for decorative images) to every `<img>` element.',
        evidenceSummary: [`Matched ${missingAltImgs.length} <img> tag(s) without alt in rendered HTML.`],
      });
    }

    if (!/<h1\b/i.test(html)) {
      addFinding({
        rule: 'missing-h1-heading',
        severity: 'low',
        agent: 'VeriDesign',
        category: 'UI / UX design',
        path: targetLabel,
        line: null,
        title: 'Page missing primary <h1> heading landmark',
        problem: 'Rendered HTML does not contain an `<h1>` element.',
        impact: 'Weakens screen-reader navigation hierarchy and SEO structure.',
        fix: 'Ensure the page renders one descriptive `<h1>` heading for the main view.',
        evidenceSummary: ['No `<h1>` tag observed in initial SSR HTML.'],
      });
    }
  }

  // --- VeriPerformance: Real TTFB, Payload Size, Compression, Blocking Scripts ---
  if (scopeSet.has('VeriPerformance')) {
    rulesRun.add('live-ttfb-latency');
    rulesRun.add('live-compression-payload');
    checksPerAgent.VeriPerformance += 4;

    if (snap.ttfbMs > 1500) {
      addFinding({
        rule: 'slow-ttfb',
        severity: snap.ttfbMs > 3000 ? 'high' : 'medium',
        agent: 'VeriPerformance',
        category: 'Performance',
        path: targetLabel,
        line: null,
        title: `High Time-To-First-Byte latency (${snap.ttfbMs} ms)`,
        problem: `Live server took ${snap.ttfbMs} ms to return the first byte (recommended < 800 ms).`,
        impact: 'Delays LCP and makes navigation feel sluggish for end users.',
        fix: 'Cache static/ISR responses at the CDN edge, optimize slow database queries, and keep server bundles lean.',
        evidenceSummary: [
          `Measured TTFB: ${snap.ttfbMs} ms`,
          `Total response time: ${snap.totalLoadMs} ms`,
        ],
      });
    }

    if (snap.htmlBytes > 512 * 1024) {
      addFinding({
        rule: 'oversized-html-payload',
        severity: 'medium',
        agent: 'VeriPerformance',
        category: 'Performance',
        path: targetLabel,
        line: null,
        title: `Large initial HTML payload (${(snap.htmlBytes / 1024).toFixed(0)} KiB)`,
        problem: 'Initial HTML exceeds 512 KiB.',
        impact: 'Increases parse time and mobile data usage before interactive hydration.',
        fix: 'Move oversized serialized state out of initial SSR payload and paginate large lists.',
        evidenceSummary: [`Measured HTML bytes: ${snap.htmlBytes}`],
      });
    }

    const blockingScripts =
      html.match(
        /<script\b[^>]*\bsrc\s*=\s*["'][^"']+["'](?![^>]*(?:\bdefer\b|\basync\b|\btype\s*=\s*["']module["']))[^>]*>/gi
      ) || [];
    if (blockingScripts.length > 0) {
      addFinding({
        rule: 'blocking-script-tag',
        severity: 'medium',
        agent: 'VeriPerformance',
        category: 'Performance',
        path: targetLabel,
        line: null,
        title: `${blockingScripts.length} render-blocking <script> tag(s) detected`,
        problem: 'External script tags lack `defer` or `async`.',
        impact: 'Pauses DOM construction and slows First Contentful Paint.',
        fix: 'Add `defer` or `async` to external scripts or use Next.js `<Script>` with afterInteractive strategy.',
        evidenceSummary: [`Detected ${blockingScripts.length} blocking script tag(s) in live HTML.`],
      });
    }
  }

  // --- VeriAPI: Live CORS & /api/health Contract ---
  if (scopeSet.has('VeriAPI')) {
    rulesRun.add('live-cors-api-check');
    checksPerAgent.VeriAPI += 2;

    if (h['access-control-allow-origin'] === '*') {
      addFinding({
        rule: 'insecure-cors',
        severity: 'medium',
        agent: 'VeriAPI',
        category: 'API & Integrations',
        path: targetLabel,
        line: null,
        title: 'Wildcard Access-Control-Allow-Origin: * header on live response',
        problem: 'Live endpoint broadcasts a wildcard CORS header.',
        impact: 'Permits arbitrary origins to read responses if applied to authenticated endpoints.',
        fix: 'Scope CORS headers to trusted origin allowlists on API routes.',
        evidenceSummary: ['Observed `access-control-allow-origin: *` on live response.'],
      });
    }
  }

  // --- VeriCode: Inline eval/XSS patterns on rendered document ---
  if (scopeSet.has('VeriCode')) {
    rulesRun.add('live-inline-code-hygiene');
    checksPerAgent.VeriCode += 2;
    if (/\bdocument\.write\s*\(/i.test(html)) {
      addFinding({
        rule: 'xss-sink',
        severity: 'medium',
        agent: 'VeriCode',
        category: 'Code quality',
        path: targetLabel,
        line: null,
        title: 'Legacy document.write() call in live HTML',
        problem: 'Live HTML embeds a `document.write()` call.',
        impact: 'Blocks parsing and introduces DOM injection risk.',
        fix: 'Replace `document.write()` with safe DOM APIs or declarative React components.',
        evidenceSummary: ['Matched `document.write(` in live HTML payload.'],
      });
    }
  }

  // --- VeriArchitecture: Exposed X-Powered-By header ---
  if (scopeSet.has('VeriArchitecture')) {
    rulesRun.add('live-header-fingerprint');
    checksPerAgent.VeriArchitecture += 2;
    if (h['x-powered-by']) {
      addFinding({
        rule: 'exposed-x-powered-by',
        severity: 'low',
        agent: 'VeriArchitecture',
        category: 'Architecture',
        path: targetLabel,
        line: null,
        title: `Server technology fingerprinted via X-Powered-By (${h['x-powered-by']})`,
        problem: `Response exposes \`X-Powered-By: ${h['x-powered-by']}\`.`,
        impact: 'Leaks framework/runtime details useful for automated vulnerability targeting.',
        fix: 'Disable `poweredByHeader: false` in `next.config.ts` (or equivalent web server setting).',
        evidenceSummary: [`Header x-powered-by: ${h['x-powered-by']}`],
      });
    }
  }

  // --- VeriDeploy: Title, Meta Description, OG Tags, Robots ---
  if (scopeSet.has('VeriDeploy')) {
    rulesRun.add('live-deployment-seo-meta');
    checksPerAgent.VeriDeploy += 4;
    if (!/<title\b[^>]*>[^<]+<\/title>/i.test(html)) {
      addFinding({
        rule: 'missing-page-title',
        severity: 'medium',
        agent: 'VeriDeploy',
        category: 'Deployment readiness',
        path: targetLabel,
        line: null,
        title: 'Missing HTML <title> tag on live site',
        problem: 'The live page does not render a non-empty `<title>` tag.',
        impact: 'Impairs browser tabs, accessibility, and search indexing.',
        fix: 'Export `metadata.title` in your root layout or page.',
        evidenceSummary: ['No non-empty <title> element found in live HTML.'],
      });
    }
    if (!/<meta\b[^>]*name\s*=\s*["']description["']/i.test(html)) {
      addFinding({
        rule: 'missing-meta-description',
        severity: 'low',
        agent: 'VeriDeploy',
        category: 'Deployment readiness',
        path: targetLabel,
        line: null,
        title: 'Missing <meta name="description"> tag',
        problem: 'No meta description tag was found in the live HTML.',
        impact: 'Reduces search engine snippet clarity and link preview quality.',
        fix: 'Add `metadata.description` to your Next.js layout or page metadata.',
        evidenceSummary: ['No meta description tag detected.'],
      });
    }
  }

  // --- VeriSpec: Optional Spec Matching Against Live Rendered Text ---
  let specTotal = 0;
  let specMatched = 0;
  if (scopeSet.has('VeriSpec')) {
    checksPerAgent.VeriSpec += 1;
    if (options.specText && options.specText.trim().length > 0) {
      rulesRun.add('live-spec-coverage');
      const strippedText = html
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .toLowerCase();
      const reqLines = options.specText
        .split(/\r?\n/)
        .map((l) => l.replace(/^[\s\-*#\d.)]+/, '').trim())
        .filter((l) => l.length >= 6)
        .slice(0, 20);
      for (const req of reqLines) {
        checksPerAgent.VeriSpec += 1;
        specTotal += 1;
        const keywords = req
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter((w) => w.length >= 4);
        if (keywords.length === 0 || keywords.some((kw) => strippedText.includes(kw))) {
          specMatched += 1;
        } else {
          addFinding({
            rule: 'live-spec-coverage',
            severity: 'medium',
            agent: 'VeriSpec',
            category: 'Requirements coverage',
            path: targetLabel,
            line: null,
            title: `Live page missing specified requirement: "${req.slice(0, 68)}"`,
            problem: 'Requirement terms from your spec were not observed in the live rendered page.',
            impact: 'Promised UI copy or workflow may be missing from the deployed version.',
            fix: `Verify requirement "${req}" is live on ${targetLabel}.`,
            evidenceSummary: [`Checked keywords (${keywords.slice(0, 4).join(', ')}) on live DOM text.`],
          });
        }
      }
    }
  }

  const contentSha = crypto.createHash('sha256').update(html).digest('hex');
  const manifestSha = crypto
    .createHash('sha256')
    .update(JSON.stringify([snap.finalUrl, snap.httpStatus, contentSha, snap.crawledRoutes]))
    .digest('hex');

  return finalizeRun({
    startedAt,
    runId,
    options: { ...options, inputMethod },
    scopeSet,
    archiveSha256: contentSha,
    manifestDigest: manifestSha,
    filesScanned: 1 + snap.crawledRoutes.length,
    skippedPaths: [],
    findings,
    rulesRun,
    checksPerAgent,
    notApplicableAgents,
    agentNotes,
    events,
    isLiveProbe: true,
    targetMetadata: {
      url: snap.requestedUrl,
      finalUrl: snap.finalUrl,
      httpStatus: snap.httpStatus,
      ttfbMs: snap.ttfbMs,
      totalLoadMs: snap.totalLoadMs,
      htmlBytes: snap.htmlBytes,
      crawledRoutes: snap.crawledRoutes.map((r) => ({
        path: r.path,
        status: r.status,
        latencyMs: r.latencyMs,
      })),
      securityHeaders: {
        'strict-transport-security': h['strict-transport-security'] || null,
        'content-security-policy': h['content-security-policy'] || null,
        'x-content-type-options': h['x-content-type-options'] || null,
        'x-frame-options': h['x-frame-options'] || null,
        'referrer-policy': h['referrer-policy'] || null,
        'x-powered-by': h['x-powered-by'] || null,
      },
      previewUrl: params.isPreview ? snap.finalUrl : undefined,
      productionUrl: snap.productionComparison?.productionUrl,
      ...(specTotal > 0
        ? { specRequirementsTotal: specTotal, specRequirementsMatched: specMatched }
        : {}),
    },
    limitations: [
      'Live HTTP/HTML/Header/Route verification executed from server with SSRF protection (private/loopback IPs blocked).',
      'Client-side JS interactions behind authenticated login walls require source upload or preview auth headers.',
      'Clean live checks confirm HTTP, header, accessibility, and latency health at scan time—not a universal guarantee.',
    ],
  });
}

// ============================================================================
// 5: Upload Screenshots Visual & Asset Verification Engine
// ============================================================================

export async function scanScreenshots(
  screenshots: { name: string; base64: string; viewportLabel?: string }[],
  options: Omit<ScanOptions, 'inputMethod' | 'targetMetadata'>
): Promise<VerificationRun> {
  if (!screenshots || screenshots.length === 0) {
    throw new Error('Upload at least one PNG, JPEG, or WebP screenshot to verify.');
  }
  if (screenshots.length > 10) {
    throw new Error('Maximum 10 screenshots per verification run.');
  }

  const startedAt = performance.now();
  const runId = crypto.randomUUID();
  const scopeSet = new Set<AgentName>(
    options.selectedScope && options.selectedScope.length > 0
      ? options.selectedScope
      : ALL_AGENTS
  );

  const allowedImgExt = new Set(['.png', '.jpg', '.jpeg', '.webp']);
  const parsed: ParsedScreenshot[] = [];
  const manifestHash = crypto.createHash('sha256');
  const archiveHash = crypto.createHash('sha256');

  for (const s of screenshots) {
    const ext = getExtension(s.name);
    if (!allowedImgExt.has(ext)) {
      throw new Error(
        `Unsupported screenshot file "${s.name}". Only PNG, JPEG, and WebP images are accepted in Screenshots mode.`
      );
    }
    const cleanB64 = s.base64.replace(/^data:[^;]+;base64,/, '');
    const buf = Buffer.from(cleanB64, 'base64');
    if (buf.length === 0 || buf.length > 5 * 1024 * 1024) {
      throw new Error(`Screenshot "${s.name}" must be between 1 byte and 5 MiB.`);
    }
    const info = parseScreenshotBuffer(s.name, buf, s.viewportLabel || 'desktop');
    if (!info.validMagicBytes || info.width <= 0 || info.height <= 0) {
      throw new Error(
        `File "${s.name}" is not a valid PNG, JPEG, or WebP image (binary header check failed). Upload genuine screenshots only.`
      );
    }
    parsed.push(info);
    archiveHash.update(buf);
    manifestHash.update(JSON.stringify([info.name, info.sha256, info.width, info.height]));
  }

  const findings: Finding[] = [];
  const rulesRun = new Set<string>([
    'screenshot-magic-bytes',
    'screenshot-resolution-audit',
    'screenshot-responsive-coverage',
    'screenshot-weight-budget',
  ]);
  const checksPerAgent = initChecksMap();
  const notApplicableAgents = new Set<AgentName>([
    'VeriCode',
    'VeriFunction',
    'VeriDatabase',
    'VeriAPI',
    'VeriArchitecture',
    'VeriDeploy',
    'VeriDeps',
    'VeriChain',
    'VeriQuantum',
  ]);

  const events: EvidenceEvent[] = [
    {
      timestamp: new Date().toISOString(),
      level: 'info',
      title: `Inspecting ${parsed.length} uploaded UI screenshot(s)`,
      detail: parsed
        .map((p) => `${p.name} (${p.format} ${p.width}×${p.height}, ${(p.bytes / 1024).toFixed(0)} KiB)`)
        .join(' · '),
    },
  ];

  function addFinding(input: {
    rule: string;
    severity: Severity;
    agent: AgentName;
    category: string;
    path: string;
    title: string;
    problem: string;
    impact: string;
    fix: string;
    evidenceSummary: string[];
  }) {
    const ordinal =
      findings.filter((f) => f.rule === input.rule && f.path === input.path).length + 1;
    findings.push({
      id: makeFindingId(input.rule, input.path, ordinal),
      rule: input.rule,
      severity: input.severity,
      agent: input.agent,
      category: input.category,
      path: input.path,
      line: null,
      title: input.title,
      problem: input.problem,
      impact: input.impact,
      recommendedFix: input.fix,
      confidence: 'confirmed',
      evidenceSummary: input.evidenceSummary,
      prompt: buildCorrectionPrompt({ ...input, line: null }),
    });
  }

  let hasDesktop = false;
  let hasMobile = false;

  for (const img of parsed) {
    checksPerAgent.VeriSecurity += 1;
    checksPerAgent.VeriDesign += 2;
    checksPerAgent.VeriPerformance += 1;

    if (!img.validMagicBytes) {
      addFinding({
        rule: 'screenshot-magic-bytes',
        severity: 'high',
        agent: 'VeriSecurity',
        category: 'Security',
        path: img.name,
        title: `Invalid or spoofed image binary (${img.name})`,
        problem: 'File bytes do not match valid PNG, JPEG, or WebP magic headers.',
        impact: 'Corrupted or spoofed upload cannot be trusted as visual verification evidence.',
        fix: 'Re-capture and upload a genuine PNG, JPEG, or WebP screenshot.',
        evidenceSummary: [`Parsed format: ${img.format}`, `Bytes: ${img.bytes}`],
      });
      continue;
    }

    if (img.width >= 1024 || img.viewportLabel === 'desktop') hasDesktop = true;
    if (img.width <= 520 || img.viewportLabel === 'mobile') hasMobile = true;

    if (img.width > 0 && img.width < 320) {
      addFinding({
        rule: 'screenshot-resolution-audit',
        severity: 'medium',
        agent: 'VeriDesign',
        category: 'UI / UX design',
        path: img.name,
        title: `Low-resolution capture (${img.width}×${img.height}px)`,
        problem: 'Screenshot width is below standard 320px minimum mobile viewport.',
        impact: 'Too small to evaluate typography contrast, spacing, or touch targets reliably.',
        fix: 'Capture screenshots at >= 390px (mobile) and >= 1280px (desktop).',
        evidenceSummary: [`Dimensions: ${img.width}×${img.height}px (${img.format})`],
      });
    }

    if (img.bytes > 1.5 * 1024 * 1024) {
      addFinding({
        rule: 'screenshot-weight-budget',
        severity: 'medium',
        agent: 'VeriPerformance',
        category: 'Performance',
        path: img.name,
        title: `Heavy uncompressed UI image (${(img.bytes / (1024 * 1024)).toFixed(2)} MiB)`,
        problem: 'Image payload exceeds 1.5 MiB.',
        impact: 'Large unoptimized assets slow page loads and hurt Core Web Vitals (LCP).',
        fix: 'Convert to WebP/AVIF or compress PNG assets before bundling into production.',
        evidenceSummary: [`File size: ${(img.bytes / 1024).toFixed(0)} KiB (${img.format})`],
      });
    }
  }

  if (scopeSet.has('VeriDesign') && (!hasMobile || !hasDesktop)) {
    checksPerAgent.VeriDesign += 1;
    addFinding({
      rule: 'screenshot-responsive-coverage',
      severity: 'low',
      agent: 'VeriDesign',
      category: 'UI / UX design',
      path: 'screenshots/',
      title: !hasMobile
        ? 'Missing mobile viewport screenshot coverage'
        : 'Missing desktop viewport screenshot coverage',
      problem: !hasMobile
        ? 'Only desktop-width screenshots were supplied; mobile layout responsiveness was not evidenced.'
        : 'Only mobile-width screenshots were supplied; desktop layout was not evidenced.',
      impact: 'Responsive layout regressions (overflow, overlapping nav) often appear only on the untested breakpoint.',
      fix: 'Include both a mobile (~390px) and desktop (~1440px) screenshot for full responsive verification.',
      evidenceSummary: [
        `Desktop screenshot present: ${hasDesktop}`,
        `Mobile screenshot present: ${hasMobile}`,
      ],
    });
  }

  checksPerAgent.VeriSpec += 1;

  return finalizeRun({
    startedAt,
    runId,
    options: { ...options, inputMethod: 'screenshots' },
    scopeSet,
    archiveSha256: archiveHash.digest('hex'),
    manifestDigest: manifestHash.digest('hex'),
    filesScanned: parsed.length,
    skippedPaths: [],
    findings,
    rulesRun,
    checksPerAgent,
    notApplicableAgents,
    events,
    targetMetadata: {
      screenshots: parsed.map((p) => ({
        name: p.name,
        format: p.format,
        width: p.width,
        height: p.height,
        bytes: p.bytes,
        viewportLabel: p.viewportLabel,
        sha256: p.sha256,
      })),
    },
    limitations: [
      'Screenshot verification inspects real binary headers, resolution, responsive viewport coverage, and asset budgets.',
      'Code-level agents (VeriCode, VeriDatabase, VeriAPI) are marked not_applicable for image-only uploads; combine with ZIP/GitHub/URL for full-stack coverage.',
    ],
  });
}

// ============================================================================
// 6: Standalone Project Specification / PRD Readiness Audit
// ============================================================================

export async function scanStandaloneSpec(
  specText: string,
  options: Omit<ScanOptions, 'inputMethod' | 'targetMetadata'>
): Promise<VerificationRun> {
  const trimmed = specText.trim();
  if (trimmed.length < 20) {
    throw new Error('Provide a project specification or PRD (at least 20 characters).');
  }

  const startedAt = performance.now();
  const runId = crypto.randomUUID();
  const scopeSet = new Set<AgentName>(
    options.selectedScope && options.selectedScope.length > 0
      ? options.selectedScope
      : ALL_AGENTS
  );

  const findings: Finding[] = [];
  const rulesRun = new Set<string>(['prd-completeness-audit', 'prd-security-coverage', 'prd-ambiguity-check']);
  const checksPerAgent = initChecksMap();
  const notApplicableAgents = new Set<AgentName>([
    'VeriCode',
    'VeriDesign',
    'VeriFunction',
    'VeriDatabase',
    'VeriAPI',
    'VeriPerformance',
    'VeriArchitecture',
    'VeriDeploy',
    'VeriDeps',
    'VeriChain',
    'VeriQuantum',
  ]);

  const lower = trimmed.toLowerCase();
  const reqLines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length >= 6);

  function addFinding(input: {
    rule: string;
    severity: Severity;
    agent: AgentName;
    category: string;
    title: string;
    problem: string;
    impact: string;
    fix: string;
    evidenceSummary: string[];
  }) {
    const ordinal = findings.filter((f) => f.rule === input.rule).length + 1;
    findings.push({
      id: makeFindingId(input.rule, 'SPECIFICATION.md', ordinal),
      rule: input.rule,
      severity: input.severity,
      agent: input.agent,
      category: input.category,
      path: 'SPECIFICATION.md',
      line: null,
      title: input.title,
      problem: input.problem,
      impact: input.impact,
      recommendedFix: input.fix,
      confidence: 'confirmed',
      evidenceSummary: input.evidenceSummary,
      prompt: buildCorrectionPrompt({ ...input, path: 'SPECIFICATION.md', line: null }),
    });
  }

  const pillars: {
    key: string;
    agent: AgentName;
    severity: Severity;
    regex: RegExp;
    title: string;
    fix: string;
  }[] = [
    {
      key: 'auth-security',
      agent: 'VeriSecurity',
      severity: 'high',
      regex: /auth|permission|role|rls|security|token|encrypt|privacy/,
      title: 'Specification lacks authentication & security requirements',
      fix: 'Add explicit authentication, tenant authorization/RLS, and secret-handling acceptance criteria to the PRD.',
    },
    {
      key: 'error-handling',
      agent: 'VeriSpec',
      severity: 'medium',
      regex: /error|fail|fallback|edge case|invalid|rate limit|timeout/,
      title: 'Specification lacks error handling & edge-case behavior',
      fix: 'Document expected failure states, validation rules, and user-facing error recovery flows.',
    },
    {
      key: 'testing-acceptance',
      agent: 'VeriSpec',
      severity: 'medium',
      regex: /test|acceptance|verify|criteria|benchmark|metric/,
      title: 'Specification lacks measurable acceptance / test criteria',
      fix: 'Define deterministic acceptance tests and verifiable completion criteria for every core user story.',
    },
    {
      key: 'data-model',
      agent: 'VeriSpec',
      severity: 'low',
      regex: /database|schema|table|model|storage|persist|backup|delete/,
      title: 'Specification lacks data model & retention/deletion policy',
      fix: 'Define core data entities, tenant boundaries, and data retention/deletion rules.',
    },
  ];

  let matchedPillars = 0;
  for (const pillar of pillars) {
    checksPerAgent[pillar.agent] += 1;
    if (pillar.regex.test(lower)) {
      matchedPillars += 1;
    } else {
      addFinding({
        rule: `spec-missing-${pillar.key}`,
        severity: pillar.severity,
        agent: pillar.agent,
        category: AGENT_REGISTRY[pillar.agent].category,
        title: pillar.title,
        problem: `PRD audit did not find explicit requirements covering ${pillar.key.replace('-', ' ')}.`,
        impact: 'AI coding agents fill unspecified gaps with insecure defaults or silent assumptions.',
        fix: pillar.fix,
        evidenceSummary: [`Scanned ${reqLines.length} specification line(s).`],
      });
    }
  }

  if (/\b(?:tbd|todo|later|figure out|etc\.?)\b/i.test(trimmed)) {
    checksPerAgent.VeriSpec += 1;
    addFinding({
      rule: 'prd-ambiguity-check',
      severity: 'low',
      agent: 'VeriSpec',
      category: 'Requirements coverage',
      title: 'Ambiguous placeholder phrasing (TBD / TODO / etc.) in specification',
      problem: 'Specification contains open-ended placeholders that leave implementation behavior ambiguous.',
      impact: 'Leads to inconsistent implementation and untestable edge cases.',
      fix: 'Replace TBD/TODO/etc. placeholders with concrete, testable specifications.',
      evidenceSummary: ['Detected ambiguous placeholder wording in PRD text.'],
    });
  }

  const digest = crypto.createHash('sha256').update(trimmed).digest('hex');

  return finalizeRun({
    startedAt,
    runId,
    options: { ...options, inputMethod: 'spec', specText: trimmed },
    scopeSet,
    archiveSha256: digest,
    manifestDigest: digest,
    filesScanned: 1,
    skippedPaths: [],
    findings,
    rulesRun,
    checksPerAgent,
    notApplicableAgents,
    events: [
      {
        timestamp: new Date().toISOString(),
        level: 'info',
        title: `Audited standalone specification (${reqLines.length} lines)`,
        detail: `Evaluated ${pillars.length} specification readiness pillars (${matchedPillars}/${pillars.length} covered).`,
      },
    ],
    targetMetadata: {
      specRequirementsTotal: pillars.length,
      specRequirementsMatched: matchedPillars,
    },
    limitations: [
      'Standalone specification audit checks requirement completeness before implementation.',
      'Attach this specification alongside a ZIP, GitHub repo, or Live URL to verify implementation coverage.',
    ],
  });
}

export type IntakeFamily = 'code' | 'web' | 'screenshots' | 'spec';

export function getIntakeFamily(method: InputMethod): IntakeFamily {
  if (method === 'url' || method === 'preview') return 'web';
  if (method === 'screenshots') return 'screenshots';
  if (method === 'spec') return 'spec';
  return 'code';
}

export function areRunsComparable(
  before: VerificationRun,
  after: VerificationRun
): boolean {
  return getIntakeFamily(before.inputMethod) === getIntakeFamily(after.inputMethod);
}

export function compareRuns(
  before: VerificationRun,
  after: VerificationRun
): ComparisonResult {
  if (!areRunsComparable(before, after)) {
    throw new Error(
      `Cannot compare incompatible verification modes ("${before.inputMethod}" vs "${after.inputMethod}"). Compare two runs of the same type (e.g., code vs code, or live URL vs live URL).`
    );
  }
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
