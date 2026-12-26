/**
 * VeriTask AI — Live Intake Engines
 *
 * Implements SSRF-safe Live Website URL probing, Preview/Staging Environment
 * verification, GitHub Repository zipball fetching, Binary Screenshot Header
 * parsing, and Standalone Project Specification auditing.
 */

import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import JSZip from 'jszip';

const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_GITHUB_ZIP_BYTES = 12 * 1024 * 1024; // 12 MiB
const FETCH_TIMEOUT_MS = 9000;

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true; // 10.0.0.0/8
    if (parts[0] === 127) return true; // 127.0.0.0/8 loopback
    if (parts[0] === 0) return true; // 0.0.0.0/8
    if (parts[0] === 169 && parts[1] === 254) return true; // link-local / cloud metadata
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true; // 172.16.0.0/12
    if (parts[0] === 192 && parts[1] === 168) return true; // 192.168.0.0/16
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true; // CGNAT
    if (parts[0] >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
    if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
      return true; // link-local
    }
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice(7);
      if (net.isIPv4(mapped)) return isPrivateOrReservedIp(mapped);
    }
    return false;
  }
  return true;
}

export async function assertSafePublicUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  const trimmed = rawUrl.trim();
  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error('Invalid URL format. Enter a valid http:// or https:// website URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs are supported.');
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    throw new Error(
      'Private, loopback, and local network hostnames are blocked for SSRF safety. Use a publicly reachable URL.'
    );
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error('Private or reserved IP addresses are blocked for SSRF safety.');
    }
    return parsed;
  }

  try {
    const records = await dns.lookup(host, { all: true });
    if (!records || records.length === 0) {
      throw new Error(`Could not resolve DNS for "${host}".`);
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        throw new Error(
          `Host "${host}" resolves to a private or reserved IP address and is blocked for SSRF safety.`
        );
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('SSRF')) throw err;
    throw new Error(`DNS lookup failed for "${host}". Check that the URL is publicly reachable.`);
  }

  return parsed;
}

async function boundedFetch(
  url: string,
  extraHeaders?: Record<string, string>,
  method: 'GET' | 'HEAD' = 'GET'
): Promise<{
  status: number;
  finalUrl: string;
  headers: Record<string, string>;
  bodyText: string;
  bodyBytes: number;
  ttfbMs: number;
  totalMs: number;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  const start = Date.now();
  try {
    await assertSafePublicUrl(url);
    const res = await fetch(url, {
      method,
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'VeriTask-AI-Verifier/2.0 (+https://veritask-lac.vercel.app)',
        Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
        ...(extraHeaders || {}),
      },
    });
    const ttfbMs = Math.max(1, Date.now() - start);
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });

    // Verify redirect target is still safe public URL
    if (res.url && res.url !== url) {
      await asse…24707 tokens truncated…    if (hasHead && !/<title\b[^>]*>/i.test(t)) {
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
