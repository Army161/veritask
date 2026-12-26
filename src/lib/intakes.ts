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
      await assertSafePublicUrl(res.url);
    }

    let bodyText = '';
    let bodyBytes = 0;
    if (method === 'GET') {
      const reader = res.body?.getReader();
      const parts: Uint8Array[] = [];
      if (reader) {
        try {
          while (bodyBytes < MAX_HTML_BYTES) {
            const { done, value } = await reader.read();
            if (done) break;
            const part = value.subarray(0, MAX_HTML_BYTES - bodyBytes);
            parts.push(part);
            bodyBytes += part.byteLength;
          }
          if (bodyBytes >= MAX_HTML_BYTES) await reader.cancel();
        } finally { reader.releaseLock(); }
      }
      bodyText = Buffer.concat(parts).toString('utf-8');
    }

    const totalMs = Math.max(ttfbMs, Date.now() - start);
    return {
      status: res.status,
      finalUrl: res.url || url,
      headers,
      bodyText,
      bodyBytes,
      ttfbMs,
      totalMs,
    };
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error(`Timed out connecting to ${url} after ${FETCH_TIMEOUT_MS / 1000}s.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export interface LiveWebsiteSnapshot {
  requestedUrl: string;
  finalUrl: string;
  httpStatus: number;
  ttfbMs: number;
  totalLoadMs: number;
  htmlBytes: number;
  html: string;
  headers: Record<string, string>;
  crawledRoutes: { path: string; status: number; latencyMs: number; contentType: string }[];
  sensitiveProbes: { path: string; status: number; exposed: boolean }[];
  apiHealthProbe: { status: number; isJson: boolean; latencyMs: number } | null;
  robotsTxtStatus: number | null;
  productionComparison?: {
    productionUrl: string;
    productionStatus: number;
    productionTtfbMs: number;
    previewTtfbDeltaMs: number;
  };
}

function extractSameOriginLinks(html: string, baseUrl: URL): string[] {
  const found = new Set<string>();
  const hrefRegex = /<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/gi;
  let match: RegExpExecArray | null;
  while ((match = hrefRegex.exec(html)) !== null) {
    const raw = match[1].trim();
    if (!raw || raw.startsWith('mailto:') || raw.startsWith('tel:') || raw.startsWith('javascript:')) {
      continue;
    }
    try {
      const resolved = new URL(raw, baseUrl);
      if (resolved.origin === baseUrl.origin && resolved.pathname !== baseUrl.pathname) {
        found.add(resolved.pathname);
      }
    } catch {
      // ignore invalid href
    }
    if (found.size >= 6) break;
  }
  return Array.from(found);
}

export async function fetchLiveWebsiteSnapshot(params: {
  url: string;
  crawlLinks?: boolean;
  probeSensitive?: boolean;
  customHeaders?: Record<string, string>;
  expectedRoutes?: string[];
  productionUrl?: string;
}): Promise<LiveWebsiteSnapshot> {
  const safeUrl = await assertSafePublicUrl(params.url);
  const primary = await boundedFetch(safeUrl.toString(), params.customHeaders, 'GET');
  const finalParsed = new URL(primary.finalUrl);

  const routesToProbe = new Set<string>();
  if (params.expectedRoutes && params.expectedRoutes.length > 0) {
    for (const r of params.expectedRoutes.slice(0, 8)) {
      const clean = r.trim();
      if (clean) routesToProbe.add(clean.startsWith('/') ? clean : `/${clean}`);
    }
  }
  if (params.crawlLinks !== false) {
    for (const link of extractSameOriginLinks(primary.bodyText, finalParsed)) {
      routesToProbe.add(link);
      if (routesToProbe.size >= 6) break;
    }
  }

  const crawledRoutes: { path: string; status: number; latencyMs: number; contentType: string }[] = [];
  await Promise.all(
    Array.from(routesToProbe)
      .slice(0, 6)
      .map(async (routePath) => {
        try {
          const parsedTarget = new URL(routePath, finalParsed.origin);
          if (parsedTarget.origin !== finalParsed.origin) throw new Error('Cross-origin route rejected.');
          const target = parsedTarget.toString();
          const r = await boundedFetch(target, params.customHeaders, 'GET');
          crawledRoutes.push({
            path: routePath,
            status: r.status,
            latencyMs: r.ttfbMs,
            contentType: r.headers['content-type'] || '',
          });
        } catch {
          crawledRoutes.push({
            path: routePath,
            status: 0,
            latencyMs: FETCH_TIMEOUT_MS,
            contentType: '',
          });
        }
      })
  );

  // Sensitive file exposure probes (/.env, /.git/config)
  const sensitiveProbes: { path: string; status: number; exposed: boolean }[] = [];
  if (params.probeSensitive === true) {
    for (const probePath of ['/.env', '/.git/config']) {
      try {
        const r = await boundedFetch(
          new URL(probePath, finalParsed.origin).toString(),
          params.customHeaders,
          'GET'
        );
        const ct = (r.headers['content-type'] || '').toLowerCase();
        const looksExposed =
          r.status === 200 &&
          !ct.includes('text/html') &&
          (probePath === '/.env'
            ? /^[A-Z0-9_]+\s*=/m.test(r.bodyText)
            : r.bodyText.includes('[core]'));
        sensitiveProbes.push({
          path: probePath,
          status: r.status,
          exposed: looksExposed,
        });
      } catch {
        sensitiveProbes.push({ path: probePath, status: 0, exposed: false });
      }
    }
  }

  // Probe /robots.txt and /api/health
  let robotsTxtStatus: number | null = null;
  let apiHealthProbe: { status: number; isJson: boolean; latencyMs: number } | null = null;

  await Promise.all([
    boundedFetch(new URL('/robots.txt', finalParsed.origin).toString(), params.customHeaders, 'HEAD')
      .then((r) => {
        robotsTxtStatus = r.status;
      })
      .catch(() => {
        robotsTxtStatus = null;
      }),
    boundedFetch(new URL('/api/health', finalParsed.origin).toString(), params.customHeaders, 'GET')
      .then((r) => {
        apiHealthProbe = {
          status: r.status,
          isJson: (r.headers['content-type'] || '').toLowerCase().includes('application/json'),
          latencyMs: r.ttfbMs,
        };
      })
      .catch(() => {
        apiHealthProbe = null;
      }),
  ]);

  let productionComparison: LiveWebsiteSnapshot['productionComparison'];
  if (params.productionUrl && params.productionUrl.trim()) {
    try {
      const safeProd = await assertSafePublicUrl(params.productionUrl);
      const prodRes = await boundedFetch(safeProd.toString(), undefined, 'GET');
      productionComparison = {
        productionUrl: prodRes.finalUrl,
        productionStatus: prodRes.status,
        productionTtfbMs: prodRes.ttfbMs,
        previewTtfbDeltaMs: primary.ttfbMs - prodRes.ttfbMs,
      };
    } catch {
      // keep undefined if production unreachable
    }
  }

  return {
    requestedUrl: safeUrl.toString(),
    finalUrl: primary.finalUrl,
    httpStatus: primary.status,
    ttfbMs: primary.ttfbMs,
    totalLoadMs: primary.totalMs,
    htmlBytes: primary.bodyBytes,
    html: primary.bodyText,
    headers: primary.headers,
    crawledRoutes,
    sensitiveProbes,
    apiHealthProbe,
    robotsTxtStatus,
    productionComparison,
  };
}

// ============================================================================
// GitHub Repository Intake (Public or Private via ephemeral in-memory token)
// ============================================================================

export function parseGitHubRepoSlug(input: string): { owner: string; repo: string } {
  const trimmed = input.trim().replace(/\.git$/i, '').replace(/\/+$/, '');
  const urlMatch = trimmed.match(/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
  if (urlMatch) {
    return { owner: urlMatch[1], repo: urlMatch[2] };
  }
  const slugMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (slugMatch) {
    return { owner: slugMatch[1], repo: slugMatch[2] };
  }
  throw new Error('Enter a valid GitHub repository (e.g. Army161/veritask or https://github.com/owner/repo).');
}

export async function fetchGitHubRepoSnapshot(params: {
  repoInput: string;
  branch?: string;
  token?: string;
}): Promise<{
  zipBuffer: Buffer;
  repoSlug: string;
  branch: string;
  commitSha: string;
  visibility: string;
}> {
  const { owner, repo } = parseGitHubRepoSlug(params.repoInput);
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'VeriTask-AI-Verifier/2.0',
  };
  if (params.token && params.token.trim()) {
    headers.Authorization = `Bearer ${params.token.trim()}`;
  }

  const metaRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers });
  if (metaRes.status === 404) {
    throw new Error(
      `Repository "${owner}/${repo}" not found. If it is private, provide a GitHub Personal Access Token (read-only Contents scope).`
    );
  }
  if (metaRes.status === 401 || metaRes.status === 403) {
    throw new Error('GitHub authentication failed or rate limit exceeded. Check your GitHub token.');
  }
  if (!metaRes.ok) {
    throw new Error(`GitHub API error (${metaRes.status}) fetching repository metadata.`);
  }

  const meta = (await metaRes.json()) as {
    default_branch?: string;
    private?: boolean;
    full_name?: string;
  };
  const branch = params.branch?.trim() || meta.default_branch || 'main';

  // Fetch latest commit SHA on branch
  let commitSha = 'unknown';
  try {
    const commitRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/commits/${encodeURIComponent(branch)}`,
      { headers }
    );
    if (commitRes.ok) {
      const commitData = (await commitRes.json()) as { sha?: string };
      if (commitData.sha) commitSha = commitData.sha;
    }
  } catch {
    // non-fatal
  }

  const zipRes = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/zipball/${encodeURIComponent(branch)}`,
    { headers, redirect: 'follow' }
  );
  if (!zipRes.ok) {
    throw new Error(`Could not download archive for ${owner}/${repo}@${branch} (HTTP ${zipRes.status}).`);
  }

  const rawBuf = Buffer.from(await zipRes.arrayBuffer());
  if (rawBuf.length === 0 || rawBuf.length > MAX_GITHUB_ZIP_BYTES) {
    throw new Error(
      `Repository zipball exceeds the 12 MiB verification limit (${(rawBuf.length / (1024 * 1024)).toFixed(1)} MiB).`
    );
  }

  // Re-pack cleanly stripping GitHub's single top-level `<owner>-<repo>-<sha>/` directory prefix
  const loaded = await JSZip.loadAsync(rawBuf);
  const cleanedZip = new JSZip();
  for (const [name, entry] of Object.entries(loaded.files)) {
    if (entry.dir) continue;
    const slash = name.indexOf('/');
    const stripped = slash >= 0 ? name.slice(slash + 1) : name;
    if (!stripped) continue;
    const content = await entry.async('nodebuffer');
    cleanedZip.file(stripped, content);
  }
  const zipBuffer = await cleanedZip.generateAsync({
    type: 'nodebuffer',
    compression: 'DEFLATE',
  });

  return {
    zipBuffer,
    repoSlug: meta.full_name || `${owner}/${repo}`,
    branch,
    commitSha,
    visibility: meta.private ? 'private' : 'public',
  };
}

// ============================================================================
// Screenshot Binary Parser (PNG, JPEG, WebP magic bytes + dimensions)
// ============================================================================

export interface ParsedScreenshot {
  name: string;
  viewportLabel: string;
  format: 'PNG' | 'JPEG' | 'WEBP' | 'UNKNOWN';
  validMagicBytes: boolean;
  width: number;
  height: number;
  bytes: number;
  sha256: string;
}

export function parseScreenshotBuffer(
  name: string,
  buf: Buffer,
  viewportLabel = 'desktop'
): ParsedScreenshot {
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

  // PNG: 89 50 4E 47 0D 0A 1A 0A, IHDR width@16, height@20
  if (
    buf.length >= 24 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47
  ) {
    return {
      name,
      viewportLabel,
      format: 'PNG',
      validMagicBytes: true,
      width: buf.readUInt32BE(16),
      height: buf.readUInt32BE(20),
      bytes: buf.length,
      sha256,
    };
  }

  // JPEG: FF D8 ... SOF0/SOF1/SOF2 (FF C0..C2)
  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8) {
    let offset = 2;
    let width = 0;
    let height = 0;
    while (offset + 9 < buf.length) {
      if (buf[offset] !== 0xff) break;
      const marker = buf[offset + 1];
      const len = buf.readUInt16BE(offset + 2);
      if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
        height = buf.readUInt16BE(offset + 5);
        width = buf.readUInt16BE(offset + 7);
        break;
      }
      if (len < 2) break;
      offset += 2 + len;
    }
    return {
      name,
      viewportLabel,
      format: 'JPEG',
      validMagicBytes: true,
      width,
      height,
      bytes: buf.length,
      sha256,
    };
  }

  // WebP: RIFF .... WEBP
  if (
    buf.length >= 30 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    const chunk = buf.subarray(12, 16).toString('ascii');
    let width = 0;
    let height = 0;
    if (chunk === 'VP8X' && buf.length >= 30) {
      width = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
      height = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    } else if (chunk === 'VP8 ' && buf.length >= 30) {
      width = buf.readUInt16LE(26) & 0x3fff;
      height = buf.readUInt16LE(28) & 0x3fff;
    } else if (chunk === 'VP8L' && buf.length >= 25) {
      const bits = buf.readUInt32LE(21);
      width = (bits & 0x3fff) + 1;
      height = ((bits >> 14) & 0x3fff) + 1;
    }
    return {
      name,
      viewportLabel,
      format: 'WEBP',
      validMagicBytes: true,
      width,
      height,
      bytes: buf.length,
      sha256,
    };
  }

  return {
    name,
    viewportLabel,
    format: 'UNKNOWN',
    validMagicBytes: false,
    width: 0,
    height: 0,
    bytes: buf.length,
    sha256,
  };
}
