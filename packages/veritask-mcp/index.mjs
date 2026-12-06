#!/usr/bin/env node
/**
 * VeriTask AI — Local stdio MCP Bridge
 *
 * Allows Claude Desktop and other stdio-only MCP clients to scan a local
 * project folder on disk by zipping supported text files in memory (skipping
 * node_modules, .git, build outputs, binaries, and .env* files) and POSTing
 * to the VeriTask web API.
 *
 * Environment variables:
 *   VERITASK_API_KEY  (required) Bearer API key from VeriTask /integrations
 *   VERITASK_URL      (optional) Base URL, defaults to http://127.0.0.1:8766
 */

import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

const MAX_UPLOAD = 12 * 1024 * 1024;
const MAX_EXPANDED = 32 * 1024 * 1024;
const MAX_FILES = 1500;
const MAX_FILE = 256 * 1024;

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
  '.sh',
  '.sol',
  '.go',
  '.rs',
  '.java',
  '.prisma',
]);

const BASE_URL = (process.env.VERITASK_URL || 'http://127.0.0.1:8766').replace(/\/+$/, '');

function requireApiKey() {
  const key = process.env.VERITASK_API_KEY?.trim();
  if (!key) {
    throw new Error(
      'VERITASK_API_KEY environment variable is not set. Configure it in your MCP client env block.'
    );
  }
  return key;
}

function isBinaryBuffer(buf) {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

async function zipFolderInMemory(rootDir) {
  const resolved = path.resolve(rootDir);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    throw new Error(`Directory does not exist: ${resolved}`);
  }

  const zip = new JSZip();
  let fileCount = 0;
  let totalBytes = 0;

  function walk(currentDir, relPrefix) {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const name = entry.name;
      const fullPath = path.join(currentDir, name);
      const relPosix = relPrefix ? `${relPrefix}/${name}` : name;

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(name)) continue;
        walk(fullPath, relPosix);
        continue;
      }

      if (!entry.isFile()) continue;
      // Never ship .env* files from local disk
      if (name === '.env' || name.startsWith('.env.')) continue;

      const ext = path.extname(name).toLowerCase();
      if (!SUPPORTED_EXT.has(ext) && name !== 'Dockerfile' && name !== 'Makefile') {
        continue;
      }

      const stat = fs.statSync(fullPath);
      if (stat.size > MAX_FILE) continue;
      if (fileCount >= MAX_FILES) {
        throw new Error(`Folder exceeds maximum ${MAX_FILES} supported files.`);
      }
      if (totalBytes + stat.size > MAX_EXPANDED) {
        throw new Error('Folder exceeds 32 MiB expanded scan limit.');
      }

      const buf = fs.readFileSync(fullPath);
      if (isBinaryBuffer(buf)) continue;

      zip.file(relPosix, buf);
      fileCount += 1;
      totalBytes += buf.length;
    }
  }

  walk(resolved, '');
  if (fileCount === 0) {
    throw new Error('No supported text source files found in folder.');
  }

  const zipBuffer = await zip.generateAsync({
    type: 'nodebuffer',
    compression: 'DEFLATE',
  });

  if (zipBuffer.length > MAX_UPLOAD) {
    throw new Error('Compressed folder archive exceeds 12 MiB upload limit.');
  }

  return zipBuffer;
}

function formatRunForAgent(run) {
  const structured = {
    run_id: run.id,
    project_id: run.projectId,
    project_name: run.projectName,
    readiness_score: run.readinessScore,
    decision: run.decision,
    files_scanned: run.filesScanned,
    files_skipped: run.filesSkipped,
    checks_passed: run.checksPassed,
    checks_total: run.checksTotal,
    severity_counts: {
      critical: run.criticalCount,
      high: run.highCount,
      medium: run.mediumCount,
      low: run.lowCount,
    },
    findings: (run.findings || []).map((f) => ({
      id: f.id,
      rule: f.rule,
      severity: f.severity,
      agent: f.agent,
      path: f.path,
      line: f.line,
      title: f.title,
      problem: f.problem,
      correction_prompt: f.prompt,
    })),
    archive_sha256: run.archiveSha256,
    receipt_commitment: run.receipt?.evidenceCommitment,
    limitations: run.limitations,
  };

  return [
    `VeriTask Verification Result — ${run.projectName} (run_id: ${run.id})`,
    `Readiness: ${run.readinessScore}% | Decision: ${run.decision}`,
    `Severity counts: ${run.criticalCount} critical, ${run.highCount} high, ${run.mediumCount} medium, ${run.lowCount} low (${run.checksPassed}/${run.checksTotal} checks passed across ${run.filesScanned} files)`,
    '',
    JSON.stringify(structured, null, 2),
  ].join('\n');
}

const server = new McpServer({
  name: 'veritask-mcp',
  version: '1.0.0',
});

server.registerTool(
  'veritask_scan_folder',
  {
    title: 'Scan Local Folder with VeriTask',
    description:
      'Zip a local project folder in memory (skipping node_modules, .git, build outputs, binaries, and .env* files) and run VeriTask static verification. Returns readiness score, decision, severity counts, redacted findings, AI correction prompts, and run_id.',
    inputSchema: {
      path: z.string().min(1).describe('Absolute path to the project folder on disk.'),
      project_name: z
        .string()
        .max(100)
        .optional()
        .describe('Optional project name (defaults to folder basename).'),
    },
  },
  async (args) => {
    try {
      const apiKey = requireApiKey();
      const folderPath = path.resolve(args.path);
      const projectName = args.project_name?.trim() || path.basename(folderPath) || 'Local Folder';
      const zipBuffer = await zipFolderInMemory(folderPath);

      const res = await fetch(`${BASE_URL}/api/scan`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/zip',
          'X-VeriTask-Project': projectName,
          'X-VeriTask-Type': 'Local Folder (MCP)',
        },
        body: zipBuffer,
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.run) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `VeriTask API error (${res.status}): ${data.error || 'Scan failed.'}`,
            },
          ],
        };
      }

      return {
        content: [{ type: 'text', text: formatRunForAgent(data.run) }],
      };
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `Folder scan failed: ${err instanceof Error ? err.message : String(err)}`,
          },
        ],
      };
    }
  }
);

server.registerTool(
  'veritask_get_run',
  {
    title: 'Get Verification Run Report',
    description: 'Fetch a verification run report by run_id from the VeriTask API.',
    inputSchema: {
      run_id: z.string().min(1).describe('Verification run ID.'),
    },
  },
  async (args) => {
    try {
      const apiKey = requireApiKey();
      const res = await fetch(`${BASE_URL}/api/runs/${encodeURIComponent(args.run_id)}`, {
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.run) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `VeriTask API error (${res.status}): ${data.error || 'Run not found.'}`,
            },
          ],
        };
      }
      return {
        content: [{ type: 'text', text: formatRunForAgent(data.run) }],
      };
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `Failed to fetch run: ${err instanceof Error ? err.message : String(err)}`,
          },
        ],
      };
    }
  }
);

server.registerTool(
  'veritask_list_runs',
  {
    title: 'List Recent Verification Runs',
    description: 'List recent verification runs for the authenticated VeriTask account.',
    inputSchema: {
      limit: z
        .number()
        .int()
        .min(1)
        .max(50)
        .optional()
        .describe('Maximum number of runs to return (default 10, max 50).'),
    },
  },
  async (args) => {
    try {
      const apiKey = requireApiKey();
      const limit = Math.min(50, Math.max(1, args.limit ?? 10));
      const res = await fetch(`${BASE_URL}/api/runs`, {
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !Array.isArray(data.runs)) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `VeriTask API error (${res.status}): ${data.error || 'Could not list runs.'}`,
            },
          ],
        };
      }
      const compact = data.runs.slice(0, limit).map((r) => ({
        run_id: r.id,
        project_id: r.projectId,
        project_name: r.projectName,
        project_version: r.projectVersion,
        created_at: r.createdAt,
        readiness_score: r.readinessScore,
        decision: r.decision,
        severity_counts: {
          critical: r.criticalCount,
          high: r.highCount,
          medium: r.mediumCount,
          low: r.lowCount,
        },
        files_scanned: r.filesScanned,
      }));
      return {
        content: [
          {
            type: 'text',
            text: `Found ${compact.length} recent verification run(s).\n\n${JSON.stringify(compact, null, 2)}`,
          },
        ],
      };
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `Failed to list runs: ${err instanceof Error ? err.message : String(err)}`,
          },
        ],
      };
    }
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  process.stderr.write(`veritask-mcp fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
