import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  MAX_UPLOAD,
  scanGitHubRepo,
  scanLiveUrl,
  scanVirtualFiles,
  scanZipBuffer,
} from './scanner';
import {
  getRunForUser,
  listRunsForUser,
  saveRun,
  upsertProjectForUser,
} from './store';
import { ALL_AGENTS, type AgentName, type User, type VerificationRun } from './types';

function formatRunForAgent(run: VerificationRun) {
  const findings = run.findings.map((f) => ({
    id: f.id,
    rule: f.rule,
    severity: f.severity,
    agent: f.agent,
    path: f.path,
    line: f.line,
    title: f.title,
    problem: f.problem,
    correction_prompt: f.prompt,
  }));

  const structured = {
    run_id: run.id,
    project_id: run.projectId,
    project_name: run.projectName,
    input_method: run.inputMethod,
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
    target_metadata: run.targetMetadata,
    findings,
    archive_sha256: run.archiveSha256,
    receipt_commitment: run.receipt.evidenceCommitment,
    limitations: run.limitations,
  };

  const summary = [
    `VeriTask Verification Result — ${run.projectName} (run_id: ${run.id})`,
    `Readiness: ${run.readinessScore}% | Decision: ${run.decision} | Mode: ${run.inputMethod}`,
    `Severity counts: ${run.criticalCount} critical, ${run.highCount} high, ${run.mediumCount} medium, ${run.lowCount} low (${run.checksPassed}/${run.checksTotal} checks passed)`,
    '',
    JSON.stringify(structured, null, 2),
  ].join('\n');

  return { summary, structured };
}

export function createVeriTaskMcpServer(user: User): McpServer {
  const server = new McpServer({
    name: 'veritask-ai',
    version: '2.0.0',
  });

  server.registerTool(
    'veritask_scan',
    {
      title: 'Run VeriTask 12-Agent Code Verification',
      description:
        'Run bounded read-only 12-agent verification on a project archive (zip_base64) or list of source files (files). Never executes code or writes to disk. Returns readiness score, deployment decision, severity counts, redacted findings, AI correction prompts, and run_id.',
      inputSchema: {
        project_name: z.string().min(1).max(100).describe('Name of the project being verified.'),
        zip_base64: z
          .string()
          .optional()
          .describe('Base64-encoded ZIP archive (maximum 12 MiB decoded). Provide zip_base64 or files.'),
        files: z
          .array(z.object({ path: z.string().min(1).max(400), content: z.string() }))
          .max(1500)
          .optional()
          .describe('Array of { path, content } source files (maximum 1,500 files).'),
        scope: z
          .array(z.string())
          .optional()
          .describe(`Optional VeriTask agents to run: ${ALL_AGENTS.join(', ')}. Defaults to all 12.`),
        spec: z.string().optional().describe('Optional project specification text checked by VeriSpec.'),
      },
    },
    async (args) => {
      try {
        if (user.verificationsUsed >= user.monthlyLimit) {
          return {
            isError: true,
            content: [{ type: 'text' as const, text: `Monthly verification quota reached (${user.verificationsUsed}/${user.monthlyLimit}).` }],
          };
        }

        const hasZip = Boolean(args.zip_base64 && args.zip_base64.trim().length > 0);
        const hasFiles = Array.isArray(args.files) && args.files.length > 0;
        if (!hasZip && !hasFiles) {
          return {
            isError: true,
            content: [{ type: 'text' as const, text: 'Provide either zip_base64 or a non-empty files array.' }],
          };
        }

        const validScope: AgentName[] | undefined = Array.isArray(args.scope)
          ? args.scope.filter((s): s is AgentName => (ALL_AGENTS as string[]).includes(s))
          : undefined;

        const project = await upsertProjectForUser(user.id, args.project_name, 'MCP Project');
        let run: VerificationRun;

        if (hasZip && args.zip_base64) {
          const decoded = Buffer.from(args.zip_base64, 'base64');
          if (decoded.length === 0 || decoded.length > MAX_UPLOAD) {
            throw new Error('Decoded ZIP must be between 1 byte and 12 MiB.');
          }
          run = await scanZipBuffer(decoded, {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: project.type,
            inputMethod: 'mcp',
            selectedScope: validScope && validScope.length > 0 ? validScope : ALL_AGENTS,
            specText: args.spec,
          });
        } else {
          run = await scanVirtualFiles(args.files || [], {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: project.type,
            inputMethod: 'mcp',
            selectedScope: validScope && validScope.length > 0 ? validScope : ALL_AGENTS,
            specText: args.spec,
          });
        }

        await saveRun(run);
        return { content: [{ type: 'text' as const, text: formatRunForAgent(run).summary }] };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text' as const, text: `Scan error: ${err instanceof Error ? err.message : 'Verification failed.'}` }],
        };
      }
    }
  );

  server.registerTool(
    'veritask_scan_url',
    {
      title: 'Verify a Live Website URL',
      description:
        'Probe a publicly reachable website or preview URL with SSRF protection. Checks HTTPS, security headers, exposed dotfiles, live routes, DOM WCAG accessibility, TTFB latency, and SEO/deployment readiness.',
      inputSchema: {
        url: z.string().min(4).describe('Public website URL (e.g. https://example.com).'),
        project_name: z.string().max(100).optional().describe('Optional project name.'),
        crawl_links: z.boolean().optional().describe('Crawl up to 6 discovered internal links (default true).'),
        spec: z.string().optional().describe('Optional requirements checklist verified against rendered page.'),
      },
    },
    async (args) => {
      try {
        const name = args.project_name?.trim() || args.url.replace(/^https?:\/\//, '').split('/')[0];
        const project = await upsertProjectForUser(user.id, name, 'Live Website');
        const run = await scanLiveUrl(
          { url: args.url, crawlLinks: args.crawl_links ?? true, probeSensitive: false },
          {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: 'Live Website',
            specText: args.spec,
          }
        );
        await saveRun(run);
        return { content: [{ type: 'text' as const, text: formatRunForAgent(run).summary }] };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text' as const, text: `URL scan error: ${err instanceof Error ? err.message : 'Failed.'}` }],
        };
      }
    }
  );

  server.registerTool(
    'veritask_scan_github',
    {
      title: 'Verify a GitHub Repository',
      description:
        'Download a public GitHub repository archive in memory and run the full 12-agent VeriTask verification suite.',
      inputSchema: {
        repo: z.string().min(3).describe('GitHub repository slug or URL (e.g. owner/repo).'),
        branch: z.string().optional().describe('Optional branch name (defaults to default branch).'),
        project_name: z.string().max(100).optional().describe('Optional project name.'),
      },
    },
    async (args) => {
      try {
        const name = args.project_name?.trim() || args.repo;
        const project = await upsertProjectForUser(user.id, name, 'GitHub Repository');
        const run = await scanGitHubRepo(
          { repoInput: args.repo, branch: args.branch },
          {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: 'GitHub Repository',
          }
        );
        await saveRun(run);
        return { content: [{ type: 'text' as const, text: formatRunForAgent(run).summary }] };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text' as const, text: `GitHub scan error: ${err instanceof Error ? err.message : 'Failed.'}` }],
        };
      }
    }
  );

  server.registerTool(
    'veritask_get_run',
    {
      title: 'Get Verification Run Report',
      description: 'Retrieve the full verification report for a specific run_id belonging to the authenticated user.',
      inputSchema: {
        run_id: z.string().min(1).describe('The verification run ID to fetch.'),
      },
    },
    async (args) => {
      const run = await getRunForUser(user.id, args.run_id);
      if (!run) {
        return {
          isError: true,
          content: [{ type: 'text' as const, text: `Verification run "${args.run_id}" not found for this account.` }],
        };
      }
      return { content: [{ type: 'text' as const, text: formatRunForAgent(run).summary }] };
    }
  );

  server.registerTool(
    'veritask_list_runs',
    {
      title: 'List Recent Verification Runs',
      description: 'List recent VeriTask verification runs for the authenticated user.',
      inputSchema: {
        limit: z.number().int().min(1).max(50).optional().describe('Maximum number of runs (default 10, max 50).'),
      },
    },
    async (args) => {
      const limit = Math.min(50, Math.max(1, args.limit ?? 10));
      const runs = (await listRunsForUser(user.id)).slice(0, limit);
      const compact = runs.map((r) => ({
        run_id: r.id,
        project_id: r.projectId,
        project_name: r.projectName,
        input_method: r.inputMethod,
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
            type: 'text' as const,
            text: `Found ${compact.length} recent verification run(s).\n\n${JSON.stringify(compact, null, 2)}`,
          },
        ],
      };
    }
  );

  return server;
}
