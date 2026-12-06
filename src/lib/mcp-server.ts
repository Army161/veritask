import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { MAX_UPLOAD, scanVirtualFiles, scanZipBuffer } from './scanner';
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
    findings,
    archive_sha256: run.archiveSha256,
    receipt_commitment: run.receipt.evidenceCommitment,
    limitations: run.limitations,
  };

  const summary = [
    `VeriTask Verification Result — ${run.projectName} (run_id: ${run.id})`,
    `Readiness: ${run.readinessScore}% | Decision: ${run.decision}`,
    `Severity counts: ${run.criticalCount} critical, ${run.highCount} high, ${run.mediumCount} medium, ${run.lowCount} low (${run.checksPassed}/${run.checksTotal} checks passed across ${run.filesScanned} files)`,
    '',
    JSON.stringify(structured, null, 2),
  ].join('\n');

  return { summary, structured };
}

export function createVeriTaskMcpServer(user: User): McpServer {
  const server = new McpServer({
    name: 'veritask-ai',
    version: '1.0.0',
  });

  server.registerTool(
    'veritask_scan',
    {
      title: 'Run VeriTask Static Verification',
      description:
        'Run bounded read-only static verification on a project archive (zip_base64) or list of source files (files). Never executes code or writes to disk. Returns readiness score, deployment decision, severity counts, redacted findings, AI correction prompts, and run_id.',
      inputSchema: {
        project_name: z
          .string()
          .min(1)
          .max(100)
          .describe('Name of the project being verified.'),
        zip_base64: z
          .string()
          .optional()
          .describe(
            'Base64-encoded ZIP archive of the project (maximum 12 MiB decoded). Provide either zip_base64 or files.'
          ),
        files: z
          .array(
            z.object({
              path: z.string().min(1).max(400),
              content: z.string(),
            })
          )
          .max(1500)
          .optional()
          .describe(
            'Array of { path, content } source files to verify (maximum 1,500 files). Provide either files or zip_base64.'
          ),
        scope: z
          .array(z.string())
          .optional()
          .describe(
            `Optional list of VeriTask modules to run. Available: ${ALL_AGENTS.join(', ')}. Defaults to all.`
          ),
        spec: z
          .string()
          .optional()
          .describe(
            'Optional project specification or requirements text checked by VeriSpec.'
          ),
      },
    },
    async (args) => {
      try {
        if (user.verificationsUsed >= user.monthlyLimit) {
          return {
            isError: true,
            content: [
              {
                type: 'text' as const,
                text: `Monthly verification quota reached (${user.verificationsUsed}/${user.monthlyLimit}).`,
              },
            ],
          };
        }

        const hasZip = Boolean(args.zip_base64 && args.zip_base64.trim().length > 0);
        const hasFiles = Array.isArray(args.files) && args.files.length > 0;
        if (!hasZip && !hasFiles) {
          return {
            isError: true,
            content: [
              {
                type: 'text' as const,
                text: 'Provide either zip_base64 or a non-empty files array.',
              },
            ],
          };
        }

        const validScope: AgentName[] | undefined = Array.isArray(args.scope)
          ? args.scope.filter((s): s is AgentName =>
              (ALL_AGENTS as string[]).includes(s)
            )
          : undefined;

        const project = upsertProjectForUser(user.id, args.project_name, 'MCP Project');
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
            inputMethod: 'zip',
            selectedScope: validScope && validScope.length > 0 ? validScope : ALL_AGENTS,
            specText: args.spec,
          });
        } else {
          run = await scanVirtualFiles(args.files || [], {
            userId: user.id,
            projectId: project.id,
            projectName: project.name,
            projectType: project.type,
            inputMethod: 'paste',
            selectedScope: validScope && validScope.length > 0 ? validScope : ALL_AGENTS,
            specText: args.spec,
          });
        }

        saveRun(run);
        const { summary } = formatRunForAgent(run);
        return {
          content: [{ type: 'text' as const, text: summary }],
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Verification failed.';
        return {
          isError: true,
          content: [{ type: 'text' as const, text: `Scan error: ${message}` }],
        };
      }
    }
  );

  server.registerTool(
    'veritask_get_run',
    {
      title: 'Get Verification Run Report',
      description:
        'Retrieve the full verification report for a specific run_id belonging to the authenticated user.',
      inputSchema: {
        run_id: z.string().min(1).describe('The verification run ID to fetch.'),
      },
    },
    async (args) => {
      const run = getRunForUser(user.id, args.run_id);
      if (!run) {
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `Verification run "${args.run_id}" not found for this account.`,
            },
          ],
        };
      }
      const { summary } = formatRunForAgent(run);
      return {
        content: [{ type: 'text' as const, text: summary }],
      };
    }
  );

  server.registerTool(
    'veritask_list_runs',
    {
      title: 'List Recent Verification Runs',
      description:
        'List recent VeriTask verification runs for the authenticated user.',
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
      const limit = Math.min(50, Math.max(1, args.limit ?? 10));
      const runs = listRunsForUser(user.id).slice(0, limit);
      const compact = runs.map((r) => ({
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
      const header = `Found ${compact.length} recent verification run(s).`;
      return {
        content: [
          {
            type: 'text' as const,
            text: `${header}\n\n${JSON.stringify(compact, null, 2)}`,
          },
        ],
      };
    }
  );

  return server;
}
