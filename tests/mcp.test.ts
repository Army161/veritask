import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import JSZip from 'jszip';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { SAMPLE_FIXTURE_V1 } from '../src/lib/fixtures';
import { createApiKeyForUser, createUser, getUserByEmail, revokeApiKeyForUser } from '../src/lib/store';
import { hashPassword } from '../src/lib/auth';

const BASE_URL = process.env.VERITASK_URL || 'http://127.0.0.1:8766';

async function rpc(method: string, params: Record<string, unknown>, apiKey?: string) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const res = await fetch(`${BASE_URL}/api/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: Math.floor(Math.random() * 100000),
      method,
      params,
    }),
  });
  const text = await res.text();
  let json: unknown = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, headers: res.headers, body: json };
}

async function main() {
  // Ensure a dedicated test user & ephemeral API key
  const testEmail = 'mcp-e2e-tester@veritask.local';
  let user = await getUserByEmail(testEmail);
  if (!user) {
    user = await createUser({
      fullName: 'MCP E2E Tester',
      email: testEmail,
      passwordHash: hashPassword('McpTest#2026!'),
    });
  }
  const { record: keyRecord, plaintextKey } = await createApiKeyForUser(user.id, 'E2E MCP Test Key');

  try {
    // 1. F6: GET /api/health (no auth)
    const healthRes = await fetch(`${BASE_URL}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as { ok: boolean; version: string };
    assert.equal(healthJson.ok, true);
    assert.ok(healthJson.version);
    console.log('PASS F6 GET /api/health ->', JSON.stringify(healthJson));

    // 2. F6: GET /api/scan -> 405 JSON with Allow: POST
    const scanGetRes = await fetch(`${BASE_URL}/api/scan`);
    assert.equal(scanGetRes.status, 405);
    assert.equal(scanGetRes.headers.get('allow'), 'POST');
    const scanGetJson = (await scanGetRes.json()) as { error: string };
    assert.ok(scanGetJson.error);
    console.log('PASS F6 GET /api/scan -> 405 JSON Allow:POST', JSON.stringify(scanGetJson));

    // 3. F6: Unknown /api/* returns 404 JSON (not HTML)
    const notFoundRes = await fetch(`${BASE_URL}/api/does-not-exist-xyz`);
    assert.equal(notFoundRes.status, 404);
    assert.ok((notFoundRes.headers.get('content-type') || '').includes('application/json'));
    const notFoundJson = (await notFoundRes.json()) as { error: string };
    assert.ok(notFoundJson.error);
    console.log('PASS F6 GET /api/does-not-exist-xyz -> 404 JSON', JSON.stringify(notFoundJson));

    // 4. F4: Signup anti-enumeration on existing email
    const dupSignup = await fetch(`${BASE_URL}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Duplicate Check',
        email: testEmail,
        password: 'AnotherPassword#2026',
        agreedToTerms: true,
      }),
    });
    assert.equal(dupSignup.status, 200);
    const dupBody = (await dupSignup.json()) as { pending?: boolean; message?: string; error?: string };
    assert.equal(dupBody.pending, true);
    assert.ok(dupBody.message && !dupBody.message.toLowerCase().includes('already exists'));
    console.log('PASS F4 Signup anti-enumeration ->', JSON.stringify(dupBody));

    // 5. F1: /api/mcp rejects missing and bad keys with 401 JSON
    const noAuth = await rpc('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'test', version: '1.0' },
    });
    assert.equal(noAuth.status, 401);
    const badAuth = await rpc(
      'initialize',
      {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'test', version: '1.0' },
      },
      'vt_local_invalid_key_000'
    );
    assert.equal(badAuth.status, 401);
    console.log('PASS F1 /api/mcp 401 on missing & bad key');

    // 6. F1: /api/mcp JSON-RPC initialize
    const initRes = await rpc(
      'initialize',
      {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'veritask-e2e', version: '1.0.0' },
      },
      plaintextKey
    );
    assert.equal(initRes.status, 200);
    console.log(
      'PASS F1 POST /api/mcp initialize ->',
      JSON.stringify(initRes.body).slice(0, 220)
    );

    // 7. F1: /api/mcp tools/list
    const listToolsRes = await rpc('tools/list', {}, plaintextKey);
    assert.equal(listToolsRes.status, 200);
    const toolsPayload = listToolsRes.body as { result: { tools: { name: string }[] } };
    const toolNames = toolsPayload.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('veritask_scan'));
    assert.ok(toolNames.includes('veritask_get_run'));
    assert.ok(toolNames.includes('veritask_list_runs'));
    console.log('PASS F1 POST /api/mcp tools/list ->', JSON.stringify(toolNames));

    // 8. F1: /api/mcp tools/call veritask_scan on Sample Fixture V1
    const scanRes = await rpc(
      'tools/call',
      {
        name: 'veritask_scan',
        arguments: {
          project_name: 'MCP Sample Fixture V1',
          files: SAMPLE_FIXTURE_V1.files.map((f) => ({
            path: f.path,
            content: typeof f.content === 'string' ? f.content : f.content.toString('utf-8'),
          })),
          spec: SAMPLE_FIXTURE_V1.specText,
        },
      },
      plaintextKey
    );
    assert.equal(scanRes.status, 200);
    const scanBody = scanRes.body as {
      result: { isError?: boolean; content: { type: string; text: string }[] };
    };
    assert.ok(!scanBody.result.isError);
    const scanText = scanBody.result.content[0].text;
    const jsonStart = scanText.indexOf('{');
    const parsed = JSON.parse(scanText.slice(jsonStart)) as {
      run_id: string;
      readiness_score: number;
      decision: string;
      severity_counts: { critical: number; high: number; medium: number; low: number };
      findings: { rule: string }[];
    };
    assert.equal(parsed.readiness_score, 74);
    assert.equal(parsed.decision, 'deployment_not_recommended');
    assert.equal(parsed.severity_counts.critical, 1);
    assert.equal(parsed.severity_counts.high, 2);
    assert.equal(parsed.severity_counts.medium, 4);
    assert.equal(parsed.severity_counts.low, 1);
    console.log(
      'PASS F1 POST /api/mcp veritask_scan (V1 fixture) ->',
      JSON.stringify({
        run_id: parsed.run_id,
        readiness_score: parsed.readiness_score,
        decision: parsed.decision,
        severity_counts: parsed.severity_counts,
      })
    );

    // 9. F1: /api/mcp tools/call veritask_get_run & veritask_list_runs
    const getRunRes = await rpc(
      'tools/call',
      { name: 'veritask_get_run', arguments: { run_id: parsed.run_id } },
      plaintextKey
    );
    assert.equal(getRunRes.status, 200);
    assert.ok((getRunRes.body as { result: { content: { text: string }[] } }).result.content[0].text.includes(parsed.run_id));

    const listRunsRes = await rpc(
      'tools/call',
      { name: 'veritask_list_runs', arguments: { limit: 5 } },
      plaintextKey
    );
    assert.equal(listRunsRes.status, 200);
    assert.ok((listRunsRes.body as { result: { content: { text: string }[] } }).result.content[0].text.includes(parsed.run_id));
    console.log('PASS F1 POST /api/mcp veritask_get_run & veritask_list_runs');

    // 10. F1: Path traversal ZIP rejected via veritask_scan zip_base64
    const badZip = new JSZip();
    badZip.file('../escape.py', 'x = 1');
    const badBuf = await badZip.generateAsync({ type: 'nodebuffer' });
    const badZipRes = await rpc(
      'tools/call',
      {
        name: 'veritask_scan',
        arguments: {
          project_name: 'Bad ZIP Test',
          zip_base64: badBuf.toString('base64'),
        },
      },
      plaintextKey
    );
    const badZipBody = badZipRes.body as { result: { isError?: boolean; content: { text: string }[] } };
    assert.equal(badZipBody.result.isError, true);
    assert.match(badZipBody.result.content[0].text, /traversal|unsafe/i);
    console.log('PASS F1 /api/mcp rejects path-traversal zip_base64');

    // 11. F1: Local stdio bridge (packages/veritask-mcp/index.mjs) scans a real folder on disk
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veritask-stdio-'));
    try {
      for (const f of SAMPLE_FIXTURE_V1.files) {
        const dest = path.join(tmpDir, f.path);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, f.content);
      }
      // Also plant a .env file to prove the stdio bridge skips .env* files!
      fs.writeFileSync(path.join(tmpDir, '.env'), 'SUPER_SECRET=sk_live_should_never_be_uploaded_1234567890');

      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [path.resolve('packages/veritask-mcp/index.mjs')],
        env: {
          ...process.env,
          VERITASK_API_KEY: plaintextKey,
          VERITASK_URL: BASE_URL,
        },
      });
      const client = new Client({ name: 'stdio-e2e', version: '1.0.0' });
      await client.connect(transport);
      const stdioTools = await client.listTools();
      const stdioNames = stdioTools.tools.map((t) => t.name);
      assert.ok(stdioNames.includes('veritask_scan_folder'));
      assert.ok(stdioNames.includes('veritask_get_run'));
      assert.ok(stdioNames.includes('veritask_list_runs'));

      const folderResult = await client.callTool({
        name: 'veritask_scan_folder',
        arguments: { path: tmpDir, project_name: 'Stdio Folder Fixture' },
      });
      const contentArr = folderResult.content as { type: string; text: string }[];
      const folderText = contentArr[0].text;
      const folderParsed = JSON.parse(folderText.slice(folderText.indexOf('{'))) as {
        readiness_score: number;
        decision: string;
        findings: { rule: string }[];
      };
      assert.equal(folderParsed.readiness_score, 74);
      assert.equal(folderParsed.decision, 'deployment_not_recommended');
      assert.equal(
        folderParsed.findings.some((f) => f.rule === 'env-file-committed'),
        false,
        '.env must be skipped by stdio bridge'
      );
      await client.close();
      console.log('PASS F1 stdio bridge veritask_scan_folder (74%, .env skipped)');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    console.log('\nAll VeriTask MCP & API hardening E2E tests passed!');
  } finally {
    await revokeApiKeyForUser(user.id, keyRecord.id);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
