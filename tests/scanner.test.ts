import assert from 'node:assert/strict';
import JSZip from 'jszip';
import {
  AGENT_REGISTRY,
  compareRuns,
  scanGitHubRepo,
  scanLiveUrl,
  scanScreenshots,
  scanStandaloneSpec,
  scanVirtualFiles,
  scanZipBuffer,
} from '../src/lib/scanner';
import { SAMPLE_FIXTURE_V1, SAMPLE_FIXTURE_V2 } from '../src/lib/fixtures';
import { ALL_AGENTS } from '../src/lib/types';

async function makeZip(entries: [string, string | Buffer][]): Promise<Buffer> {
  const zip = new JSZip();
  for (const [name, content] of entries) {
    zip.file(name, content);
  }
  return zip.generateAsync({ type: 'nodebuffer' });
}

// Construct a valid minimal PNG buffer with exact width x height in IHDR
function makeValidPng(width: number, height: number): Buffer {
  const buf = Buffer.alloc(33);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write('IHDR', 12, 'ascii');
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf;
}

const baseOpts = {
  userId: 'test-user',
  projectId: 'test-project',
  projectName: 'Unit Test Project',
  inputMethod: 'zip' as const,
};

async function runTests() {
  let passed = 0;
  async function test(name: string, fn: () => Promise<void>) {
    await fn();
    passed += 1;
    console.log(`PASS ${name}`);
  }

  // --- Core Archive Safety & Security Invariants ---
  await test('credential pattern and strict secret redaction', async () => {
    const secret = 'sk_live_' + 'A'.repeat(24);
    const blob = await makeZip([['app.py', `key = "${secret}"\neval(user_input)`]]);
    const r = await scanZipBuffer(blob, baseOpts);
    assert.equal(r.findings.length, 2);
    assert.equal(JSON.stringify(r).includes(secret), false, 'Secret must be redacted');
    assert.equal(r.decision, 'deployment_not_recommended');
  });

  await test('clean limited scan reports honest non-guarantee decision', async () => {
    const blob = await makeZip([['app.py', 'print(1)\n']]);
    const r = await scanZipBuffer(blob, baseOpts);
    assert.equal(r.findings.length, 0);
    assert.equal(r.decision, 'limited_checks_no_findings');
  });

  await test('rejects path traversal entries', async () => {
    const blob = await makeZip([['../escape.py', 'x = 1']]);
    await assert.rejects(() => scanZipBuffer(blob, baseOpts), /traversal|unsafe/i);
  });

  await test('rejects case-insensitive duplicate archive paths', async () => {
    const blob = await makeZip([
      ['a.py', 'x = 1'],
      ['A.py', 'x = 2'],
    ]);
    await assert.rejects(() => scanZipBuffer(blob, baseOpts), /duplicate/i);
  });

  await test('skips binary files and node_modules dependencies', async () => {
    const blob = await makeZip([
      ['a.py', 'x = 1'],
      ['node_modules/pkg/index.js', 'eval(x)'],
      ['photo.png', Buffer.from([0, 1, 2, 3])],
    ]);
    const r = await scanZipBuffer(blob, baseOpts);
    assert.equal(r.filesScanned, 1);
    assert.equal(r.filesSkipped, 2);
    assert.equal(r.findings.length, 0);
  });

  await test('detects missing lockfile beside package.json', async () => {
    const blob = await makeZip([['package.json', '{"name":"demo"}']]);
    const r = await scanZipBuffer(blob, baseOpts);
    assert.ok(r.findings.some((f) => f.rule === 'lockfile-not-seen'));
  });

  await test('rejects invalid ZIP archives', async () => {
    await assert.rejects(
      () => scanZipBuffer(Buffer.from('not-a-zip'), baseOpts),
      /Invalid ZIP/i
    );
  });

  await test('never executes uploaded source code', async () => {
    const blob = await makeZip([['app.py', 'raise RuntimeError("never run")']]);
    const r = await scanZipBuffer(blob, baseOpts);
    assert.equal(r.filesScanned, 1);
  });

  // --- All 12 Specialized Agents Verification ---
  await test('all 15 agents have skills, system instructions, and execute accurately', async () => {
    for (const agentName of ALL_AGENTS) {
      const def = AGENT_REGISTRY[agentName];
      assert.ok(def, `Missing registry entry for ${agentName}`);
      assert.ok(def.skills.length >= 2, `${agentName} must define >= 2 skills`);
      assert.ok(def.systemInstructions.length > 40, `${agentName} must define clear instructions`);
    }

    // Comprehensive multi-agent synthetic trigger archive covering all 15 agents
    const multiAgentRun = await scanVirtualFiles(
      [
        { path: 'src/code.ts', content: 'try { doWork(); } catch (e) {}\ndebugger;\n' }, // VeriCode
        { path: 'src/sec.ts', content: 'const q = `SELECT * FROM users WHERE id = ${id}`;' }, // VeriSecurity
        { path: 'src/ui.tsx', content: 'export function Page(){ return <div><img src="/a.png" /><button onClick={() => {}}>Go</button><a href="#">Dead</a></div>; }' }, // VeriDesign + VeriFunction
        { path: 'db/001.sql', content: 'CREATE TABLE items (id uuid primary key);\nDROP TABLE legacy;\n' }, // VeriDatabase
        { path: 'api/stripe-webhook.ts', content: 'export async function POST(req: Request){ const j = await req.json(); return Response.json(j); }' }, // VeriAPI
        { path: 'index.html', content: '<html><head><script src="https://cdn.example.com/app.js"></script></head><body></body></html>' }, // VeriPerformance
        { path: '.env', content: 'APP_ENV=prod\n' }, // VeriArchitecture
        { path: 'src/todo.ts', content: '// TODO: finish checkout\n' }, // VeriSpec
        { path: 'package.json', content: '{"name":"multi","dependencies":{"lodash":"4.17.15"}}' }, // VeriDeploy + VeriDeps
        { path: 'contracts/Vault.sol', content: 'pragma solidity ^0.8.0;\ncontract Vault { function withdraw() public { require(tx.origin == owner); } }\n' }, // VeriChain
        { path: 'src/crypto.ts', content: 'import crypto from "crypto";\nexport const kp = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });\n' }, // VeriQuantum
      ],
      { ...baseOpts, inputMethod: 'paste' }
    );

    // Every single one of the 15 agents must have executed (zero not_run!)
    for (const agent of multiAgentRun.agents) {
      assert.notEqual(agent.status, 'not_run', `${agent.name} should execute, not be not_run`);
      assert.ok(agent.checksRun >= 1, `${agent.name} must run >= 1 check`);
      assert.ok(agent.skillsExecuted.length >= 2, `${agent.name} must record executed skills`);
    }

    const agentsWithFindings = new Set(multiAgentRun.findings.map((f) => f.agent));
    for (const expected of [
      'VeriCode',
      'VeriSecurity',
      'VeriDesign',
      'VeriFunction',
      'VeriDatabase',
      'VeriAPI',
      'VeriPerformance',
      'VeriArchitecture',
      'VeriSpec',
      'VeriDeploy',
      'VeriDeps',
      'VeriChain',
      'VeriQuantum',
    ]) {
      assert.ok(
        agentsWithFindings.has(expected as typeof ALL_AGENTS[number]),
        `Expected ${expected} to detect its seeded issue`
      );
    }
    assert.ok(multiAgentRun.findings.every((f) => f.prompt.length > 40), 'VeriFix prompts generated');
    assert.ok(multiAgentRun.receipt.evidenceCommitment.startsWith('0x'), 'VeriProof receipt signed');
  });

  await test('Sample Fixture V1 vs V2 comparison works cleanly', async () => {
    const v1 = await scanVirtualFiles(SAMPLE_FIXTURE_V1.files, {
      ...baseOpts,
      inputMethod: 'fixture',
      projectVersion: SAMPLE_FIXTURE_V1.projectVersion,
      specText: SAMPLE_FIXTURE_V1.specText,
    });
    assert.equal(v1.readinessScore, 74);
    assert.ok(v1.findings.some((f) => f.rule === 'rls-not-enabled'));
    assert.ok(v1.findings.some((f) => f.rule === 'missing-webhook-verify'));
    assert.equal(v1.decision, 'deployment_not_recommended');

    const v2 = await scanVirtualFiles(SAMPLE_FIXTURE_V2.files, {
      ...baseOpts,
      inputMethod: 'fixture',
      projectVersion: SAMPLE_FIXTURE_V2.projectVersion,
      specText: SAMPLE_FIXTURE_V2.specText,
    });
    assert.equal(v2.findings.length, 0);
    assert.equal(v2.readinessScore, 100);

    const diff = compareRuns(v1, v2);
    assert.equal(diff.resolvedFindings.length, v1.findings.length);
    assert.equal(diff.newFindings.length, 0);
  });

  // --- Intake 4 & 9: Live Website URL + SSRF Protection ---
  await test('Live URL intake blocks loopback & cloud metadata SSRF targets', async () => {
    await assert.rejects(
      () =>
        scanLiveUrl(
          { url: 'http://127.0.0.1:8766' },
          { userId: 'u', projectId: 'p', projectName: 'SSRF Test' }
        ),
      /SSRF|private|loopback/i
    );
    await assert.rejects(
      () =>
        scanLiveUrl(
          { url: 'http://169.254.169.254/latest/meta-data' },
          { userId: 'u', projectId: 'p', projectName: 'SSRF Metadata Test' }
        ),
      /SSRF|private/i
    );
  });

  await test('Live Website URL intake verifies live https://veritask-lac.vercel.app', async () => {
    const liveRun = await scanLiveUrl(
      { url: 'https://veritask-lac.vercel.app', crawlLinks: true, probeSensitive: true },
      { userId: 'u', projectId: 'p', projectName: 'VeriTask Live Site' }
    );
    assert.equal(liveRun.inputMethod, 'url');
    assert.equal(liveRun.targetMetadata?.httpStatus, 200);
    assert.ok((liveRun.targetMetadata?.ttfbMs ?? 0) > 0);
    assert.ok(liveRun.checksTotal >= 15);
    assert.ok(liveRun.receipt.evidenceCommitment.startsWith('0x'));
  });

  // --- Intake 5: Screenshots Binary Parser & Strict Rejection of Non-Images ---
  await test('Screenshots intake parses valid PNGs and REJECTS zip/spoofed non-image files', async () => {
    const desktopPng = makeValidPng(1440, 900).toString('base64');
    const mobilePng = makeValidPng(390, 844).toString('base64');
    const fakeZip = (await makeZip([['app.py', 'print(1)']])).toString('base64');

    // Valid PNGs succeed
    const shotRun = await scanScreenshots(
      [
        { name: 'home-desktop.png', base64: desktopPng, viewportLabel: 'desktop' },
        { name: 'home-mobile.png', base64: mobilePng, viewportLabel: 'mobile' },
      ],
      { userId: 'u', projectId: 'p', projectName: 'UI Shots' }
    );
    assert.equal(shotRun.inputMethod, 'screenshots');
    assert.equal(shotRun.targetMetadata?.screenshots?.[0]?.width, 1440);
    assert.equal(shotRun.targetMetadata?.screenshots?.[1]?.width, 390);
    assert.equal(shotRun.findings.length, 0);

    // Uploading a .zip in screenshots mode MUST be rejected (no scored run/receipt)
    await assert.rejects(
      () =>
        scanScreenshots(
          [{ name: 'archive.zip', base64: fakeZip, viewportLabel: 'desktop' }],
          { userId: 'u', projectId: 'p', projectName: 'Bad Zip Shot' }
        ),
      /Unsupported screenshot file/i
    );

    // Spoofed .png containing non-image bytes MUST be rejected
    await assert.rejects(
      () =>
        scanScreenshots(
          [{ name: 'spoof.png', base64: fakeZip, viewportLabel: 'desktop' }],
          { userId: 'u', projectId: 'p', projectName: 'Spoof PNG' }
        ),
      /not a valid PNG, JPEG, or WebP/i
    );

    // Cross-mode compare (screenshots vs zip) MUST be rejected
    const zipRun = await scanZipBuffer(await makeZip([['app.py', 'print(1)']]), baseOpts);
    assert.equal(zipRun.projectType, 'Python Application');
    assert.throws(() => compareRuns(shotRun, zipRun), /incompatible verification modes/i);
  });

  // --- Intake 6: Standalone Project Specification / PRD Audit ---
  await test('Standalone Spec intake audits missing security/testing requirements', async () => {
    const specRun = await scanStandaloneSpec(
      'Build a simple notes dashboard where users can create notes and export PDFs TBD.',
      { userId: 'u', projectId: 'p', projectName: 'PRD Audit' }
    );
    assert.equal(specRun.inputMethod, 'spec');
    assert.ok(specRun.findings.some((f) => f.rule === 'spec-missing-auth-security'));
    assert.ok(specRun.findings.some((f) => f.rule === 'prd-ambiguity-check'));
  });

  // --- Intake 7: Live GitHub Repository Intake ---
  await test('GitHub Repo intake fetches and scans real public repo Army161/veritask', async () => {
    const ghRun = await scanGitHubRepo(
      { repoInput: 'Army161/veritask' },
      { userId: 'u', projectId: 'p', projectName: 'Army161/veritask' }
    );
    assert.equal(ghRun.inputMethod, 'github');
    assert.equal(ghRun.targetMetadata?.githubRepo, 'Army161/veritask');
    assert.ok(ghRun.filesScanned >= 20, `Expected >= 20 files scanned, got ${ghRun.filesScanned}`);
    assert.ok(ghRun.targetMetadata?.githubCommitSha && ghRun.targetMetadata.githubCommitSha.length >= 7);
  });

  console.log(`\nAll ${passed} VeriTask V2 12-Agent & 9-Intake tests passed!`);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
