import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { compareRuns, scanVirtualFiles, scanZipBuffer } from '../src/lib/scanner';
import { SAMPLE_FIXTURE_V1, SAMPLE_FIXTURE_V2 } from '../src/lib/fixtures';

async function makeZip(entries: [string, string | Buffer][]): Promise<Buffer> {
  const zip = new JSZip();
  for (const [name, content] of entries) {
    zip.file(name, content);
  }
  return zip.generateAsync({ type: 'nodebuffer' });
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

  await test('detects missing SQL RLS and unverified webhooks, and compares V1 vs V2 fixtures', async () => {
    const v1 = await scanVirtualFiles(SAMPLE_FIXTURE_V1.files, {
      ...baseOpts,
      inputMethod: 'fixture',
      projectVersion: SAMPLE_FIXTURE_V1.projectVersion,
      specText: SAMPLE_FIXTURE_V1.specText,
    });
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
    assert.ok(v2.readinessScore > v1.readinessScore);

    const diff = compareRuns(v1, v2);
    assert.equal(diff.resolvedFindings.length, v1.findings.length);
    assert.equal(diff.newFindings.length, 0);
    assert.ok(v2.receipt.evidenceCommitment.startsWith('0x'));
    assert.equal(
      v2.agents.find((a) => a.name === 'VeriFunction')?.status,
      'not_run'
    );
  });

  console.log(`\nAll ${passed} VeriTask V1 scanner tests passed.`);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
