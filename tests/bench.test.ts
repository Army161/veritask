/**
 * VeriTask agent test bench.
 *
 * Zips the committed fixtures (tests/fixtures/bench/{buggy,clean}), runs the real
 * scanner, and scores buggy findings against answer-key.json. The buggy tree stores
 * fake keys as placeholders so the repo never holds a real-looking secret; they are
 * substituted here at scan time. hero.png is generated here (not committed) so the
 * repo stays small. Re-run after every agent change: a dropped catch or a new
 * false positive on the clean twin is a regression.
 */
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import JSZip from 'jszip';
import { scanZipBuffer } from '../src/lib/scanner';
import type { Finding } from '../src/lib/types';

const BENCH_DIR = path.join(__dirname, 'fixtures', 'bench');

// Ids that MUST be caught. Adding a fix here turns the bench into its guardrail.
const REQUIRED_CAUGHT = [
  // originally caught (baseline)
  'S01', 'S02', 'S03', 'S04', 'S06', 'S07', 'DB01', 'DB04', 'DB05', 'R01', 'R02',
  'C01', 'C03', 'D04', 'D08', 'F01', 'F02', 'A03', 'P01', 'P02', 'DP01', 'DP02', 'SP04',
  // round 1: security + API
  'S05', 'S10', 'S11', 'S12', 'S14', 'A01', 'A02',
  // round 2: security, code, design, db, perf, arch, spec, function
  'S08', 'S09', 'S13', 'C02', 'C04', 'C05',
  'D01', 'D02', 'D03', 'D05', 'D06', 'D07',
  'DB02', 'DB03', 'P03', 'R03', 'SP01', 'SP02', 'SP03', 'F03', 'F04', 'DP03',
];
const MUST_BE_CRITICAL = ['S04', 'S05', 'S06', 'S07'];

const PLACEHOLDERS: Record<string, string> = {
  __FAKE_AWS__: 'AKIA' + 'IOSFODNN7EXAMPLE',
  __FAKE_AWS_SECRET__: 'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY',
  __FAKE_STRIPE__: 'sk_' + 'live_51HfakeFAKEfakeFAKEfake00000000000000',
  __FAKE_GH__: 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
};

interface PlantedBug {
  id: string;
  agent: string;
  title: string;
  file: string | null;
  line: number | null;
  expected_severity: string;
  match_words: string[];
  scored: boolean;
}

function substitutePlaceholders(text: string): string {
  let out = text;
  for (const [token, value] of Object.entries(PLACEHOLDERS)) {
    out = out.split(token).join(value);
  }
  return out;
}

// Minimal valid PNG: width x height, RGB, seeded pseudo-random rows, zlib level 0.
function makePng(width: number, height: number, seed: number): Buffer {
  let state = seed >>> 0;
  const nextByte = () => {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    return (state >>> 16) & 0xff;
  };
  const raw = Buffer.alloc(height * (1 + width * 3));
  let o = 0;
  for (let y = 0; y < height; y++) {
    raw[o++] = 0; // filter: none
    for (let x = 0; x < width * 3; x++) raw[o++] = nextByte();
  }
  const idat = zlib.deflateSync(raw, { level: 0 });
  const chunk = (type: string, data: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])) >>> 0, 0);
    return Buffer.concat([len, typeBuf, data, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // color type: truecolor RGB
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', idat),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const TEXT_EXT = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.json', '.html', '.css', '.md',
  '.txt', '.sql', '.py', '.env', '.yml', '.yaml', '.toml', '.sh', '.prisma',
]);

function walk(dir: string, base = dir): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walk(full, base));
    else out.push(path.relative(base, full).split(path.sep).join('/'));
  }
  return out;
}

async function zipFixture(variant: 'buggy' | 'clean'): Promise<Buffer> {
  const root = path.join(BENCH_DIR, variant);
  const zip = new JSZip();
  for (const rel of walk(root)) {
    const ext = path.extname(rel).toLowerCase();
    const base = path.basename(rel);
    const isText = TEXT_EXT.has(ext) || base.startsWith('.env') || base === 'Dockerfile';
    if (isText) {
      let text = readFileSync(path.join(root, rel), 'utf8');
      if (variant === 'buggy') text = substitutePlaceholders(text);
      zip.file(rel, text);
    } else {
      zip.file(rel, readFileSync(path.join(root, rel)));
    }
  }
  // .env is intentionally ignored by Git; synthesize fake benchmark-only credentials
  // in memory so a fresh checkout includes the three documented planted cases.
  if (variant === 'buggy' && !zip.file('.env')) {
    zip.file('.env', ['AWS_ACCESS_KEY_ID=AKIA' + 'A'.repeat(16), '# synthetic fixture',
      'STRIPE_SECRET_KEY=sk_live_' + 'B'.repeat(24)].join('\n'));
  }
  // hero.png is generated, not committed.
  zip.file('public/hero.png', variant === 'buggy' ? makePng(1000, 600, 1) : makePng(120, 60, 2));
  return zip.generateAsync({ type: 'nodebuffer' });
}

function normPath(p: string | null): string {
  return (p ?? '').replace(/^\.?\//, '');
}

function hasKeyword(bug: PlantedBug, title: string): boolean {
  const t = title.toLowerCase();
  return bug.match_words.some((w) => t.includes(w.toLowerCase()));
}

interface Candidate {
  rank: number;
  bugIdx: number;
  findingIdx: number;
}

/** Greedy match: each finding counts toward at most one bug; prefer agent+keyword+exact-line. */
function scoreBuggy(bugs: PlantedBug[], findings: Finding[]) {
  const candidates: Candidate[] = [];
  bugs.forEach((bug, bugIdx) => {
    findings.forEach((f, findingIdx) => {
      if (bug.file && normPath(f.path) !== normPath(bug.file)) return;
      const sameAgent = f.agent.toLowerCase() === bug.agent.toLowerCase();
      const kw = hasKeyword(bug, f.title);
      let ok: boolean;
      let exact = false;
      if (bug.line !== null) {
        if (f.line === null || Math.abs(f.line - bug.line) > 1) return;
        ok = sameAgent || kw;
        exact = f.line === bug.line;
      } else {
        ok = kw; // file-level and project-level both need a keyword
      }
      if (!ok) return;
      const rank = (sameAgent ? 4 : 0) + (kw ? 2 : 0) + (exact ? 1 : 0);
      candidates.push({ rank, bugIdx, findingIdx });
    });
  });
  candidates.sort((a, b) => b.rank - a.rank);
  const bugToFinding = new Map<number, number>();
  const usedFindings = new Set<number>();
  for (const c of candidates) {
    if (bugToFinding.has(c.bugIdx) || usedFindings.has(c.findingIdx)) continue;
    bugToFinding.set(c.bugIdx, c.findingIdx);
    usedFindings.add(c.findingIdx);
  }
  return bugToFinding;
}

const baseOpts = (name: string) => ({
  userId: 'bench-user',
  projectId: `bench-${name}`,
  projectName: `Test Bench - ${name}`,
  inputMethod: 'zip' as const,
});

async function runTests() {
  const key = JSON.parse(readFileSync(path.join(BENCH_DIR, 'answer-key.json'), 'utf8'));
  const allBugs: PlantedBug[] = key.planted;
  const scored = allBugs.filter((b) => b.scored);

  // --- clean twin: zero findings ---
  const cleanRun = await scanZipBuffer(await zipFixture('clean'), baseOpts('Clean'));
  if (cleanRun.findings.length > 0) {
    console.error('FALSE POSITIVES on clean twin:');
    for (const f of cleanRun.findings) {
      console.error(`  ${f.agent}: ${f.title} (${f.path}:${f.line})`);
    }
  }
  assert.equal(cleanRun.findings.length, 0, 'clean twin must produce zero findings');
  console.log('PASS clean twin: 0 findings');

  // --- buggy: score against the key ---
  const buggyRun = await scanZipBuffer(await zipFixture('buggy'), baseOpts('Buggy'));
  const bugToFinding = scoreBuggy(scored, buggyRun.findings);

  const perAgent = new Map<string, { caught: number; total: number }>();
  const missed: string[] = [];
  scored.forEach((bug, idx) => {
    const a = perAgent.get(bug.agent) ?? { caught: 0, total: 0 };
    a.total += 1;
    if (bugToFinding.has(idx)) a.caught += 1;
    else missed.push(bug.id);
    perAgent.set(bug.agent, a);
  });

  console.log(`\nScored ${scored.length} planted bugs:`);
  for (const [agent, s] of [...perAgent].sort()) {
    console.log(`  ${agent.padEnd(18)} ${s.caught}/${s.total}`);
  }
  const caughtCount = scored.length - missed.length;
  console.log(`  TOTAL              ${caughtCount}/${scored.length}`);
  if (missed.length) console.log('  missed:', missed.join(' '));

  // severity checks
  for (const id of MUST_BE_CRITICAL) {
    const idx = scored.findIndex((b) => b.id === id);
    const fi = bugToFinding.get(idx);
    assert.notEqual(fi, undefined, `${id} must be caught (needed for severity check)`);
    assert.equal(
      buggyRun.findings[fi!].severity,
      'critical',
      `${id} (${scored[idx].title}) must be severity critical`,
    );
  }
  console.log(`PASS severity: ${MUST_BE_CRITICAL.join(', ')} all critical`);

  // required catches
  const caughtIds = new Set([...bugToFinding.keys()].map((i) => scored[i].id));
  const stillMissing = REQUIRED_CAUGHT.filter((id) => !caughtIds.has(id));
  assert.equal(
    stillMissing.length,
    0,
    `REQUIRED_CAUGHT bugs not detected: ${stillMissing.join(', ')}`,
  );
  console.log(`PASS required catches: all ${REQUIRED_CAUGHT.length} present`);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
