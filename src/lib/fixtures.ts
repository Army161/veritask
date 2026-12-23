import type { VirtualFileInput } from './scanner';

/**
 * Synthetic test fixtures (explicitly labeled in UI as test fixtures,
 * never passed off as real customer project results).
 */

export const SAMPLE_FIXTURE_V1: {
  projectName: string;
  projectType: string;
  projectVersion: string;
  specText: string;
  files: VirtualFileInput[];
} = {
  projectName: 'Sample SaaS Fixture',
  projectType: 'Web App (Next.js)',
  projectVersion: 'v1.0.0-initial',
  specText: [
    '- User authentication and ownership isolation',
    '- Stripe subscription webhook signature verification',
    '- Accessible dashboard navigation with image alt tags',
    '- Reproducible production dependency lockfile',
  ].join('\n'),
  files: [
    {
      path: 'supabase/migrations/001.sql',
      content: [
        '-- Synthetic test fixture migration (missing RLS)',
        'CREATE TABLE users (id uuid primary key, email text not null);',
        'CREATE TABLE projects (id uuid primary key, owner_id uuid references users(id), name text);',
      ].join('\n'),
    },
    {
      path: 'api/webhooks/stripe.ts',
      content: [
        'export async function POST(req: Request) {',
        '  const event = await req.json();',
        '  if (event.type === "checkout.session.completed") {',
        '    return Response.json({ activated: true });',
        '  }',
        '  return Response.json({ ok: true });',
        '}',
      ].join('\n'),
    },
    {
      path: 'src/utils/calc.ts',
      content: [
        'export function evaluateExpression(expr: string) {',
        '  // TODO: replace dynamic evaluation with safe parser',
        '  return eval(expr);',
        '}',
      ].join('\n'),
    },
    {
      path: 'components/Navigation.tsx',
      content: [
        'export function Navigation() {',
        '  return (',
        '    <nav>',
        '      <img src="/logo.svg" />',
        '      <a href="/dashboard">Dashboard</a>',
        '    </nav>',
        '  );',
        '}',
      ].join('\n'),
    },
    {
      path: 'package.json',
      content: JSON.stringify(
        {
          name: 'sample-saas-fixture',
          version: '1.0.0',
          dependencies: { next: '16.0.0', react: '19.0.0' },
        },
        null,
        2
      ),
    },
    {
      path: 'config/server.py',
      content: 'DEBUG = True\nPORT = 8000\n',
    },
  ],
};

export const SAMPLE_FIXTURE_V2: {
  projectName: string;
  projectType: string;
  projectVersion: string;
  specText: string;
  files: VirtualFileInput[];
} = {
  projectName: 'Sample SaaS Fixture',
  projectType: 'Web App (Next.js)',
  projectVersion: 'v1.1.0-post-fix',
  specText: SAMPLE_FIXTURE_V1.specText,
  files: [
    {
      path: 'supabase/migrations/001.sql',
      content: [
        '-- Synthetic test fixture migration (RLS enabled with ownership isolation)',
        'CREATE TABLE users (id uuid primary key, email text not null);',
        'CREATE TABLE projects (id uuid primary key, owner_id uuid references users(id), name text);',
        'ALTER TABLE users ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE projects ENABLE ROW LEVEL SECURITY;',
        'CREATE POLICY "users_own_row" ON users FOR SELECT USING (auth.uid() = id);',
        'CREATE POLICY "projects_owner_only" ON projects FOR ALL USING (auth.uid() = owner_id);',
      ].join('\n'),
    },
    {
      path: 'api/webhooks/stripe.ts',
      content: [
        'import crypto from "crypto";',
        'export async function POST(req: Request) {',
        '  const sig = req.headers.get("stripe-signature") || "";',
        '  const raw = await req.text();',
        '  const expected = crypto.createHmac("sha256", process.env.STRIPE_WEBHOOK_SECRET || "").update(raw).digest("hex");',
        '  if (!sig || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {',
        '    return Response.json({ error: "Invalid signature" }, { status: 400 });',
        '  }',
        '  return Response.json({ ok: true });',
        '}',
      ].join('\n'),
    },
    {
      path: 'src/utils/calc.ts',
      content: [
        'export function evaluateExpression(expr: string): number {',
        '  const parsed = Number(expr);',
        '  if (Number.isNaN(parsed)) throw new Error("Numeric value required");',
        '  return parsed;',
        '}',
      ].join('\n'),
    },
    {
      path: 'components/Navigation.tsx',
      content: [
        'export function Navigation() {',
        '  return (',
        '    <nav>',
        '      <img src="/logo.svg" alt="Sample SaaS logo" />',
        '      <a href="/dashboard">Dashboard</a>',
        '    </nav>',
        '  );',
        '}',
      ].join('\n'),
    },
    {
      path: 'package.json',
      content: JSON.stringify(
        {
          name: 'sample-saas-fixture',
          version: '1.1.0',
          dependencies: { next: '16.0.0', react: '19.0.0' },
        },
        null,
        2
      ),
    },
    {
      path: 'package-lock.json',
      content: JSON.stringify({ name: 'sample-saas-fixture', lockfileVersion: 3 }, null, 2),
    },
    {
      path: 'config/server.py',
      content: 'import os\nDEBUG = os.getenv("ENV") == "development"\nPORT = 8000\n',
    },
    {
      path: 'tests/calc.test.ts',
      content: [
        'import { evaluateExpression } from "../src/utils/calc";',
        'import { test } from "node:test";',
        'import assert from "node:assert/strict";',
        'test("parses numeric input", () => {',
        '  assert.equal(evaluateExpression("42"), 42);',
        '});',
      ].join('\n'),
    },
  ],
};
