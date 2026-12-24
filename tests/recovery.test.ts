// Password recovery must never hand a reset token back to the caller on a
// deployed site: anyone who knew a user's email could take over the account.
// Run: npx tsx tests/recovery.test.ts
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const repoRoot = path.resolve(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veritask-recovery-'));

async function main() {
  // The store keeps its database under process.cwd()/data, decided when it
  // loads, so move to a scratch folder before loading it.
  process.chdir(tmp);
  process.env.VERITASK_FORCE_LOCAL_DB = '1';
  const { POST } = await import(path.join(repoRoot, 'src/app/api/auth/recovery/route.ts'));
  const { createUser } = await import(path.join(repoRoot, 'src/lib/store.ts'));
  const { hashPassword } = await import(path.join(repoRoot, 'src/lib/auth.ts'));

  const email = 'owner@example.com';
  await createUser({ fullName: 'Owner', email, passwordHash: hashPassword('Original#123') });

  const post = (payload: unknown) =>
    POST(
      new Request('http://localhost/api/auth/recovery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
    );
  const setNodeEnv = (value: string) => Object.assign(process.env, { NODE_ENV: value });

  // Deployed site: no token, and the same reply whether or not the account exists.
  setNodeEnv('production');
  const known = await post({ action: 'request', email });
  const unknown = await post({ action: 'request', email: 'nobody@example.com' });
  assert.equal(known.status, 200);
  const knownBody = await known.json();
  const unknownBody = await unknown.json();
  assert.equal(knownBody.localDevToken, undefined, 'production must not return a recovery token');
  assert.ok(!JSON.stringify(knownBody).includes('vt_rst_'), 'no token anywhere in the production reply');
  assert.deepEqual(knownBody, unknownBody, 'production reply must not reveal whether the account exists');
  assert.equal(knownBody.available, false);

  // Local dev server: the token is shown, and it really resets the password.
  setNodeEnv('development');
  const dev = await post({ action: 'request', email });
  const devBody = await dev.json();
  assert.match(devBody.localDevToken, /^vt_rst_[0-9a-f]{32}$/);
  const reset = await post({ action: 'reset', token: devBody.localDevToken, newPassword: 'Changed#456' });
  assert.equal(reset.status, 200);
  assert.deepEqual(await reset.json(), { reset: true });

  console.log('recovery tests passed (3 checks: no token in production, no account leak, dev reset works)');
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => {
    process.chdir(repoRoot);
    fs.rmSync(tmp, { recursive: true, force: true });
  });
