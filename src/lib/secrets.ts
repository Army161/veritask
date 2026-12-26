import crypto from 'node:crypto';

const dev = globalThis as typeof globalThis & { veritaskDevKeys?: Record<string, string> };
export function runtimeSecret(name: 'VERITASK_SESSION_SECRET' | 'VERITASK_RECEIPT_SECRET'): string {
  const configured = process.env[name];
  if (configured && configured.length >= 32) return configured;
  if (process.env.NODE_ENV === 'production' || process.env.VERCEL) {
    throw new Error(name + ' must be configured with a strong secret of at least 32 characters.');
  }
  dev.veritaskDevKeys ??= {};
  return dev.veritaskDevKeys[name] ??= crypto.randomBytes(32).toString('hex');
}
