import { NextResponse } from 'next/server';
import { BlobPreconditionFailedError } from '@vercel/blob';
import { ZodError } from 'zod';
import { AuditError } from './workflow';

// The workspace records evidence, never executes uploaded code or sends active network probes.
export async function readAuditJson(request: Request, max = 1_800_000): Promise<unknown> {
  if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json'))
    throw new AuditError('Expected application/json.');
  const origin = request.headers.get('origin');
  if (origin && origin !== new URL(request.url).origin) throw new AuditError('Cross-origin mutation rejected.');
  const reader = request.body?.getReader();
  if (!reader) throw new AuditError('Missing request body.');
  let size = 0;
  const chunks: Uint8Array[] = [];
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > max) { await reader.cancel(); throw new AuditError('Evidence payload is too large.'); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new AuditError('Invalid JSON.'); }
}
export function auditError(error: unknown) {
  if (error instanceof AuditError) return NextResponse.json({ error: error.message }, { status: 400 });
  if (error instanceof ZodError) return NextResponse.json({ error: error.issues.map(i => i.path.join('.') + ': ' + i.message).slice(0, 8).join('; ') }, { status: 400 });
  if (error instanceof BlobPreconditionFailedError) return NextResponse.json({ error: 'Concurrent update. Reload and retry.' }, { status: 409 });
  console.error('Security audit operation failed', error instanceof Error ? error.name : 'unknown');
  return NextResponse.json({ error: 'Audit storage or signing unavailable.' }, { status: 503 });
}
