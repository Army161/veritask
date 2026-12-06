import { NextResponse } from 'next/server';
import { getAuthenticatedUser } from '@/lib/auth';
import {
  createApiKeyForUser,
  listApiKeysForUser,
  revokeApiKeyForUser,
} from '@/lib/store';

export async function GET(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const keys = listApiKeysForUser(user.id).map((k) => ({
    id: k.id,
    name: k.name,
    prefix: k.prefix,
    createdAt: k.createdAt,
    lastUsedAt: k.lastUsedAt,
  }));
  return NextResponse.json({ keys });
}

export async function POST(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const body = (await request.json().catch(() => ({}))) as { name?: string };
  const { record, plaintextKey } = createApiKeyForUser(
    user.id,
    body.name || 'CLI / MCP Integration Key'
  );
  return NextResponse.json(
    {
      key: {
        id: record.id,
        name: record.name,
        prefix: record.prefix,
        createdAt: record.createdAt,
      },
      plaintextKey,
    },
    { status: 201 }
  );
}

export async function DELETE(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { searchParams } = new URL(request.url);
  const id = searchParams.get('id');
  if (!id) {
    return NextResponse.json({ error: 'Missing key id.' }, { status: 400 });
  }
  const ok = revokeApiKeyForUser(user.id, id);
  if (!ok) {
    return NextResponse.json({ error: 'Key not found.' }, { status: 404 });
  }
  return NextResponse.json({ revoked: true });
}
