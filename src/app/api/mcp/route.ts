import { NextResponse } from 'next/server';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { getAuthenticatedUser } from '@/lib/auth';
import { createVeriTaskMcpServer } from '@/lib/mcp-server';

export async function POST(request: Request) {
  const user = await getAuthenticatedUser(request);
  if (!user) {
    return NextResponse.json(
      {
        error:
          'Authentication required. Provide Authorization: Bearer <VERITASK_API_KEY>.',
      },
      { status: 401 }
    );
  }

  try {
    const server = createVeriTaskMcpServer(user);
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // Stateless mode
      enableJsonResponse: true,
      maxRequestBodySize: 18 * 1024 * 1024, // Allow 12 MiB ZIP base64 (~16 MiB)
    });

    await server.connect(transport);
    try {
      return await transport.handleRequest(request);
    } finally {
      await transport.close();
      await server.close();
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'MCP request failed.';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

export async function GET() {
  return NextResponse.json(
    {
      error:
        'Method not allowed. VeriTask MCP runs in stateless Streamable HTTP mode; send JSON-RPC requests via POST /api/mcp.',
    },
    { status: 405, headers: { Allow: 'POST' } }
  );
}

export async function DELETE() {
  return NextResponse.json(
    {
      error:
        'Method not allowed. Stateless MCP endpoint does not maintain server-side sessions.',
    },
    { status: 405, headers: { Allow: 'POST' } }
  );
}
