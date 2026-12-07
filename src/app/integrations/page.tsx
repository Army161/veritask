'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Copy,
  Info,
  KeyRound,
  Play,
  Plug,
  Plus,
  Terminal,
  Trash2,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';

interface KeyItem {
  id: string;
  name: string;
  prefix: string;
  createdAt: string;
  lastUsedAt: string | null;
}

type ClientTab = 'claude-code' | 'claude-desktop' | 'cursor' | 'cli';

export default function IntegrationsPage() {
  const [keys, setKeys] = useState<KeyItem[]>([]);
  const [newKeyName, setNewKeyName] = useState('');
  const [createdPlaintext, setCreatedPlaintext] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [keyError, setKeyError] = useState('');
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [testingKey, setTestingKey] = useState(false);
  const [keyTestResult, setKeyTestResult] = useState<string | null>(null);
  const [activeClient, setActiveClient] = useState<ClientTab>('claude-code');
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 2600);
  };

  const loadKeys = useCallback(async () => {
    const res = await fetch('/api/keys', { cache: 'no-store' });
    if (res.ok) {
      const data = (await res.json()) as { keys: KeyItem[] };
      setKeys(data.keys);
    }
  }, []);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  async function handleCreateKey(e?: React.FormEvent) {
    if (e) e.preventDefault();
    if (creating) return;
    setKeyError('');
    setKeyTestResult(null);
    setCreating(true);
    try {
      const res = await fetch('/api/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: newKeyName.trim() || 'CLI / MCP Token' }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        plaintextKey?: string;
        error?: string;
      };
      if (!res.ok || !data.plaintextKey) {
        setKeyError(data.error || `Could not generate API key (HTTP ${res.status}).`);
        return;
      }
      setCreatedPlaintext(data.plaintextKey);
      setNewKeyName('');
      await loadKeys();
      showToast('Real API key generated — copy it now (shown once)');
    } catch {
      setKeyError('Network error while generating API key.');
    } finally {
      setCreating(false);
    }
  }

  async function handleTestLiveKey() {
    if (!createdPlaintext) return;
    setTestingKey(true);
    setKeyTestResult(null);
    try {
      const res = await fetch('/api/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${createdPlaintext}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/list',
          params: {},
        }),
      });
      const data = (await res.json()) as {
        result?: { tools?: { name: string }[] };
        error?: string;
      };
      if (res.ok && data.result?.tools) {
        const names = data.result.tools.map((t) => t.name).join(', ');
        setKeyTestResult(`LIVE 200 OK — Authenticated with /api/mcp! Available tools: ${names}`);
        await loadKeys();
      } else {
        setKeyTestResult(`HTTP ${res.status} — ${data.error || 'Auth check failed'}`);
      }
    } catch {
      setKeyTestResult('Network error testing MCP endpoint.');
    } finally {
      setTestingKey(false);
    }
  }

  async function executeRevoke(id: string, name: string) {
    setKeyError('');
    setRevokingId(id);
    try {
      const res = await fetch(`/api/keys?id=${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setKeyError(data.error || `Failed to revoke "${name}" (HTTP ${res.status}).`);
        return;
      }
      setConfirmRevokeId(null);
      setKeys((prev) => prev.filter((k) => k.id !== id));
      await loadKeys();
      showToast(`API key "${name}" revoked`);
    } catch {
      setKeyError('Network error while revoking API key.');
    } finally {
      setRevokingId(null);
    }
  }

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'https://veritask-lac.vercel.app';
  const mcpEndpoint = `${origin}/api/mcp`;
  const KEY_PLACEHOLDER = 'YOUR_VERITASK_API_KEY';

  const claudeCodeCli = `claude mcp add --transport http veritask ${mcpEndpoint} --header "Authorization: Bearer ${KEY_PLACEHOLDER}"`;

  const claudeCodeJson = JSON.stringify(
    {
      mcpServers: {
        veritask: {
          type: 'http',
          url: mcpEndpoint,
          headers: {
            Authorization: `Bearer ${KEY_PLACEHOLDER}`,
          },
        },
      },
    },
    null,
    2
  );

  const claudeDesktopJson = JSON.stringify(
    {
      mcpServers: {
        veritask: {
          command: 'node',
          args: ['<absolute path>/packages/veritask-mcp/index.mjs'],
          env: {
            VERITASK_API_KEY: KEY_PLACEHOLDER,
            VERITASK_URL: origin,
          },
        },
      },
    },
    null,
    2
  );

  const cursorJson = JSON.stringify(
    {
      mcpServers: {
        veritask: {
          url: mcpEndpoint,
          headers: {
            Authorization: `Bearer ${KEY_PLACEHOLDER}`,
          },
        },
      },
    },
    null,
    2
  );

  const curlSnippet = `curl -X POST ${origin}/api/scan \\
  -H "Authorization: Bearer ${KEY_PLACEHOLDER}" \\
  -H "Content-Type: application/zip" \\
  -H "X-VeriTask-Project: My SaaS Application" \\
  --data-binary "@project.zip"`;

  return (
    <AppShell>
      {toast && (
        <div className="fixed top-5 right-5 z-50 rounded-xl border border-[#25E3A2] bg-[#0F2A24] px-4 py-3 text-xs font-semibold text-white shadow-xl flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-[#25E3A2]" />
          <span>{toast}</span>
        </div>
      )}

      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white">Integrations, API &amp; MCP Server</h1>
          <p className="text-xs text-[#A2AFC0] mt-1">
            Generate real scoped API keys and connect Claude Code, Claude Desktop, Cursor, or CI/CD to Streamable HTTP MCP (<code className="font-mono text-[#25E3A2]">/api/mcp</code>) or the local stdio bridge.
          </p>
        </div>

        {/* API Keys */}
        <div className="vt-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-[#25E3A2]" />
              <h2 className="text-base font-bold text-white">API Keys</h2>
            </div>
            <span className="text-[11px] text-[#A2AFC0]">
              Stored as SHA-256 hash only · Durable cloud persistence · Shown once on creation
            </span>
          </div>

          <form onSubmit={handleCreateKey} className="flex flex-wrap gap-3">
            <input
              type="text"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="Key label (e.g. Claude Code / Cursor / CI)"
              className="vt-input flex-1 min-w-[220px] px-3.5 py-2 text-xs"
            />
            <button
              type="submit"
              disabled={creating}
              className="vt-btn-primary px-4 py-2 text-xs inline-flex items-center gap-1.5"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{creating ? 'Generating…' : 'Generate API Key'}</span>
            </button>
          </form>

          {keyError && (
            <div className="rounded-xl border border-[#FF6977]/45 bg-[#FF6977]/10 px-4 py-3 text-xs text-[#FF6977] flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{keyError}</span>
            </div>
          )}

          {createdPlaintext && (
            <div className="rounded-xl border border-[#25E3A2]/50 bg-[#10382F]/50 p-4 space-y-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-[#25E3A2]">
                  Copy your new API key now — it is stored strictly as a SHA-256 hash and will never be shown again after reload:
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setCreatedPlaintext(null);
                    setKeyTestResult(null);
                  }}
                  className="text-[11px] text-[#A2AFC0] hover:text-white underline shrink-0"
                >
                  Hide
                </button>
              </div>
              <div className="flex items-center gap-2 font-mono bg-[#0B111D] p-2.5 rounded-lg border border-[#2D3B4D] text-white break-all">
                <span className="flex-1">{createdPlaintext}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(createdPlaintext);
                    showToast('API key copied');
                  }}
                  className="p-1 text-[#25E3A2]"
                  aria-label="Copy generated API key"
                >
                  <Copy className="h-4 w-4" />
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={testingKey}
                  onClick={handleTestLiveKey}
                  className="vt-btn-secondary px-3.5 py-1.5 text-[11px] font-semibold inline-flex items-center gap-1.5 border-[#25E3A2]/50 text-[#25E3A2]"
                >
                  <Play className="h-3 w-3" />
                  <span>{testingKey ? 'Testing against /api/mcp…' : 'Test Key Live on /api/mcp'}</span>
                </button>
                {keyTestResult && (
                  <span className="text-[11px] font-mono text-[#D1FAE5]">{keyTestResult}</span>
                )}
              </div>
            </div>
          )}

          {keys.length > 0 && (
            <div className="divide-y divide-[#2D3B4D]/50 border border-[#2D3B4D]/70 rounded-xl overflow-hidden text-xs">
              {keys.map((k) => (
                <div key={k.id} className="px-4 py-3 flex items-center justify-between gap-3 bg-[#0D1522]">
                  <div>
                    <div className="font-bold text-white">{k.name}</div>
                    <div className="font-mono text-[11px] text-[#A2AFC0]">
                      {k.prefix} · Created {new Date(k.createdAt).toLocaleDateString()}
                      {k.lastUsedAt ? ` · Last used ${new Date(k.lastUsedAt).toLocaleString()}` : ''}
                    </div>
                  </div>
                  {confirmRevokeId === k.id ? (
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={revokingId === k.id}
                        onClick={() => executeRevoke(k.id, k.name)}
                        className="rounded-md bg-[#FF6977] px-2.5 py-1 text-[11px] font-bold text-[#0B111D] hover:opacity-90"
                      >
                        {revokingId === k.id ? 'Revoking…' : 'Confirm Revoke'}
                      </button>
                      <button
                        type="button"
                        disabled={revokingId === k.id}
                        onClick={() => setConfirmRevokeId(null)}
                        className="rounded-md border border-[#2D3B4D] px-2.5 py-1 text-[11px] text-[#A2AFC0] hover:text-white"
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmRevokeId(k.id)}
                      className="text-[#FF6977] hover:underline inline-flex items-center gap-1 shrink-0"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Client-specific MCP & CLI configs */}
        <div className="vt-card p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Plug className="h-5 w-5 text-[#25E3A2]" />
              <div>
                <h2 className="text-base font-bold text-white">MCP Client Setup</h2>
                <p className="text-xs text-[#A2AFC0]">
                  Tools exposed: <code className="font-mono text-[#CBD5E1]">veritask_scan</code>,{' '}
                  <code className="font-mono text-[#CBD5E1]">veritask_scan_url</code>,{' '}
                  <code className="font-mono text-[#CBD5E1]">veritask_scan_github</code>,{' '}
                  <code className="font-mono text-[#CBD5E1]">veritask_get_run</code>,{' '}
                  <code className="font-mono text-[#CBD5E1]">veritask_list_runs</code> (and{' '}
                  <code className="font-mono text-[#CBD5E1]">veritask_scan_folder</code> on stdio).
                </p>
              </div>
            </div>
            <span className="rounded-full bg-[#10382F] border border-[#25E3A2]/40 px-3 py-1 text-[11px] font-semibold text-[#25E3A2] whitespace-nowrap shrink-0">
              Streamable HTTP + stdio Active
            </span>
          </div>

          <div className="flex flex-wrap gap-2 border-b border-[#2D3B4D]/70 pb-3">
            {(
              [
                { id: 'claude-code', label: 'Claude Code (HTTP)' },
                { id: 'claude-desktop', label: 'Claude Desktop (stdio)' },
                { id: 'cursor', label: 'Cursor (HTTP)' },
                { id: 'cli', label: 'Direct CLI (curl)' },
              ] as { id: ClientTab; label: string }[]
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveClient(tab.id)}
                className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
                  activeClient === tab.id
                    ? 'bg-[#10382F] text-[#25E3A2] border border-[#25E3A2]/40'
                    : 'text-[#A2AFC0] hover:text-white hover:bg-[#0D1522] border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {activeClient === 'claude-code' && (
            <div className="space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-white">1. Add via Claude Code CLI</span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(claudeCodeCli);
                      showToast('Claude Code CLI command copied');
                    }}
                    className="vt-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                  >
                    <Copy className="h-3 w-3" />
                    Copy
                  </button>
                </div>
                <pre className="rounded-xl bg-[#0B111D] border border-[#2D3B4D] p-4 text-[11px] font-mono text-[#D1FAE5] overflow-x-auto">
                  {claudeCodeCli}
                </pre>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-white">2. Or add to project .mcp.json</span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(claudeCodeJson);
                      showToast('.mcp.json config copied');
                    }}
                    className="vt-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                  >
                    <Copy className="h-3 w-3" />
                    Copy
                  </button>
                </div>
                <pre className="rounded-xl bg-[#0B111D] border border-[#2D3B4D] p-4 text-[11px] font-mono text-[#CBD5E1] overflow-x-auto">
                  {claudeCodeJson}
                </pre>
              </div>
            </div>
          )}

          {activeClient === 'claude-desktop' && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-white">
                  claude_desktop_config.json (Local stdio bridge — scans folders directly from disk)
                </span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(claudeDesktopJson);
                    showToast('Claude Desktop config copied');
                  }}
                  className="vt-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                >
                  <Copy className="h-3 w-3" />
                  Copy
                </button>
              </div>
              <pre className="rounded-xl bg-[#0B111D] border border-[#2D3B4D] p-4 text-[11px] font-mono text-[#CBD5E1] overflow-x-auto">
                {claudeDesktopJson}
              </pre>
            </div>
          )}

          {activeClient === 'cursor' && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-white">
                  .cursor/mcp.json or ~/.cursor/mcp.json (Streamable HTTP)
                </span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(cursorJson);
                    showToast('Cursor mcp.json config copied');
                  }}
                  className="vt-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                >
                  <Copy className="h-3 w-3" />
                  Copy
                </button>
              </div>
              <pre className="rounded-xl bg-[#0B111D] border border-[#2D3B4D] p-4 text-[11px] font-mono text-[#CBD5E1] overflow-x-auto">
                {cursorJson}
              </pre>
            </div>
          )}

          {activeClient === 'cli' && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-bold text-white">
                  <Terminal className="h-4 w-4 text-[#25E3A2]" />
                  <span>Direct REST ZIP Upload</span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(curlSnippet);
                    showToast('CLI command copied');
                  }}
                  className="vt-btn-secondary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                >
                  <Copy className="h-3 w-3" />
                  Copy
                </button>
              </div>
              <pre className="rounded-xl bg-[#0B111D] border border-[#2D3B4D] p-4 text-[11px] font-mono text-[#D1FAE5] overflow-x-auto">
                {curlSnippet}
              </pre>
            </div>
          )}

          <div className="rounded-xl border border-[#2D3B4D] bg-[#0D1522] p-3.5 flex items-start gap-2.5 text-xs text-[#A2AFC0]">
            <Info className="h-4 w-4 text-[#25E3A2] shrink-0 mt-0.5" />
            <span>
              Note: <strong className="text-white">claude.ai web connectors cannot reach 127.0.0.1</strong>. Use this public HTTPS endpoint (<code className="font-mono text-[#25E3A2]">{mcpEndpoint}</code>) for remote connectors, or Claude Code / Desktop / Cursor locally.
            </span>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
