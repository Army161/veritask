'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { Bot, CheckCircle2, ChevronDown, ChevronUp, Cpu, Sparkles } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { AGENT_REGISTRY } from '@/lib/agents/registry';
import { SPECIALISTS, AUDIT_PLAYBOOKS } from '@/lib/audits/model';
import { ALL_AGENTS, type AgentName } from '@/lib/types';

export default function AgentsPage() {
  const [expanded, setExpanded] = useState<AgentName | null>('VeriSecurity');

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-white">
              {ALL_AGENTS.length} Specialized Verification Agents
            </h1>
            <p className="text-xs text-[#A2AFC0] max-w-2xl mt-1">
              Every VeriTask AI agent operates with dedicated domain skills, deterministic tools, and explicit execution instructions across source archives, live website URLs, GitHub repos, preview environments, screenshots, and PRDs.
            </p>
          </div>
          <Link href="/verify" className="vt-btn-primary px-5 py-2.5 text-xs">
            Run {ALL_AGENTS.length}-Agent Verification →
          </Link>
        </div>

        <section className="vt-card p-5 space-y-3">
          <div className="flex flex-wrap justify-between gap-2"><h2 className="text-lg font-bold text-white">8 audit lifecycle specialists</h2><Link href="/security-audits" className="text-[#25E3A2] text-sm">Open security audits →</Link></div>
          <p className="text-xs text-[#A2AFC0]">Evidence gates and review playbooks, not autonomous pentesters. External and human steps require actual evidence.</p>
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2">{SPECIALISTS.map(a => <div className="rounded-lg border border-[#2D3B4D] p-3" key={a.name}><h3 className="font-semibold text-white text-sm">{a.name}</h3><p className="text-xs text-[#25E3A2]">{a.mode}</p><ul className="text-xs text-[#CBD5E1] list-disc pl-4 mt-2">{a.skills.map(skill => <li key={skill}>{skill}</li>)}</ul></div>)}</div>
        </section>
        <div className="grid md:grid-cols-2 gap-4">
          {ALL_AGENTS.map((name) => {
            const def = AGENT_REGISTRY[name];
            const isOpen = expanded === name;
            return (
              <div
                key={name}
                className="vt-card p-5 space-y-4 flex flex-col justify-between"
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start gap-2.5">
                      <div className="mt-0.5 flex h-9 w-9 items-center justify-center rounded-xl bg-[#10382F] text-[#25E3A2] shrink-0">
                        <Bot className="h-5 w-5" />
                      </div>
                      <div>
                        <div className="flex items-center gap-2">
                          <h2 className="text-base font-bold text-white">{def.name}</h2>
                          <span className="font-mono text-[10px] text-[#A2AFC0]">
                            v{def.version}
                          </span>
                        </div>
                        <p className="text-xs font-medium text-[#25E3A2]">{def.role}</p>
                      </div>
                    </div>
                    <span className="inline-flex items-center gap-1 rounded-full bg-[#25E3A2]/15 px-2.5 py-0.5 text-[10px] font-bold text-[#25E3A2] shrink-0">
                      <CheckCircle2 className="h-3 w-3" />
                      Active
                    </span>
                  </div>

                  <p className="text-xs text-[#CBD5E1] leading-relaxed">
                    {def.description}
                  </p>

                  {/* Skills */}
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-bold uppercase tracking-wider text-[#A2AFC0] flex items-center gap-1.5">
                      <Sparkles className="h-3 w-3 text-[#25E3A2]" />
                      <span>Agent Skills ({def.skills.length})</span>
                    </div>
                    <div className="grid gap-1.5">
                      {def.skills.map((skill) => (
                        <div
                          key={skill.id}
                          className="rounded-lg bg-[#0D1522] border border-[#2D3B4D]/70 px-3 py-2 text-xs"
                        >
                          <div className="font-semibold text-white">{skill.name}</div>
                          <div className="text-[11px] text-[#A2AFC0]">
                            {skill.description}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="text-xs text-[#CBD5E1]"><div className="font-semibold text-[#25E3A2]">Audit review playbook (guided)</div><ul className="list-disc pl-4">{AUDIT_PLAYBOOKS[name].map(skill => <li key={skill}>{skill}</li>)}</ul></div>
                  {/* Expandable System Instructions */}
                  <div className="pt-1">
                    <button
                      type="button"
                      onClick={() => setExpanded(isOpen ? null : name)}
                      className="text-xs font-semibold text-[#25E3A2] hover:underline inline-flex items-center gap-1"
                    >
                      <Cpu className="h-3.5 w-3.5" />
                      <span>
                        {isOpen ? 'Hide agent instructions' : 'View agent system instructions'}
                      </span>
                      {isOpen ? (
                        <ChevronUp className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" />
                      )}
                    </button>
                    {isOpen && (
                      <div className="mt-2 rounded-lg border border-[#25E3A2]/30 bg-[#0A1E1C] p-3 text-xs text-[#D1FAE5] leading-relaxed">
                        {def.systemInstructions}
                      </div>
                    )}
                  </div>
                </div>

                {/* Tools + Supported Intake Badges */}
                <div className="pt-3 border-t border-[#2D3B4D]/60 space-y-2">
                  <div className="flex flex-wrap gap-1.5">
                    {def.tools.map((t) => (
                      <span
                        key={t}
                        className="rounded-md bg-[#0D1522] border border-[#2D3B4D] px-2 py-0.5 text-[10px] font-mono text-[#CBD5E1]"
                      >
                        {t}
                      </span>
                    ))}
                  </div>
                  <div className="text-[10px] text-[#A2AFC0]">
                    Intakes:{' '}
                    <span className="font-mono text-[#CBD5E1]">
                      {def.supportedInputs.join(', ')}
                    </span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </AppShell>
  );
}
