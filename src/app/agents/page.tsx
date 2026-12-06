'use client';

import React from 'react';
import Link from 'next/link';
import { Bot, CheckCircle2, Clock } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { AGENT_METADATA } from '@/lib/scanner';
import { ALL_AGENTS } from '@/lib/types';

export default function AgentsPage() {
  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-white">Verification Agents Registry</h1>
            <p className="text-xs text-[#A2AFC0] max-w-2xl mt-1">
              VeriTask organizes verification into 12 specialized capability modules. Static modules execute deterministically in memory today; dynamic modules requiring browser/runtime execution are transparently marked <code className="font-mono text-[#25E3A2]">Worker Required</code>.
            </p>
          </div>
          <Link href="/verify" className="vt-btn-primary px-4 py-2.5 text-xs">
            Run Verification →
          </Link>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {ALL_AGENTS.map((name) => {
            const meta = AGENT_METADATA[name];
            return (
              <div key={name} className="vt-card p-5 space-y-3 flex flex-col justify-between">
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Bot className="h-5 w-5 text-[#25E3A2]" />
                      <h2 className="text-base font-bold text-white">{name}</h2>
                    </div>
                    {meta.supportsStatic ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-[#25E3A2]/15 px-2.5 py-0.5 text-[10px] font-bold text-[#25E3A2]">
                        <CheckCircle2 className="h-3 w-3" />
                        Active Static
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full bg-[#1D2B3E] px-2.5 py-0.5 text-[10px] font-semibold text-[#A2AFC0]">
                        <Clock className="h-3 w-3" />
                        Worker Required
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-[#A2AFC0] leading-relaxed">{meta.description}</p>
                </div>

                <div className="pt-2 border-t border-[#2D3B4D]/60 flex flex-wrap gap-1.5">
                  {meta.tools.map((t) => (
                    <span
                      key={t}
                      className="rounded-md bg-[#0D1522] border border-[#2D3B4D] px-2 py-0.5 text-[10px] font-mono text-[#CBD5E1]"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </AppShell>
  );
}
